"""The OCI IDE export keeps the guest's installed boot chain and releases its old NIC binding."""
from contextlib import contextmanager
from copy import deepcopy
import gzip
import io
from unittest.mock import patch

import pytest

from forge import emulated_ide as ide
from forge import legacy_virtio as legacy
from forge.architecture import recipe_execution_blocker
from forge.initramfs import parse_file
from forge.oci import OciConfig
from forge.oci_guest import plan_guest
from forge.platform import plan_platform, prepare_platform, verify_platform
from test_legacy_virtio import BOOT, GRUB, INITRD, NASH, PARTITIONS, ROOT, VERSION, Guest, archive


OPTIONS = {"enabled": True, "source": "vm", "target": "vm", "strategy": "reconfigure", "boot_attachment": "ide",
           "network_attachment": "e1000", "configure_network": True, "configure_serial_console": False}
SERVICE = "/etc/rc.d/init.d/network"
IFCFG = legacy.IFCFG
CONFIG = "/boot/config-" + VERSION


class EmulatedGuest(Guest):
    def __init__(self):
        super().__init__()
        self.files[CONFIG] = (b"CONFIG_BLK_DEV_IDE=y\nCONFIG_BLK_DEV_IDEDISK=y\nCONFIG_BLK_DEV_PIIX=y\n"
                              b"CONFIG_E1000=m\nCONFIG_EXT3_FS=m\nCONFIG_BLK_DEV_DM=y\n")
        self.files[INITRD] = archive(NASH.replace(b"\nhotplug", b"\ninsmod /lib/ext3.ko\nhotplug"))
        base = f"/lib/modules/{VERSION}/"
        nic = base + "kernel/e1000.ko"
        elf = self.files[base + "kernel/virtio.ko"].partition(b"\x00alias=")[0]
        self.files[nic] = elf + b"\x00alias=pci:v00008086d0000100Esv*sd*bc*sc*i*\x00"
        self.files[base + "modules.dep"] += b"\n" + nic.encode() + b":\n"
        self.files["/etc/inittab"] = b"id:3:initdefault:\n"
        self.files[SERVICE] = b"#!/bin/bash\n"

    def glob_expand(self, expr):
        if "rc3.d" in expr:
            return ["/etc/rc.d/rc3.d/S10network"]
        return [p for p in self.files if p.startswith("/etc/sysconfig/network-scripts/ifcfg-")]

    def realpath(self, path):
        return SERVICE if path.endswith("/S10network") else path

    def statns(self, path):
        return {**super().statns(path), "st_mode": 0o100755 if path == SERVICE else 0o100644}

    def inspect(self):
        kernels = {VERSION: {"modules": ["e1000", "scsi_mod", "sd_mod", "sym53c8xx"]}}
        evidence = ide.inspect_emulated_ide(self, ROOT, PARTITIONS, BOOT, kernels)
        return {"os": {"arch": "x86_64", "distro": "centos", "name": "CentOS 5.11"}, "boot": BOOT, "partitions": PARTITIONS,
                "oci_evidence": {"version": 1, "os_version": {"major": 5}, "kernels": kernels},
                "platform": {"emulated_ide": evidence}}


def config():
    caps = {key: {"default_value": val, "values": [val]} for key, val in {
        "Compute.LaunchMode": "EMULATED", "Compute.Firmware": "BIOS", "Storage.BootVolumeType": "IDE",
        "Storage.LocalDataVolumeType": "SCSI", "Storage.RemoteDataVolumeType": "SCSI", "Network.AttachmentType": "E1000"}.items()}
    for key in ("Storage.ConsistentVolumeNaming", "Storage.ParaVirtualization.EncryptionInTransit"):
        caps[key] = {"default_value": False}
    return OciConfig.model_validate({"import_options": {"launch_mode": "EMULATED"}, "capabilities": caps,
        "guest": {"prepare": False, "configure_network": True, "configure_serial_console": False, "configure_cloud_init": False}}).model_dump()


def test_prepare_and_verify_oci_emulation_through_public_paths(tmp_path):
    g = EmulatedGuest()
    original = deepcopy(g.files)
    source = g.inspect()
    assert not source["platform"]["emulated_ide"]["errors"]
    assert ide.guided_ide_eligible(source)
    assert source["platform"]["emulated_ide"]["boot_drivers"] == ["ide_core", "piix", "ide_disk"]
    assert any("MAC" in text or "binding" in text for text in plan_guest(source, config())["blockers"])
    @contextmanager
    def appliance(*args, **kwargs):
        yield g
    with (patch("forge.engine._guest", appliance), patch("forge.engine._mount"), patch("forge.engine._roots", return_value=ROOT),
          patch("forge.engine.ImageEngine.inspect", side_effect=lambda *args, **kwargs: g.inspect()),
          patch("forge.storage.plan_mounts", return_value={"ready": True}), patch("forge.architecture.worker_arch", return_value="aarch64")):
        assert not recipe_execution_blocker(source, {"platform_migration": OPTIONS, "oci": config()})
        assert not plan_platform(source, dict(OPTIONS, strategy="preserve"), oci_config=config())["ready"]
        result = prepare_platform(tmp_path / "working.qcow2", source, OPTIONS, False, lambda _: None,
                                  oci_config=config(), target_provider="oci", inspected_work=True)
        assert result["verified"]
        assert {p for p in original if g.files[p] != original[p]} == {IFCFG}
        assert b"HWADDR" not in g.files[IFCFG]
        assert not plan_guest(g.inspect(), config())["blockers"]
        assert verify_platform(g.inspect(), OPTIONS, oci_config=config(), receipt=result)["ready"]
        g.files[GRUB] = b"# changed\n" + g.files[GRUB]
        assert not verify_platform(g.inspect(), OPTIONS, oci_config=config(), receipt=result)["ready"]


def test_libata_ide_stack_requires_early_drivers():
    config = {"CONFIG_ATA_PIIX": "m", "CONFIG_ATA": "m", "CONFIG_SCSI": "y", "CONFIG_BLK_DEV_SD": "y",
              "CONFIG_BLK_DEV_DM": "y", "CONFIG_EXT3_FS": "y"}
    init = NASH.replace(b"\nhotplug", b"\ninsmod /lib/libata.ko\ninsmod /lib/ata_piix.ko\nhotplug")
    def parsed(script):
        return parse_file(io.BytesIO(gzip.decompress(archive(script, extras=(("lib/libata.ko", b"a"), ("lib/ata_piix.ko", b"b"))))))
    assert "ata_piix" in ide._boot_drivers(parsed(init), config, ROOT)
    with pytest.raises(ValueError, match="PIIX"):
        ide._boot_drivers(parsed(init.replace(b"insmod /lib/libata.ko", b"# skipped")), config, ROOT)


@pytest.mark.parametrize("change", ["ifcfg", "rc", "cfg", "lvm", "e1000", "other_nic", "activate"])
def test_unusable_emulated_guest_stays_excluded(change):
    g = EmulatedGuest()
    if change == "ifcfg": g.files[IFCFG] += b"DHCP_HOSTNAME=$(hostname)\n"
    if change == "rc": del g.files[SERVICE]
    if change == "cfg": g.files[CONFIG] = g.files[CONFIG].replace(b"CONFIG_BLK_DEV_PIIX=y", b"# no driver")
    if change == "lvm": g.files[CONFIG] = g.files[CONFIG].replace(b"CONFIG_BLK_DEV_DM=y", b"CONFIG_BLK_DEV_DM=m")
    if change == "e1000": g.files[f"/lib/modules/{VERSION}/kernel/e1000.ko"] = b"wrong module"
    if change == "other_nic": g.files[IFCFG.replace("eth0", "eth1")] = b"ONBOOT=yes\n"
    if change == "activate": g.files[INITRD] = archive(NASH.replace(b"VolGroup00\n", b"Other\n"))
    source = g.inspect()
    assert source["platform"]["emulated_ide"]["errors"]
    assert not ide.guided_ide_eligible(source)


def test_guest_options_are_checked_even_when_route_cannot_prepare_them():
    g = EmulatedGuest()
    g.files[IFCFG] = b"DEVICE=eth0\nONBOOT=yes\nBOOTPROTO=dhcp\n"
    source, profile = g.inspect(), config()
    profile["guest"]["configure_cloud_init"] = True
    assert any("cloud-init" in message for message in plan_guest(source, profile)["blockers"])
    source["platform"]["blacklisted_modules"] = ["sym53c8xx"]
    assert any("SCSI data" in message for message in ide.emulated_hardware_errors(source, config()))
    assert not ide.guided_ide_eligible(source)
    source["platform"]["blacklisted_modules"] = []
    source["os"]["distro"] = "rhel"
    assert not ide.guided_ide_eligible(source)
