"""Preservation accepts proven existing arrangements without normalizing them."""
from copy import deepcopy
import fnmatch
import hashlib
import json
from pathlib import Path
import tempfile
from unittest.mock import patch

import pytest

from forge.engine import EngineError
from forge.oci import OciConfig, compatibility_plan
from forge.platform import MODULE_CONFIG, plan_platform, prepare_platform, verify_platform
from forge.portability import (_local_root_completion, assess_portability, inspect_archive,
                               inspect_local_devices, inspect_portability)


KERNEL = "6.12.0-test.x86_64"
ROOT_UUID = "11111111-2222-3333-4444-555555555555"
HOOK = '''if [ -n "$iscsi_firmware" ]; then
    echo "${DRACUT_SYSTEMD+systemctl is-active initrd-root-device.target || }[ -f '/tmp/iscsistarted-firmware' ]" > "$hookdir"/initqueue/finished/iscsi_started.sh
fi
for nroot in $(getargs netroot); do
    echo "${DRACUT_SYSTEMD+systemctl is-active initrd-root-device.target || }[ -f '/tmp/iscsistarted-$netroot_enc' ]" > "$hookdir"/initqueue/finished/iscsi_started.sh
done
'''


def options(**changes):
    result = {"enabled": True, "strategy": "preserve", "source": "bare_metal", "target": "vm",
              "boot_attachment": "paravirtualized", "network_attachment": "paravirtualized",
              "nic_driver": "mlx5_core", "install_packages": False,
              "configure_network": False, "configure_serial_console": False}
    result.update(changes)
    return result


def image(words="root=/dev/mapper/ocivolume-root ro netroot=iscsi rd.iscsi.firmware=1"):
    device = {"device": "/dev/ocivolume/root", "aliases": ["/dev/ocivolume/root", "/dev/mapper/ocivolume-root"],
              "is_lv": True, "uuid": ROOT_UUID, "mountpoint": "/", "filesystem": "xfs"}
    archive = {"version": 1, "readable": True, "hostonly": False, "dracut_modules": ["systemd", "dracut-systemd", "iscsi", "lvm"],
               "embedded_cmdline": {"etc/cmdline.d/00-btrfs.conf": "rd.driver.pre=btrfs"},
               "iscsi_local_root_completion": True, "lvm_userspace": True, "firmware_network": {"ready": True}, "errors": []}
    return {"os": {"distro": "oraclelinux", "arch": "x86_64"},
            "boot": {"supported_firmware": ["UEFI_64"], "recommended_firmware": "UEFI_64"},
            "platform": {"version": 1,
                         "kernels": {KERNEL: {"modules": list(MODULE_CONFIG), "builtin": [],
                                               "initrd": f"/boot/initramfs-{KERNEL}.img", "initrd_modules": list(MODULE_CONFIG),
                                               "initrd_sha256": "a" * 64, "initrd_iscsi_userspace": True, "portability": archive}},
                         "tools": {"grub2-mkconfig": True}, "iscsi_network_handover": True,
                         "fstab": {"root_uuid": ROOT_UUID, "errors": [], "entries": [
                             {"line": 1, "source": "/dev/mapper/ocivolume-root", "mountpoint": "/", "uuid": ROOT_UUID,
                              "replacement": "UUID=" + ROOT_UUID}]},
                         "generated_grub": {"/boot/grub2/grub.cfg": "insmod blscfg\nblscfg\n"},
                         "boot_files": {"/boot/loader/entries/test.conf": f"linux /vmlinuz-{KERNEL}\ninitrd /initramfs-{KERNEL}.img\noptions {words}\n"},
                         "portability": {"version": 1, "local_devices": [device], "network_direct_ready": True,
                                         "network_bootstrap": {"ready": False, "status": "unknown"}, "errors": [],
                                         "hashes": {"/etc/fstab": "sha256:" + "b" * 64,
                                                    f"/boot/vmlinuz-{KERNEL}": "sha256:" + "d" * 64,
                                                    f"/boot/initramfs-{KERNEL}.img": "sha256:" + "a" * 64}}}}


def test_observed_generic_oci_existing_configuration_passes_without_rewrites():
    source = image()
    kernel = source["platform"]["kernels"][KERNEL]
    kernel["modules"].remove("virtio_blk")
    kernel["initrd_modules"].remove("virtio_blk")
    before = deepcopy(source)
    result = plan_platform(source, options())
    assert result["ready"], result["blockers"]
    assert result["fstab_changes"] == []
    assert result["packages"] == []
    assert result["portability"]["root_transport"] == "optional_firmware_iscsi"
    assert result["portability"]["dual_environment"]["status"] == "ready"
    assert result["portability"]["source_platform"] == "unknown"
    assert not result["portability"]["boot_tested"]
    assert {"xfs", "dm_mod", "virtio_scsi", "virtio_net"} <= set(result["required_modules"])
    assert "nvme" not in result["required_modules"]
    assert "ahci" not in result["required_modules"]
    assert "virtio_blk" not in result["required_modules"]
    assert source == before
    assert verify_platform(source, options())["ready"]
    assert not plan_platform(source, options(), target_provider="generic")["ready"]


def test_preserve_accepts_only_uniquely_proven_existing_label_mounts():
    from forge.storage import reconcile_fstab
    source = image()
    device = deepcopy(source["platform"]["portability"]["local_devices"][0])
    device["label"] = "Root FS"
    text = r"LABEL=Root\040FS / xfs defaults 0 1" + "\n"
    fstab = reconcile_fstab(text, [device], root_device=device["device"])
    fstab.update(filesystems=[device], root_device=device["device"], mounted={"/": device["device"]})
    source["platform"]["fstab"] = fstab
    before = deepcopy(source)
    result = plan_platform(source, options(), mount_policy="labels")
    assert result["ready"], result["blockers"]
    assert source == before and result["fstab_changes"] == []
    fstab["filesystems"].append({**device, "device": "/dev/other/root", "uuid": "other-uuid"})
    assert not plan_platform(source, options(), mount_policy="labels")["ready"]


def test_preserve_and_reconfigure_allow_same_machine_type():
    assert plan_platform(image(), options(source="vm"))["ready"]
    result = plan_platform(image(), options(strategy="reconfigure", source="vm"))
    assert not any("distinct" in error for error in result["blockers"])


def test_prepared_generated_lvm_and_uuid_roots_remain_preservable():
    source = image()
    evidence = source["platform"]
    evidence["generated_grub"]["/boot/grub2/grub.cfg"] = (
        f"linux /vmlinuz-{KERNEL} root=/dev/mapper/ocivolume-root root=UUID={ROOT_UUID} ro\n"
        f"initrd /initramfs-{KERNEL}.img\n")
    assert plan_platform(source, options(source="vm"))["ready"]
    evidence["generated_grub"]["/boot/grub2/grub.cfg"] = evidence["generated_grub"]["/boot/grub2/grub.cfg"].replace(
        "root=/dev/mapper/ocivolume-root", "root=/dev/sda1")
    assert not plan_platform(source, options(source="vm"))["ready"]


def arm_image():
    source = json.loads(json.dumps(image("root=/dev/mapper/ocivolume-root ro")).replace(KERNEL, "6.12.0-test.aarch64"))
    source["os"]["arch"] = "aarch64"
    source["boot"]["architecture"] = "aarch64"
    source["boot"]["efi_loaders"] = [{"path": "/EFI/BOOT/BOOTAA64.EFI", "architecture": "aarch64", "fallback": True}]
    for kernel in source["platform"]["kernels"].values():
        kernel["config"] = {"CONFIG_ARM64": "y", "CONFIG_EFI": "y", "CONFIG_EFI_STUB": "y"}
    return source


@pytest.mark.parametrize("arch", ["aarch64", "arm64"])
@pytest.mark.parametrize("network", ["paravirtualized", "accelerated"])
def test_arm_preservation_validates_existing_uefi_and_virtio_on_foreign_worker(arch, network):
    source = arm_image()
    source["os"]["arch"] = arch
    original = deepcopy(source)
    profile = options(source="vm", network_attachment=network)
    result = plan_platform(source, profile)
    assert result["ready"], result["blockers"]
    assert result["architecture"] == "aarch64" and result["effective_firmware"] == "UEFI_64"
    assert result["portability"]["dual_environment"]["status"] == "unknown"
    assert "virtio_net" in result["required_modules"]
    assert source == original
    with patch("forge.engine.ImageEngine.inspect", return_value=source), patch("forge.engine._guest") as guest, patch("forge.engine._run") as run:
        preserved = prepare_platform(Path("/tmp/arm.qcow2"), source, profile, False, lambda _: None)
    guest.assert_not_called()
    run.assert_not_called()
    assert verify_platform(source, profile, receipt=preserved)["ready"]


@pytest.mark.parametrize("mutation,expected", [
    (lambda source: source["boot"].pop("architecture"), "ARM64 UEFI"),
    (lambda source: source["boot"].update(efi_loaders=[]), "ARM64 UEFI"),
    (lambda source: source["boot"].update(efi_loaders=[{"architecture": "x86_64"}]), "ARM64 UEFI"),
    (lambda source: source["boot"].update(supported_firmware=["BIOS"]), "ARM64 UEFI"),
    (lambda source: next(iter(source["platform"]["kernels"].values())).update(config={}), "CONFIG_ARM64"),
    (lambda source: next(iter(source["platform"]["kernels"].values()))["config"].update(CONFIG_EFI_STUB="m"), "CONFIG_EFI_STUB"),
    (lambda source: next(iter(source["platform"]["kernels"].values()))["initrd_modules"].remove("virtio_net"), "virtio_net"),
])
def test_arm_preservation_missing_or_conflicting_evidence_fails_closed(mutation, expected):
    source = arm_image()
    mutation(source)
    result = assess_portability(source, options(source="vm"))
    assert not result["ready"]
    assert any(expected in error for error in result["blockers"])


def test_arm_preservation_blocks_foreign_kernel_and_unverified_hardware_target():
    source = arm_image()
    foreign = deepcopy(next(iter(source["platform"]["kernels"].values())))
    foreign["config"] = {"CONFIG_X86_64": "y"}
    source["platform"]["kernels"]["foreign"] = foreign
    assert any("targets x86_64" in error for error in plan_platform(source, options())["blockers"])
    result = plan_platform(arm_image(), options(target="bare_metal", boot_attachment="iscsi", network_attachment="vfio"))
    assert not result["ready"]
    assert any("CONFIG_ACPI" in error for error in result["blockers"])


@pytest.mark.parametrize("network,nic,driver", [("vfio", "mlx5_core", "mlx5_core"),
                                              ("paravirtualized", None, "virtio_net")])
def test_arm_hardware_preservation_uses_existing_firmware_discovery_evidence(network, nic, driver):
    source = arm_image()
    for kernel in source["platform"]["kernels"].values():
        kernel["config"].update(CONFIG_ACPI="y", CONFIG_PCI="y")
    profile = options(target="bare_metal", boot_attachment="iscsi", network_attachment=network, nic_driver=nic)
    result = plan_platform(source, profile)
    # Local-root-only evidence cannot pass a mandatory firmware-iSCSI target.
    assert not result["ready"]
    assert not any("ARM bare-metal" in error or "CONFIG_ACPI" in error for error in result["blockers"])
    assert any("firmware" in error.lower() for error in result["blockers"])
    source["platform"]["boot_files"]["/boot/loader/entries/test.conf"] = source["platform"]["boot_files"]["/boot/loader/entries/test.conf"].replace(
        " ro\n", " ro netroot=iscsi rd.iscsi.firmware=1\n")
    result = plan_platform(source, profile)
    assert result["ready"], result["blockers"]
    assert driver in result["required_modules"]
    if network == "paravirtualized":
        assert result["nic_drivers"] == [] and "virtio_pci" in result["required_modules"]
        next(iter(source["platform"]["kernels"].values()))["initrd_modules"].remove("virtio_net")
        assert not plan_platform(source, profile)["ready"]
    assert result["experimental"] and not result["provider_supported"]
    assert result["portability"]["root_transport"] == "optional_firmware_iscsi"
    next(iter(source["platform"]["kernels"].values()))["initrd_iscsi_userspace"] = False
    assert not plan_platform(source, profile)["ready"]


@pytest.mark.parametrize("network,mode,shape", [
    ("paravirtualized", "PARAVIRTUALIZED", "VM.Standard.E5.Flex"),
    ("accelerated", "ACCELERATEDPV", "VM.Standard.E6.Ax.Flex"),
    ("paravirtualized", "CUSTOM", "VM.Standard.E5.Flex"),
    ("accelerated", "CUSTOM", "VM.Standard.E6.Ax.Flex"),
])
def test_vm_to_vm_preserve_assesses_destination_without_a_driver_conversion(monkeypatch, network, mode, shape):
    source = image()
    before = deepcopy(source)
    profile = options(source="vm", network_attachment=network)
    config = OciConfig(guest={"prepare": False}, capabilities={
        "Compute.LaunchMode": {"default_value": mode},
        "Network.AttachmentType": {"default_value": "ACCELERATEDPV" if network == "accelerated" else "PARAVIRTUALIZED"}},
        import_options={"shape_compatibility": [{"shape": shape}]})
    preview = plan_platform(source, profile, oci_config=config.model_dump())
    assert preview["ready"], preview["blockers"]
    assert {"virtio_net", "virtio_pci"} <= set(preview["required_modules"])
    assert "nvme" not in preview["required_modules"] and "mlx5_core" not in preview["required_modules"]
    assert preview["fstab_changes"] == [] and preview["packages"] == []
    assert not preview["boot_tested"]
    # Isolate unrelated OCI guest prerequisites while keeping real platform and
    # shape checks: the standalone preview and combined plan must agree.
    monkeypatch.setattr("forge.oci_guest.plan_guest", lambda *a, **kw: {"changes": [], "warnings": [], "blockers": []})
    combined = compatibility_plan(source, config, platform_migration=profile)
    assert combined["ready_to_build"], combined["blockers"]
    assert source == before


@pytest.mark.parametrize("network,wrong_mode", [("paravirtualized", "ACCELERATEDPV"),
                                               ("accelerated", "PARAVIRTUALIZED")])
def test_preserve_preview_rejects_conflicting_preferred_launch_mode(network, wrong_mode):
    config = OciConfig(guest={"prepare": False}, capabilities={
        "Compute.LaunchMode": {"default_value": wrong_mode},
        "Network.AttachmentType": {"default_value": "ACCELERATEDPV" if network == "accelerated" else "PARAVIRTUALIZED"}})
    result = plan_platform(image(), options(source="vm", network_attachment=network), oci_config=config.model_dump())
    assert not result["ready"]
    assert any("Compute.LaunchMode" in message for message in result["blockers"])


@pytest.mark.parametrize("driver", ["virtio_net", "virtio_pci", "virtio_scsi", "xfs", "dm_mod"])
def test_missing_target_or_root_driver_cannot_be_preserved(driver):
    source = image()
    kernel = source["platform"]["kernels"][KERNEL]
    kernel["initrd_modules"].remove(driver)
    assert any(driver in error for error in assess_portability(source, options())["blockers"])
    kernel["builtin"].append(driver)
    assert assess_portability(source, options())["ready"]


def test_target_vm_does_not_require_unused_hardware_drivers_or_dual_support():
    source = image("root=/dev/mapper/ocivolume-root ro")
    kernel = source["platform"]["kernels"][KERNEL]
    for name in ["mlx5_core", "iscsi_tcp", "iscsi_ibft", "nvme", "nvme_core", "ahci"]:
        kernel["modules"].remove(name)
        kernel["initrd_modules"].remove(name)
    kernel["initrd_iscsi_userspace"] = False
    result = assess_portability(source, options())
    assert result["ready"], result["blockers"]
    assert result["dual_environment"]["status"] == "unknown"


@pytest.mark.parametrize("argument", ["rd.neednet=1", "rd.neednet=yes", "rd.neednet", "ip=dhcp", "ip=ibft",
                                       "netroot=iscsi:192.0.2.1::::iqn.example", "root=/dev/nfs", "root=iscsi:example"])
def test_explicit_network_or_remote_root_is_not_optional(argument):
    source = image("root=/dev/mapper/ocivolume-root ro netroot=iscsi rd.iscsi.firmware=1 " + argument)
    result = assess_portability(source, options())
    assert not result["ready"]
    assert result["root_transport"] == "mandatory_network"


def test_embedded_cmdline_is_checked_and_cannot_override_the_root():
    source = image()
    source["platform"]["kernels"][KERNEL]["portability"]["embedded_cmdline"]["etc/cmdline.d/95-root.conf"] = "root=/dev/sdb3 rd.neednet=1"
    assert not assess_portability(source, options())["ready"]


def test_absent_archive_or_completion_proof_is_unknown_not_assumed_ready():
    for mutation in (lambda kernel: kernel["portability"].update(iscsi_local_root_completion=False),
                     lambda kernel: kernel.update(initrd_modules=None, portability={"version": 1, "readable": False}),
                     lambda kernel: kernel["portability"].update(lvm_userspace=False)):
        source = image()
        mutation(source["platform"]["kernels"][KERNEL])
        result = assess_portability(source, options())
        assert result["status"] == "unknown", result
        assert not result["ready"]


def test_every_installed_kernel_must_have_target_coverage():
    source = image()
    old = "5.14.0-old.x86_64"
    kernel = deepcopy(source["platform"]["kernels"][KERNEL])
    kernel["modules"].remove("virtio_net")
    kernel["initrd"] = f"/boot/initramfs-{old}.img"
    source["platform"]["portability"]["hashes"]["/boot/vmlinuz-" + old] = "sha256:" + "d" * 64
    source["platform"]["portability"]["hashes"][kernel["initrd"]] = "sha256:" + "a" * 64
    source["platform"]["kernels"][old] = kernel
    source["platform"]["boot_files"]["/boot/loader/entries/old.conf"] = source["platform"]["boot_files"]["/boot/loader/entries/test.conf"].replace(KERNEL, old)
    result = assess_portability(source, options())
    assert not result["ready"]
    assert any(old in error and "virtio_net" in error for error in result["blockers"])


@pytest.mark.parametrize("replacement", ["/dev/mapper/not-on-this-disk", "/dev/sda3", "UUID=wrong-root"])
def test_looks_stable_is_not_actual_local_root_evidence(replacement):
    source = image("root=" + replacement)
    assert not assess_portability(source, options())["ready"]


def test_boot_entry_must_use_the_inspected_kernel_and_archive():
    source = image()
    path = "/boot/loader/entries/test.conf"
    source["platform"]["boot_files"][path] = source["platform"]["boot_files"][path].replace("initrd /initramfs-", "initrd /old/initramfs-")
    assert any("paths" in error for error in assess_portability(source, options())["blockers"])


def test_bls_optional_tuned_initrd_requires_observed_empty_environment():
    source = image()
    path = "/boot/loader/entries/test.conf"
    source["platform"]["boot_files"][path] = source["platform"]["boot_files"][path].replace(f"initrd /initramfs-{KERNEL}.img", f"initrd /initramfs-{KERNEL}.img $tuned_initrd")
    assert not assess_portability(source, options())["ready"]
    source["platform"]["boot_environment"] = {"tuned_initrd": ""}
    assert assess_portability(source, options())["ready"]
    source["platform"]["boot_environment"]["tuned_initrd"] = "/uninspected.img"
    assert not assess_portability(source, options())["ready"]


def test_legacy_grub_kernel_initrd_pair_is_checked_without_execution():
    source = image("root=UUID=" + ROOT_UUID)
    source["platform"]["generated_grub"]["/boot/grub2/grub.cfg"] = f"menuentry 'Test' {{\n linux /vmlinuz-{KERNEL} root=UUID={ROOT_UUID}\n initrd /initramfs-{KERNEL}.img\n}}\n"
    assert assess_portability(source, options())["ready"]
    source["platform"]["generated_grub"]["/boot/grub2/grub.cfg"] = f"linux /vmlinuz-{KERNEL} root=UUID={ROOT_UUID}\n"
    assert not assess_portability(source, options())["ready"]


def test_hardware_target_accepts_existing_firmware_discovery_without_new_flags():
    result = assess_portability(image(), options(target="bare_metal", boot_attachment="iscsi", network_attachment="vfio"))
    assert result["ready"], result["blockers"]
    assert "mlx5_core" in result["required_modules"]
    assert "nvme" not in result["required_modules"]


def test_bootstrap_is_an_alternative_to_unbound_network_profile_but_not_a_guess():
    source = image()
    facts = source["platform"]["portability"]
    facts["network_direct_ready"] = False
    assert assess_portability(source, options())["status"] == "unknown"
    facts["network_bootstrap"] = {"ready": True, "evidence": ["Verified Oracle datasource new-instance network path."]}
    assert assess_portability(source, options())["ready"]
    assert not assess_portability(source, options(), target_provider="generic")["ready"]
    facts["network_blockers"] = ["NetworkManager is masked."]
    assert not assess_portability(source, options())["ready"]


def test_optional_iscsi_blacklist_and_wrong_lvm_activation_are_not_ignored():
    for words in ("rd.driver.blacklist=iscsi_tcp", "rd.lvm.lv=other/root", "rd.lvm.vg=other", "rd.lvm=0"):
        source = image("root=/dev/mapper/ocivolume-root ro netroot=iscsi rd.iscsi.firmware=1 " + words)
        assert not assess_portability(source, options())["ready"]
    source = image()
    source["platform"]["blacklisted_modules"] = ["iscsi_ibft"]
    assert not assess_portability(source, options())["ready"]


def test_empty_hash_manifest_is_unknown_and_cannot_create_valid_receipt():
    source = image()
    source["platform"]["portability"]["hashes"] = {}
    result = assess_portability(source, options())
    assert result["status"] == "unknown"
    assert not verify_platform(source, options(), receipt={"preserved_files": {}})["ready"]


def test_identical_duplicate_swap_entries_are_retained_as_warning():
    source = image()
    entry = {"source": "/.swapfile", "filesystem": "swap", "mountpoint": "none", "options": "sw", "preserve": True}
    source["platform"]["fstab"]["entries"] += [entry, deepcopy(entry)]
    result = assess_portability(source, options())
    assert result["ready"]
    assert any("duplicate swap" in warning for warning in result["warnings"])


def test_preserve_preview_cannot_hide_oci_guest_rewrites():
    config = {"guest": {"prepare": True}, "capabilities": {
        "Storage.BootVolumeType": {"default_value": "PARAVIRTUALIZED"},
        "Network.AttachmentType": {"default_value": "PARAVIRTUALIZED"},
        "Compute.Firmware": {"default_value": "UEFI_64"}}}
    result = plan_platform(image(), options(), oci_config=config)
    assert any("guest preparation to be disabled" in error for error in result["blockers"])


def test_manifest_fingerprints_symlink_contents_and_masked_network_cannot_be_overridden():
    class Guest:
        def __init__(self):
            self.contents = {"/boot/grub2/grubenv": b"kernelopts=one"}
            self.links = {"/boot/grub2/grubenv": "/boot/efi/EFI/vendor/grubenv"}
        def lvs(self): return []
        def is_symlink(self, path): return path in self.links
        def readlink(self, path): return self.links[path]
        def is_file(self, path): return path in self.contents
        def glob_expand(self, pattern): return []
        def checksum(self, kind, path): return hashlib.sha256(self.contents[path]).hexdigest()
        def filesize(self, path): return len(self.contents[path])
        def read_file(self, path): return self.contents[path]
    g = Guest()
    evidence = {"boot_environment_paths": ["/boot/grub2/grubenv"]}
    base = {"network_backend": "NetworkManager", "network_ready": True, "network_files": []}
    with patch("forge.cloud_bootstrap.inspect_bootstrap", return_value={"ready": True, "files": []}):
        before = inspect_portability(g, [], evidence, base)
        g.contents["/boot/grub2/grubenv"] = b"kernelopts=two"
        after = inspect_portability(g, [], evidence, base)
        assert before["hashes"]["/boot/grub2/grubenv"] != after["hashes"]["/boot/grub2/grubenv"]
        g.links["/etc/systemd/system/NetworkManager.service"] = "/dev/null"
        after = inspect_portability(g, [], evidence, base)
        assert after["network_blockers"]
        assert not after["network_direct_ready"]


@pytest.mark.parametrize("path,content", [
    ("/etc/NetworkManager/system-connections/local.nmconnection", "[connection]\nautoconnect=false\n"),
    ("/etc/sysconfig/network-scripts/ifcfg-generic", "BOOTPROTO=dhcp\nONBOOT=no\n")])
def test_direct_network_requires_automatic_profile_start(path, content):
    class Guest:
        def lvs(self): return []
        def is_symlink(self, name): return False
        def is_file(self, name): return name == path
        def glob_expand(self, pattern): return []
        def checksum(self, kind, name): return hashlib.sha256(content.encode()).hexdigest()
        def filesize(self, name): return len(content)
        def read_file(self, name): return content.encode()
    with patch("forge.cloud_bootstrap.inspect_bootstrap", return_value={"ready": False, "files": []}):
        result = inspect_portability(Guest(), [], {}, {"network_backend": "NetworkManager", "network_ready": True, "network_files": [path]})
    assert not result["network_direct_ready"]


class NetworkPolicyGuest:
    def __init__(self, files, links=None):
        self.files, self.links = files, links or {}
    def lvs(self): return []
    def is_symlink(self, path): return path in self.links
    def readlink(self, path): return self.links[path]
    def is_file(self, path): return path in self.files
    def is_dir(self, path): return False
    def glob_expand(self, pattern):
        return [path for path in self.files.keys() | self.links.keys() if fnmatch.fnmatchcase(path, pattern)]
    def checksum(self, kind, path): return hashlib.sha256(self.files[path].encode()).hexdigest()
    def filesize(self, path): return len(self.files[path].encode())
    def read_file(self, path): return self.files[path]
    def inspect_get_major_version(self, root): return 26
    def inspect_get_minor_version(self, root): return 4


# Exact defaults from Ubuntu network-manager_1.54.3-2ubuntu3.1_arm64.deb.
UBUNTU_NM_POLICIES = {
    "/etc/NetworkManager/NetworkManager.conf": "[main]\nplugins=ifupdown,keyfile\n\n[ifupdown]\nmanaged=false\n\n[device]\nwifi.scan-rand-mac-address=no\n",
    "/usr/lib/NetworkManager/conf.d/10-globally-managed-devices.conf": "[keyfile]\nunmanaged-devices=*,except:type:wifi,except:type:gsm,except:type:cdma\n",
}


def managed_network_facts(backend, *, iscsi=True, mutate=None, links=None):
    from forge.oci_guest import _network_files, inspect_guest
    files = {**_network_files(backend, iscsi=iscsi), **UBUNTU_NM_POLICIES,
             "/usr/sbin/NetworkManager": "binary", "/usr/bin/networkctl": "binary",
             "/etc/systemd/system/multi-user.target.wants/systemd-networkd.service": "enabled"}
    if backend == "netplan":
        files["/usr/sbin/netplan"] = "binary"
    elif backend == "NetworkManager":
        files["/etc/systemd/system/multi-user.target.wants/NetworkManager.service"] = "enabled"
    if mutate:
        mutate(files)
    guest = NetworkPolicyGuest(files, links)
    base = inspect_guest(guest, "/dev/root", [], [])
    with patch("forge.cloud_bootstrap.inspect_bootstrap", return_value={"version": 1, "ready": False, "files": []}):
        facts = inspect_portability(guest, [], {}, base)
    return guest, base, facts


@pytest.mark.parametrize("backend", ["netplan", "networkd"])
@pytest.mark.parametrize("iscsi", [False, True])
def test_managed_networkd_profiles_ignore_only_inactive_root_nm_policy(backend, iscsi):
    guest, base, facts = managed_network_facts(backend, iscsi=iscsi)
    assert base["network_ready"] and facts["network_direct_ready"]
    assert not facts["network_blockers"]
    for path in UBUNTU_NM_POLICIES:
        assert facts["hashes"][path] == "sha256:" + hashlib.sha256(guest.files[path].encode()).hexdigest()
    assert base["iscsi_network_handover"] is iscsi


@pytest.mark.parametrize("backend", ["netplan", "networkd"])
def test_fresh_managed_network_evidence_passes_oci_validation_without_projection(backend):
    from test_oci_guest import arm_inspected, config
    from forge.oci_guest import plan_guest
    _, base, facts = managed_network_facts(backend)
    source = arm_inspected()
    source["os"]["distro"] = "ubuntu"
    for key in ("network_backend", "network_ready", "network_files", "iscsi_network_handover"):
        source["oci_evidence"][key] = base[key]
    source["platform"] = {"portability": facts}
    assert not plan_guest(source, config(prepare=False))["blockers"]
    facts["network_blockers"] = ["The network renderer service is masked: /etc/systemd/system/systemd-networkd.service"]
    blocked = plan_guest(source, config(prepare=False))
    assert any("Existing network initialization" in error for error in blocked["blockers"])
    assert facts["network_blockers"][0] in blocked["blockers"]


@pytest.mark.parametrize("backend", ["netplan", "networkd"])
def test_networkd_near_matches_and_competing_renderer_remain_unverified(backend):
    from forge.oci_guest import _network_files
    path = next(iter(_network_files(backend)))
    def altered(files):
        files[path] = files[path].replace('name: "e*"', 'name: "eth9"').replace('Name=en* eth*', 'Name=eth9')
    _, _, facts = managed_network_facts(backend, mutate=altered)
    assert not facts["network_direct_ready"]
    assert facts["network_blockers"]
    def competing(files):
        files["/etc/systemd/system/multi-user.target.wants/NetworkManager.service"] = "enabled"
        for policy in UBUNTU_NM_POLICIES:
            files[policy] = "# no unmanaged-device settings\n"
    _, _, facts = managed_network_facts(backend, mutate=competing)
    assert not facts["network_direct_ready"]
    assert any("Competing NetworkManager" in error for error in facts["network_blockers"])


@pytest.mark.parametrize("backend", ["netplan", "networkd"])
def test_inactive_root_nm_exception_requires_enabled_networkd(backend):
    def disabled(files):
        files.pop("/etc/systemd/system/multi-user.target.wants/systemd-networkd.service")
    _, _, facts = managed_network_facts(backend, mutate=disabled)
    assert not facts["network_direct_ready"] and facts["network_blockers"]


def test_netplan_nm_renderer_multiple_profiles_and_active_nm_keep_policy_checks():
    path = "/etc/netplan/90-cloud-image-forge-oci.yaml"
    def nm_renderer(files): files[path] = files[path].replace("renderer: networkd", "renderer: NetworkManager")
    def extra_profile(files): files["/etc/netplan/99-other.yaml"] = "network: {}\n"
    for mutate in (nm_renderer, extra_profile):
        _, _, facts = managed_network_facts("netplan", mutate=mutate)
        assert not facts["network_direct_ready"] and facts["network_blockers"]
    _, base, facts = managed_network_facts("NetworkManager")
    assert base["network_backend"] == "NetworkManager"
    assert not facts["network_direct_ready"]
    assert any("unmanaged-device policy" in error for error in facts["network_blockers"])


@pytest.mark.parametrize("backend,service", [("netplan", "systemd-networkd.service"),
                                           ("networkd", "systemd-networkd.service"),
                                           ("NetworkManager", "NetworkManager.service")])
@pytest.mark.parametrize("override", [False, True])
def test_renderer_masks_and_dropins_still_block_with_installed_initrd_nm(backend, service, override):
    path = "/etc/systemd/system/" + service
    def mutate(files):
        if override: files[path + ".d/override.conf"] = "[Service]\nExecStart=/bin/false\n"
    _, _, facts = managed_network_facts(backend, mutate=mutate, links={} if override else {path: "/dev/null"})
    assert not facts["network_direct_ready"]
    assert any("drop-ins" in error if override else "masked" in error for error in facts["network_blockers"])


class ArchiveGuest:
    def __init__(self, hook=HOOK):
        self.files = {"usr/lib/dracut/modules.txt": "systemd\ndracut-systemd\niscsi\nnetwork-manager\nlvm\n",
                      "usr/lib/dracut/hooks/cmdline/90-parse-iscsiroot.sh": hook,
                      "usr/lib/systemd/system/initrd-root-device.target": "[Unit]\n",
                      "usr/sbin/lvm": "binary", "etc/cmdline.d/00-btrfs.conf": "rd.driver.pre=btrfs\n"}

    def initrd_list(self, path):
        return list(self.files)

    def initrd_cat(self, path, member):
        return self.files[member].encode()


def test_archive_proof_reads_real_hook_instead_of_installed_package_or_comments():
    result = inspect_archive(ArchiveGuest(), "/boot/initramfs.img")
    assert result["readable"] and result["iscsi_local_root_completion"]
    assert result["lvm_userspace"]
    assert not _local_root_completion("# " + HOOK.replace("\n", "\n# "))
    assert not _local_root_completion(HOOK.replace(" || ", " && "))
    assert not _local_root_completion(HOOK + 'echo false > "$hookdir"/initqueue/finished/iscsi_started.sh\n')
    assert not inspect_archive(ArchiveGuest(HOOK.replace(" || ", " && ")), "/boot/initramfs.img")["iscsi_local_root_completion"]


def test_archive_mount_references_are_bounded_and_omit_credentials():
    guest = ArchiveGuest()
    guest.files["etc/fstab"] = "# copied configuration\nUUID=old-root / ext4 defaults 0 1\n//server/share /mnt/share cifs password=not-for-output 0 0\n"
    result = inspect_archive(guest, "/boot/initramfs.img")
    assert result["readable"] and result["embedded_fstab_present"]
    assert result["embedded_mounts"][0] == {"source": "UUID=old-root", "mountpoint": "/", "filesystem": "ext4"}
    assert "not-for-output" not in json.dumps(result)
    guest.files["etc/fstab"] = "UUID=bad / ext4\n"
    assert not inspect_archive(guest, "/boot/initramfs.img")["readable"]
    guest.files["etc/fstab"] = r"UUID=bad /\012 ext4 defaults" + "\n"
    assert not inspect_archive(guest, "/boot/initramfs.img")["readable"]


def test_archive_read_error_and_unsafe_members_fail_closed():
    g = ArchiveGuest()
    with patch.object(g, "initrd_cat", side_effect=RuntimeError("unsupported compression")):
        assert not inspect_archive(g, "/boot/initramfs.img")["readable"]
    g.files["../escape"] = "text"
    assert not inspect_archive(g, "/boot/initramfs.img")["readable"]
    g = ArchiveGuest()
    with patch.object(g, "initrd_cat", side_effect=AttributeError("optional API unavailable")):
        assert not inspect_archive(g, "/boot/initramfs.img")["readable"]
    for number in range(9):
        g.files[f"usr/lib/dracut/hooks/cmdline/{number}-parse-iscsiroot.sh"] = HOOK
    assert not inspect_archive(g, "/boot/initramfs.img")["readable"]


def test_stable_lvm_aliases_require_actual_lv_inventory_and_escape_hyphens():
    class Guest:
        def lvs(self):
            return ["/dev/vg-name/root-lv"]
    result = inspect_local_devices(Guest(), [{"device": "/dev/vg-name/root-lv"}, {"device": "/dev/mapper/unrelated"}])
    assert "/dev/mapper/vg--name-root--lv" in result[0]["aliases"]
    assert result[0]["is_lv"]
    assert not result[1]["is_lv"]


def test_preservation_does_not_open_writable_guest_or_execute_commands_and_records_baseline():
    source = image()
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "image.qcow2"
        path.write_bytes(b"test image bytes")
        before = hashlib.sha256(path.read_bytes()).hexdigest()
        with patch("forge.engine.ImageEngine.inspect", return_value=source) as inspect, patch("forge.engine._guest") as guest, patch("forge.engine._run") as run:
            result = prepare_platform(path, source, options(), False, lambda _: None)
        inspect.assert_called_once_with(path, include_editor=False)
        guest.assert_not_called()
        run.assert_not_called()
        assert hashlib.sha256(path.read_bytes()).hexdigest() == before
    assert result["preserved_files"] == source["platform"]["portability"]["hashes"]
    assert result["_inspection"] is source
    assert verify_platform(source, options(), receipt=result)["ready"]
    changed = deepcopy(source)
    changed["platform"]["portability"]["hashes"]["/etc/fstab"] = "sha256:" + "c" * 64
    assert not verify_platform(changed, options(), receipt=result)["ready"]
    changed = deepcopy(source)
    changed["platform"]["portability"]["hashes"]["/etc/cloud/cloud-init.disabled"] = "sha256:new"
    assert not verify_platform(changed, options(), receipt=result)["ready"]


def test_preservation_rechecks_work_after_explicit_edits_and_refuses_missing_receipt():
    source, changed = image(), image()
    changed["platform"]["kernels"][KERNEL]["modules"].remove("virtio_net")
    with patch("forge.engine.ImageEngine.inspect", return_value=changed), patch("forge.engine._guest") as guest:
        with pytest.raises(EngineError, match="cannot be preserved"):
            prepare_platform(Path("/tmp/test.qcow2"), source, options(), False, lambda _: None)
        guest.assert_not_called()
    assert not verify_platform(source, options(), receipt={})["ready"]


def test_older_inspection_requests_refresh_and_preserve_rejects_write_toggles():
    source = image()
    del source["platform"]["portability"]
    assert any("Refresh inspection" in item for item in plan_platform(source, options())["blockers"])
    assert not plan_platform(image(), options(configure_network=True))["ready"]


def test_dracut110_var_hook_is_verified_and_conflicting_legacy_hook_blocks():
    guest = ArchiveGuest()
    old = "usr/lib/dracut/hooks/cmdline/90-parse-iscsiroot.sh"
    new = "var/lib/dracut/hooks/cmdline/90-parse-iscsiroot.sh"
    guest.files[new] = guest.files.pop(old)
    assert inspect_archive(guest, "/boot/initramfs.img")["iscsi_local_root_completion"]
    guest.files[old] = HOOK.replace(" || ", " && ")
    assert not inspect_archive(guest, "/boot/initramfs.img")["iscsi_local_root_completion"]
