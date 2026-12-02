"""The alternate boot entry must preserve a working fallback and load real modules."""
from contextlib import contextmanager
from copy import deepcopy
import gzip
import hashlib
from pathlib import Path
import stat
from unittest.mock import patch

import pytest

from forge import legacy_virtio as legacy
from forge.platform import plan_platform, prepare_platform, verify_platform
from test_initramfs import cpio


VERSION = "2.6.18-398.el5"
ROOT = "/dev/VolGroup00/LogVol00"
GRUB = "/boot/grub/grub.conf"
INITRD = "/boot/initrd-" + VERSION + ".img"
ALTERNATE = "/boot/initrd-" + VERSION + legacy.SUFFIX
MENU = ("default=0\ntimeout=5\nhiddenmenu\ntitle CentOS\n    root (hd0,0)\n"
        f"    kernel /vmlinuz-{VERSION} ro root={ROOT}\n    initrd /initrd-{VERSION}.img\n")
NASH = (b"#!/bin/nash\nhotplug\nmkblkdevs\nlvm vgchange -ay VolGroup00\nmkrootdev -t ext3 -o defaults,ro "
        + ROOT.encode() + b"\nmount /sysroot\nswitchroot\n")
BOOT = {"mode": "bios", "grub_legacy": {"device": "/dev/sda1", "config": "/grub/grub.conf"}}
PARTITIONS = [{"device": "/dev/sda1", "mountpoint": "/boot"}]
OPTIONS = {"enabled": True, "source": "vm", "target": "vm", "strategy": "reconfigure",
           "boot_attachment": "virtio_blk_legacy", "network_attachment": "paravirtualized",
           "configure_network": True}


def archive(init=NASH, extras=(), init_name="init", mode=0o755):
    return gzip.compress(cpio([(init_name, init, stat.S_IFREG | mode), ("lib", b"", stat.S_IFDIR | 0o755),
                               ("bin/nash", b"nash", stat.S_IFREG | 0o755), ("lib/ext3.ko", b"ext3"), *extras]))


class Guest:
    def __init__(self):
        self.files = {GRUB: MENU.encode(), INITRD: archive(), "/boot/vmlinuz-" + VERSION: b"kernel",
                      "/etc/sysconfig/network": b"NETWORKING=yes\n",
                      legacy.IFCFG: b"DEVICE=eth0\nBOOTPROTO=dhcp\nONBOOT=yes\nHWADDR=00:11:22:33:44:55\n",
                      legacy.MODPROBE: b"alias eth0 e1000\nalias scsi_hostadapter ata_piix\n"}
        base = f"/lib/modules/{VERSION}/"
        elf = b"\x7fELF\x02\x01" + bytes(10) + b"\x01\x00\x3e\x00" + b"vermagic=" + VERSION.encode() + b" "
        deps = []
        aliases = {"virtio_pci": b"pci:v00001AF4d*sv*sd*bc*sc*i*", "virtio_blk": b"virtio:d00000002v*",
                   "virtio_net": b"virtio:d00000001v*"}
        for name in (*legacy.DISK_MODULES, legacy.NIC_MODULE):
            path = base + "kernel/" + name + ".ko"
            deps.append(path + (": " + base + "kernel/virtio.ko" if name == "virtio_blk" else ":"))
            self.files[path] = elf + name.encode() + b"\x00alias=" + aliases.get(name, b"") + b"\x00"
        self.files[base + "modules.dep"] = "\n".join(deps).encode()
        self.symlinks = set()

    def exists(self, path): return path in self.files
    def is_file(self, path): return path in self.files
    def is_symlink(self, path): return path in self.symlinks
    def filesize(self, path): return len(self.files[path])
    def pread(self, path, size, offset): return self.files[path][offset:offset+size]
    def checksum(self, algo, path): return hashlib.sha256(self.files[path]).hexdigest()
    def lvm_canonical_lv_name(self, root): return root
    def inspect_get_arch(self, root): return "x86_64"
    def inspect_get_major_version(self, root): return 5
    def statns(self, path): return {"st_nlink": 1, "st_uid": 0, "st_gid": 0, "st_mode": 0o100600}
    def chown(self, uid, gid, path): pass
    def upload(self, local, path): self.files[path] = Path(local).read_bytes()
    def write(self, path, data): self.files[path] = data
    def chmod(self, mode, path): pass

    def inspect(self):
        return {"os": {"arch": "x86_64"}, "boot": BOOT, "partitions": PARTITIONS,
                "platform": {"legacy_virtio": legacy.inspect_legacy_virtio(self, ROOT, PARTITIONS, BOOT)}}


def test_prepare_legacy_boot_menu_archive_and_network_are_verified_against_output(tmp_path):
    guest = Guest()
    before = guest.inspect()
    baseline = deepcopy(guest.files)
    closures = []

    @contextmanager
    def appliance(path, fmt, readonly=True):
        closures.append(readonly)
        yield guest

    with (patch("forge.engine._guest", appliance), patch("forge.engine._mount"), patch("forge.engine._roots", return_value=ROOT),
          patch("forge.engine.ImageEngine.inspect", side_effect=lambda *a, **kw: guest.inspect()),
          patch("forge.storage.plan_mounts", return_value={"ready": True})):
        receipt = prepare_platform(tmp_path / "work", before, OPTIONS, False, lambda _: None,
                                   target_provider="generic", inspected_work=True)
        assert closures == [True, False]
        after = receipt["_inspection"]
        assert after["platform"]["legacy_virtio"]["prepared"] and after["platform"]["legacy_virtio"]["network_ready"]
        assert verify_platform(after, OPTIONS, target_provider="generic", receipt=receipt)["ready"]
        assert guest.files[GRUB].decode().startswith(MENU.replace("default=0", "default=1"))
        assert guest.files[GRUB].decode().endswith(f"    initrd /initrd-{VERSION}{legacy.SUFFIX}\n")
        assert guest.files[INITRD] == baseline[INITRD]
        alternate = gzip.decompress(guest.files[ALTERNATE])
        assert b"insmod /lib/virtio_pci.ko\ninsmod /lib/virtio_blk.ko\nmkblkdevs" in alternate
        for module in legacy.DISK_MODULES:
            assert baseline[f"/lib/modules/{VERSION}/kernel/{module}.ko"] in alternate
        assert b"HWADDR" not in guest.files[legacy.IFCFG] and b"alias eth0 virtio_net" in guest.files[legacy.MODPROBE]
        assert b"alias scsi_hostadapter ata_piix" in guest.files[legacy.MODPROBE]
        closures.clear()
        second = prepare_platform(tmp_path / "work", after, OPTIONS, False, lambda _: None,
                                  target_provider="generic", inspected_work=True)
        assert second["legacy_virtio"] == receipt["legacy_virtio"] and closures == [True, False]
        assert guest.files[INITRD] == baseline[INITRD]
        guest.files[ALTERNATE] = baseline[INITRD]
        assert not verify_platform(guest.inspect(), OPTIONS, target_provider="generic", receipt=receipt)["ready"]


@pytest.mark.parametrize("case", ["menu", "foreign_module_path", "missing", "wrong_isa", "wrong_kernel", "modern_only", "reused_filename",
                                  "wrong_config_device", "archive_layout", "storage_anchor", "symlink",
                                  "pinned_device", "blacklist", "no_network", "foreign_root", "nonexecutable"])
def test_legacy_inspection_requires_real_files_and_unambiguous_evidence(case):
    guest, boot, root = Guest(), deepcopy(BOOT), ROOT
    path = f"/lib/modules/{VERSION}/kernel/virtio_blk.ko"
    if case == "menu": guest.files[GRUB] = MENU.replace("default=0", "default=saved").encode()
    if case == "foreign_module_path": guest.files[f"/lib/modules/{VERSION}/modules.dep"] += b"\n/lib/modules/other/kernel/virtio_blk.ko:"
    if case == "missing": del guest.files[path]
    if case == "wrong_isa": guest.files[path] = b"foreign architecture"
    if case == "wrong_kernel": guest.files[path] = guest.files[path].replace(VERSION.encode(), b"different")
    if case == "modern_only":
        pci = path.replace("virtio_blk", "virtio_pci")
        guest.files[pci] = guest.files[pci].replace(b"d*sv", b"d00001042sv")
    if case == "reused_filename": guest.files[ALTERNATE] = b"someone's existing archive"
    if case == "wrong_config_device": boot["grub_legacy"]["device"] = "/dev/sda3"
    if case == "archive_layout": guest.files[INITRD] = archive(extras=[("lib/virtio.ko", b"foreign")])
    if case == "storage_anchor": guest.files[INITRD] = archive(NASH.replace(b"mkblkdevs\n", b""))
    if case == "symlink": guest.symlinks.add("/boot/grub")
    if case == "pinned_device": guest.files[legacy.IFCFG] += b"IPADDR=192.0.2.100\n"
    if case == "blacklist": guest.files[legacy.MODPROBE] += b"blacklist virtio_net\n"
    if case == "no_network": guest.files["/etc/sysconfig/network"] = b"NETWORKING=no\n"
    if case == "foreign_root": root = "/dev/other/lv"
    if case == "nonexecutable": guest.files[INITRD] = archive(mode=0o644)
    evidence = legacy.inspect_legacy_virtio(guest, root, PARTITIONS, boot)
    assert evidence["errors"]


def test_repeated_dot_prefix_on_init_is_patched():
    guest = Guest()
    guest.files[INITRD] = archive(init_name="././init")
    evidence = {}
    edits = legacy._state(guest, ROOT, PARTITIONS, BOOT, evidence, collect_writes=True)
    assert b"insmod /lib/virtio_blk.ko\nmkblkdevs" in gzip.decompress(edits[ALTERNATE])


@pytest.mark.parametrize("provider,firmware,network,serial,strategy,configure", [
    ("oci", False, "paravirtualized", False, "reconfigure", True),
    ("generic", True, "paravirtualized", False, "reconfigure", True),
    ("generic", False, "accelerated", False, "reconfigure", True),
    ("generic", False, "paravirtualized", True, "reconfigure", True),
    ("generic", False, "paravirtualized", False, "preserve", False),
    ("generic", False, "paravirtualized", False, "reconfigure", False),
])
def test_legacy_profile_options_fail_closed(provider, firmware, network, serial, strategy, configure):
    with patch("forge.storage.plan_mounts", return_value={"ready": True}):
        options = dict(OPTIONS, network_attachment=network, configure_serial_console=serial,
                       strategy=strategy, configure_network=configure)
        plan = plan_platform(Guest().inspect(), options, target_provider=provider, boot_migration={"enabled": firmware})
        assert not plan["ready"] and plan["blockers"]
