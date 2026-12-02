import gzip
import os
import select
import subprocess
import tarfile
import tty
from contextlib import ExitStack
from pathlib import Path

from forge import kernel_kit_uek6 as kit


def unpack_init(blob):
    raw = gzip.decompress(blob)
    offset = 0
    entries = {}
    devices = {}
    while True:
        assert raw[offset:offset + 6] == b"070701"
        fields = [int(raw[offset + i:offset + i + 8], 16) for i in range(6, 110, 8)]
        name_end = offset + 110 + fields[11]
        name = raw[offset + 110:name_end - 1].decode()
        start = (name_end + 3) & ~3
        if name == "TRAILER!!!":
            return entries, devices
        entries[name] = raw[start:start + fields[6]]
        if fields[1] & 0o170000 == 0o020000:
            devices[name] = tuple(fields[9:11])
        offset = (start + fields[6] + 3) & ~3


def test_native_init_connects_and_checks_iscsi_root_before_handover():
    modules = {"test": b"driver"}
    vm, vm_devices = unpack_init(kit.make_init(modules, b"busybox", b"lvm"))
    native, native_devices = unpack_init(kit.make_init(modules, b"busybox", b"lvm", b"firmware initiator"))
    assert vm_devices == {"dev/console": (5, 1)}
    assert native_devices == {**vm_devices, "dev/ttyS0": (4, 64)}
    assert "sbin/forge-boot-log" not in vm and "sbin/forge-boot-log" in native
    assert b'forge-boot-log "FAILED while $1"' in native["init"]
    assert "sbin/forge-ibft" not in vm and "sbin/iscsistart" not in vm
    assert native["sbin/iscsistart"] == b"firmware initiator"
    assert native["sbin/forge-ibft"] == Path(kit.__file__).with_name("el5_ibft.sh").read_bytes()
    stages = (b"Loading early network and storage drivers", b"insmod /mods/test.ko", b"/sbin/forge-load-nics", b"Starting firmware iSCSI discovery",
              b"/sbin/forge-ibft ||", b"Activating the LVM root", b"vgchange -ay", b"/sbin/forge-ibft --check-root",
              b"Mounting the verified", b"mount -t ext3", b"cp -a /dev/.", b"/root/dev/.forge-ibft-mac",
              b"if [ -s /tmp/forge-ibft-dhcp ]", b"/root/dev/.forge-ibft-dhcp", b"Starting CentOS init", b"switch_root")
    positions = [native["init"].index(stage) for stage in stages]
    assert positions == sorted(positions)


def test_native_driver_loader_matches_pci_id_and_preserves_dependency_order(tmp_path):
    # mlx4 advertises PCI IDs through its core module, unlike Intel's ixgbe.
    address = b"pci:v000015B3d00001003sv*sd*bc*sc*i*"
    bits = {"mlx4_core": b"\0alias=" + address + b"\0", "mlx4_en": b"ethernet",
            "mdio": b"dep", "dca": b"dep", "ixgbe": b"\0alias=pci:v00008086d00001563sv*sd*bc*sc*i*\0"}
    archive, _ = unpack_init(kit.make_init(bits, b"busybox", b"lvm", b"iscsistart"))
    assert all("mods/" + name + ".ko" in archive for name in bits)
    assert b"insmod /mods/ixgbe.ko" not in archive["init"]
    devices = tmp_path / "devices"
    (devices / "net").mkdir(parents=True)
    alias = devices / "net/modalias"
    script = archive["sbin/forge-load-nics"].decode().replace("/sys/bus/pci/devices", str(devices))
    script = script.replace("/sys/module/", str(tmp_path / "loaded") + "/").replace("/bin/busybox insmod", "echo")
    for handle, matches in (("15B3d00001003", ["mlx4_core", "mlx4_en"]),
                            ("8086d00001563", ["mdio", "dca", "ixgbe"]),
                            ("1AF4d00001041", [])):
        alias.write_text("pci:v0000" + handle + "sv00000000sd00000000bc02sc00i00\n")
        result = subprocess.run(["sh", "-c", script], check=True, capture_output=True, text=True)
        assert result.stdout.splitlines() == ["/mods/" + name + ".ko" for name in matches]


def test_boot_marker_reaches_serial_and_primary_consoles(tmp_path):
    script = kit.BOOT_LOG
    readers = []
    with ExitStack() as stack:
        for device in (b"/dev/ttyS0", b"/dev/console"):
            reader, writer = os.openpty()
            stack.callback(os.close, reader)
            stack.callback(os.close, writer)
            tty.setraw(writer)
            readers.append(reader)
            script = script.replace(device, os.fsencode(os.ttyname(writer)))
        helper = tmp_path / "forge-boot-log"
        helper.write_bytes(script)
        subprocess.run(["sh", str(helper), "FAILED while checking the root LUN"], check=True)
        for reader in readers:
            assert select.select([reader], [], [], 1)[0]
            assert os.read(reader, 256) == b"Forge initramfs: FAILED while checking the root LUN\n"


def test_el5_index_contains_case_distinct_netfilter_modules_and_native_nic():
    path = Path(kit.__file__).with_name("uek6-el5-depmod.tar.xz")
    assert kit.kernel_kit.digest(path) == kit.INDEX_SHA
    with tarfile.open(path) as indexes:
        deps = indexes.extractfile("modules.dep").read().decode().splitlines()
        aliases = indexes.extractfile("modules.alias").read().decode()
    names = [line.split(":", 1)[0] for line in deps]
    assert len(names) == len(set(names)) == 2895
    assert all(p.startswith(kit.MOD_PREFIX) for p in names)
    assert {Path(p).name for p in names} >= {"xt_rateest.ko", "xt_RATEEST.ko", "iscsi_ibft.ko"}
    dependencies = {kit.module_name(line.split(":")[0]): {kit.module_name(dep) for dep in line.split(":")[1].split()}
                    for line in deps}
    for driver in kit.NATIVE_PHYSICAL_NICS:
        assert kit.NATIVE_NIC_DEPENDENCIES[driver] == {driver} | dependencies[driver]
    assert any("v000015B3d0000101D" in line and line.endswith(" mlx5_core") for line in aliases.splitlines())
