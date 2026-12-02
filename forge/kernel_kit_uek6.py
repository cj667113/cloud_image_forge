"""Build the Oracle UEK6 x86_64 boot assets for CentOS 5."""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import lzma
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile

from . import kernel_kit

VERSION = "5.4.17-2136.338.4.2.el7uek.x86_64"
KERNEL = "vmlinuz-" + VERSION
INITRD = "initrd-" + VERSION + "-forge.img"
NATIVE_INITRD = "initrd-" + VERSION + "-forge-iscsi.img"
EFI_LOADER = "BOOTX64.EFI"
CONFIG = "config-" + VERSION
SYSTEM_MAP = "System.map-" + VERSION
DRIVERS = ("rtc_cmos", "virtio_pci", "virtio_scsi", "virtio_net", "sd_mod", "dm_mod", "crc32c_generic", "ext4")
ALL_BOOT_DRIVERS = frozenset((*DRIVERS, "virtio", "virtio_ring", "virtio_pci_modern_dev", "virtio_pci_legacy_dev",
                              "scsi_mod", "failover", "net_failover", "mbcache", "jbd2"))
NATIVE_PHYSICAL_NICS = ("mlx5_core", "mlx4_en", "bnxt_en", "i40e", "iavf", "ixgbe", "ixgbevf")
# Dependencies from the pinned UEK modules, including the transport for a VirtIO NIC.
NATIVE_NIC_DEPENDENCIES = {
    "mlx5_core": frozenset(("mlx5_core", "tls", "pci_hyperv_intf", "mlxfw", "psample")),
    "mlx4_en": frozenset(("mlx4_en", "mlx4_core")),
    "ixgbe": frozenset(("ixgbe", "mdio", "dca")),
    **{name: frozenset((name,)) for name in ("bnxt_en", "i40e", "iavf", "ixgbevf")},
    "virtio_net": frozenset(("virtio_net", "net_failover", "failover", "virtio_pci", "virtio",
                             "virtio_ring", "virtio_pci_modern_dev", "virtio_pci_legacy_dev")),
}
NATIVE_DRIVERS = (*NATIVE_PHYSICAL_NICS, "iscsi_ibft", "iscsi_tcp", *DRIVERS)
PHYSICAL_MODULES = frozenset().union(*(NATIVE_NIC_DEPENDENCIES[name] for name in NATIVE_PHYSICAL_NICS))
NATIVE_BOOT_DRIVERS = ALL_BOOT_DRIVERS | PHYSICAL_MODULES | {
    "iscsi_ibft", "iscsi_boot_sysfs", "iscsi_tcp", "scsi_transport_iscsi", "libiscsi", "libiscsi_tcp",
}
PACKAGES = {
    "uek6.rpm": (
        "https://yum.oracle.com/repo/OracleLinux/OL7/UEKR6/x86_64/getPackage/kernel-uek-" + VERSION + ".rpm",
        "e482464c9780c846b69f0ba164e1aeab3bc8195114de7e3455a647649b5ece3d",
    ),
    "iscsi.rpm": (
        "https://yum.oracle.com/repo/OracleLinux/OL5/latest/x86_64/getPackage/iscsi-initiator-utils-6.2.0.872-16.0.2.el5.x86_64.rpm",
        "1c4b84c9f01c123d058b592c878f7f3e7cc9793328880aeb28a23c71db18b734",
    ),
    "grub.deb": (
        "https://deb.debian.org/debian/pool/main/g/grub-efi-amd64-signed/grub-efi-amd64-signed_1+2.06+13+deb12u2_amd64.deb",
        "fbe2b28166a6dca8111bbf6a30d52d4781973c3a0440d8080f901e039b1f83f2",
    ),
    "bb.deb": kernel_kit.PACKAGES["bb.deb"], "lvm.rpm": kernel_kit.PACKAGES["lvm.rpm"],
}
INDEX_SHA = "f358c532bf76c4791771b985b80625042a225655f24452a8a4ed4b76dd149568"
MOD_PREFIX = "/lib/modules/" + VERSION + "/"

# Keep tty1 as the guest's preferred console for the EL5 SysV handover.
# Only explicit stage messages go to the serial console.
BOOT_LOG = br'''#!/bin/sh
for console in /dev/ttyS0 /dev/console; do
    if [ -c "$console" ]; then
        printf 'Forge initramfs: %s\n' "$1" > "$console" || :
    fi
done
'''


def module_name(path):
    return Path(path).stem.replace("-", "_")


def read_vendor(rpm, working, output):
    """Use ordinal spool files to retain case-distinct RPM entries on any build host."""
    pool = {}
    boot = {KERNEL, CONFIG, SYSTEM_MAP}
    converted = working / "rpm.tar"
    with converted.open("wb") as tar:
        subprocess.run(["bsdtar", "-cf", "-", "--format=gnutar", "@" + str(rpm)], stdout=tar, check=True)
    with tarfile.open(converted) as tar:
        for member in tar:
            if not member.isfile():
                continue
            path = member.name.removeprefix("./")
            if path.removeprefix("boot/") in boot and path.startswith("boot/"):
                (output / Path(path).name).write_bytes(tar.extractfile(member).read())
            if not path.startswith(MOD_PREFIX.lstrip("/")):
                continue
            name = path.removeprefix(MOD_PREFIX.lstrip("/"))
            data = tar.extractfile(member).read()
            if name.endswith(".ko.xz"):
                name = name.removesuffix(".xz")
                data = lzma.decompress(data)
                if not data.startswith(b"\x7fELF") or b"vermagic=" + VERSION.encode() + b" " not in data:
                    raise ValueError("Incorrect module version in " + name)
            if name in pool:
                raise ValueError("Duplicate module kit file " + name)
            dest = working / f"module-{len(pool)}"
            dest.write_bytes(data)
            pool[name] = dest
    return pool


def module_dependencies(data):
    field = re.search(rb"\x00depends=([^\x00]*)\x00", data)
    return [s.replace("-", "_") for s in field[1].decode().split(",") if s] if field else []


def add_legacy_indexes(pool, working):
    # Snapshot of plain-text indexes produced by CentOS 5 module-init-tools
    # "depmod -a <VERSION>" on the complete uncompressed Oracle RPM tree.
    # Ordering is meaningful to module/alias lookup. Ship the tested indexes
    # across worker architectures and validate their complete ELF dependency graph.
    indexes = Path(__file__).with_name("uek6-el5-depmod.tar.xz")
    if kernel_kit.digest(indexes) != INDEX_SHA:
        raise ValueError("Incorrect SHA-256 for the UEK6 EL5 module indexes.")
    with tarfile.open(indexes, "r:xz") as tar:
        for member in tar:
            if not member.isfile() or not re.fullmatch(r"modules\.[a-z0-9]+", member.name) or member.name in pool:
                raise ValueError("Unexpected UEK6 module index.")
            dest = working / member.name
            dest.write_bytes(tar.extractfile(member).read())
            pool[member.name] = dest
    modules = {name for name in pool if name.endswith(".ko")}
    seen = set()
    for line in pool["modules.dep"].read_text().splitlines():
        absolute, dependencies = line.split(":", 1)
        paths = [absolute, *dependencies.split()]
        if any(not p.startswith(MOD_PREFIX) or p[len(MOD_PREFIX):] not in modules for p in paths):
            raise ValueError("Unknown module in EL5 modules.dep.")
        name = absolute[len(MOD_PREFIX):]
        required = module_dependencies(pool[name].read_bytes())
        if name in seen or not set(required) <= {module_name(p) for p in paths[1:]}:
            raise ValueError("Incomplete or duplicate EL5 module dependencies for " + name)
        seen.add(name)
    if modules != seen or len(modules) != 2895:
        raise ValueError("UEK6 module inventory does not match the signed vendor RPM.")


def early_modules(pool, native):
    modules = {module_name(p): data for p, data in pool.items() if p.endswith(".ko")}
    builtin = {module_name(p) for p in pool["modules.builtin"].read_text().splitlines()}
    loaded = {}

    def add(name):
        if name in builtin or name in loaded:
            return
        data = modules[name].read_bytes()
        for dep in module_dependencies(data):
            add(dep)
        if native and b"\0firmware=" in data:
            raise ValueError("External early boot firmware must be packaged for " + name)
        loaded[name] = data

    drivers = NATIVE_DRIVERS if native else DRIVERS
    expected = NATIVE_BOOT_DRIVERS if native else ALL_BOOT_DRIVERS
    for name in drivers:
        add(name)
    if loaded.keys() != expected - builtin:
        raise ValueError("UEK6 early driver closure differs from the reviewed modules.")
    return loaded


def physical_nic_script(modules):
    """Load only drivers matching present PCI devices, in vendor dependency order."""
    lines = ['#!/bin/sh', 'for dev in /sys/bus/pci/devices/*; do',
             '    [ -r "$dev/modalias" ] && read -r alias < "$dev/modalias" || continue',
             '    case "$alias" in']
    for driver in NATIVE_PHYSICAL_NICS:
        if driver not in modules:
            continue
        # mlx4_core owns the PCI device and mlx4_en enables its Ethernet ports.
        pci_module = "mlx4_core" if driver == "mlx4_en" else driver
        aliases = re.findall(rb"\x00alias=(pci:[A-Za-z0-9*?]+)(?=\x00)", modules[pci_module])
        if not aliases:
            raise ValueError("Missing PCI aliases for native NIC " + driver)
        lines.append("        " + "|".join(alias.decode("ascii") for alias in sorted(set(aliases))) + ")")
        for name in modules:
            if name in NATIVE_NIC_DEPENDENCIES[driver]:
                lines.append(f'            [ -d /sys/module/{name} ] || /bin/busybox insmod /mods/{name}.ko || '
                             f'/sbin/forge-boot-log "Could not load {name} for $dev"')
        lines.append("            ;;")
    lines.extend(("    esac", "done"))
    return ("\n".join(lines) + "\n").encode("ascii")


def make_init(bits, busybox, lvm, iscsistart=None):
    script = Path(__file__).with_name("el5_init.sh").read_text().replace("UEK4", "UEK6")
    extra = {}
    if iscsistart:
        extra = {"etc/iscsi": (0o40755, b""), "sbin/iscsistart": (0o100755, iscsistart),
                 "dev/ttyS0": (0o020600, b""), "sbin/forge-boot-log": (0o100755, BOOT_LOG),
                 "sbin/forge-ibft": (0o100755, Path(__file__).with_name("el5_ibft.sh").read_bytes())}
        # On e.g. Acceleron, virtio_net is sufficient. A physical adapter on
        # another PCI port must not prevent discovery of the firmware boot NIC.
        physical = {name: data for name, data in bits.items() if name in PHYSICAL_MODULES}
        bits = {name: data for name, data in bits.items() if name not in physical}
        extra.update({f"mods/{name}.ko": (0o100644, data) for name, data in physical.items()})
        extra["sbin/forge-load-nics"] = (0o100755, physical_nic_script(physical))
        hooks = {
            'echo "Forge initramfs failed while $1" >/dev/console': '/sbin/forge-boot-log "FAILED while $1"',
            "# LOAD_MODULES": (
                '/sbin/forge-boot-log "Loading early network and storage drivers"\n'
                '# LOAD_MODULES\n/sbin/forge-load-nics\n'
                '/sbin/forge-boot-log "Starting firmware iSCSI discovery"\n'
                '/sbin/forge-ibft || fail "bringing up the firmware iSCSI boot session"\n'
                '/sbin/forge-boot-log "Activating the LVM root on the iSCSI disk"'),
            '$B mount -t ext3': (
                '/sbin/forge-ibft --check-root "/dev/mapper/$mapper" || fail "checking the iSCSI root volume"\n'
                '/sbin/forge-boot-log "Mounting the verified iSCSI root volume"\n'
                '$B mount -t ext3'),
            'for fs in proc sys; do': (
                '$B cp /tmp/forge-ibft-mac /root/dev/.forge-ibft-mac && $B chmod 0444 /root/dev/.forge-ibft-mac '
                '|| fail "preserving the iSCSI NIC"\n'
                'if [ -s /tmp/forge-ibft-dhcp ]; then\n'
                '    $B cp /tmp/forge-ibft-dhcp /root/dev/.forge-ibft-dhcp && $B chmod 0444 /root/dev/.forge-ibft-dhcp '
                '|| fail "preserving the boot NIC DHCP settings"\n'
                'fi\nfor fs in proc sys; do'),
            'exec $B switch_root': '/sbin/forge-boot-log "Starting CentOS init"\nexec $B switch_root',
        }
        for anchor, replacement in hooks.items():
            if script.count(anchor) != 1:
                raise ValueError("Missing early boot hook " + anchor)
            script = script.replace(anchor, replacement)
    blob = kernel_kit.pack_initramfs(bits, script, busybox, lvm, extra=extra, compression=4)
    # Python 3.11 delegates the gzip OS byte to zlib. Use RFC 1952 "unknown"
    # on both worker architectures, like the original standalone image.
    return blob[:9] + b"\xff" + blob[10:]


def pack_modules(pool, destination):
    hashes = {}
    directories = {str(p) for name in pool for p in Path(name).parents if str(p) != "."}
    with destination.open("wb") as f, gzip.GzipFile(filename="", fileobj=f, mode="wb", compresslevel=3, mtime=0) as gz, \
            tarfile.open(fileobj=gz, mode="w|", format=tarfile.GNU_FORMAT) as tar:
        for directory in sorted(directories):
            entry = tarfile.TarInfo(directory)
            entry.type, entry.mode = tarfile.DIRTYPE, 0o755
            tar.addfile(entry)
        for name, path in sorted(pool.items()):
            entry = tarfile.TarInfo(name)
            entry.mode = 0o755 if name.startswith("vdso/") else 0o644
            data = path.read_bytes()
            entry.size = len(data)
            hashes[name] = hashlib.sha256(data).hexdigest()
            tar.addfile(entry, io.BytesIO(data))
    return hashes


def build(working, output, package_dir=None):
    directory = package_dir or working
    kernel_kit.packages(directory, download=package_dir is None, inventory=PACKAGES)
    output.mkdir(parents=True, exist_ok=True)
    pool = read_vendor(directory / "uek6.rpm", working, output)
    add_legacy_indexes(pool, working)
    busybox, lvm = kernel_kit.bootstrap_tools(directory)
    iscsistart = subprocess.check_output(["bsdtar", "-xOf", str(directory / "iscsi.rpm"), "./sbin/iscsistart"])
    (output / INITRD).write_bytes(make_init(early_modules(pool, False), busybox, lvm))
    native_modules = early_modules(pool, True)
    (output / NATIVE_INITRD).write_bytes(make_init(native_modules, busybox, lvm, iscsistart))
    payload = subprocess.check_output(["bsdtar", "-xOf", str(directory / "grub.deb"), "data.tar.xz"])
    with tarfile.open(fileobj=io.BytesIO(payload)) as package:
        loader = package.extractfile("./usr/lib/grub/x86_64-efi-signed/grubx64.efi.signed")
        with (output / EFI_LOADER).open("wb") as dest:
            shutil.copyfileobj(loader, dest)
    manifest = {"boot": {n: kernel_kit.digest(output / n) for n in (KERNEL, CONFIG, SYSTEM_MAP, INITRD)},
                "bare_metal": {n: kernel_kit.digest(output / n) for n in (NATIVE_INITRD, EFI_LOADER)},
                "bare_metal_nic_drivers": sorted(NATIVE_NIC_DEPENDENCIES.keys() & native_modules.keys()),
                "modules": pack_modules(pool, output / "modules.tar.gz")}
    (output / "manifest.json").write_text(json.dumps(manifest, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--packages", type=Path, help="Use previously downloaded digest-pinned packages.")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as working:
        build(Path(working), args.output, args.packages)
