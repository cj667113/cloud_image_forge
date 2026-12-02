"""Build the immutable x86_64 boot assets used by the EL5 kernel profile.

Runs in a dedicated Docker build stage. Only the three versioned, digest-pinned
package files below are accepted. No package script or target executable runs.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile

VERSION = "4.1.12-124.48.2.el6uek.x86_64"
KERNEL = "vmlinuz-" + VERSION
INITRD = "initrd-" + VERSION + "-forge.img"
CONFIG = "config-" + VERSION
SYSTEM_MAP = "System.map-" + VERSION
DRIVERS = ("virtio_pci", "virtio_scsi", "virtio_net", "sd_mod", "dm_mod", "ext3")
ALL_BOOT_DRIVERS = frozenset((*DRIVERS, "virtio", "virtio_ring", "scsi_mod", "failover", "net_failover", "mbcache", "jbd"))
PACKAGES = {
    "ol6.rpm": (
        "https://yum.oracle.com/repo/OracleLinux/OL6/UEKR4/x86_64/getPackage/kernel-uek-" + VERSION + ".rpm",
        "3747f051f64b863e916b17bd1ad8283536fd2bf7866b75e3bb2bd0b1e313d49d",
    ),
    "lvm.rpm": (
        "https://yum.oracle.com/repo/OracleLinux/OL5/latest/x86_64/getPackage/lvm2-2.02.88-13.0.1.el5.x86_64.rpm",
        "638f8999763d32013acef17ba99161eacc0f9d62fbd8d13b8f565e2a599b648a",
    ),
    "bb.deb": (
        "https://deb.debian.org/debian/pool/main/b/busybox/busybox-static_1.30.1-6+b3_amd64.deb",
        "8ce5bf3d1c6dbb964325e99f319e40cd8e0e995323481942080bd17d5d5acf89",
    ),
}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def packages(directory, download, inventory=PACKAGES):
    for name, (url, checksum) in inventory.items():
        path = directory / name
        if download:
            subprocess.run(["curl", "--fail", "--location", "--proto", "=https", "--proto-redir", "=https",
                            "--retry", "3", "--max-time", "600", "--output", str(path), url], check=True)
        if digest(path) != checksum:
            raise ValueError("Incorrect SHA-256 for pinned package " + name)


def boot_modules(base):
    paths = {path.stem.replace("-", "_"): path for path in (base / "kernel").rglob("*.ko")}
    builtin = {Path(name).stem.replace("-", "_") for name in (base / "modules.builtin").read_text().splitlines()}
    ordered = {}
    visiting = set()

    def add(name):
        if name in ordered or name in builtin:
            return
        if name not in paths or name in visiting:
            raise ValueError("Unresolved early boot module dependency " + name)
        visiting.add(name)
        raw = paths[name].read_bytes()
        depends = re.search(rb"\x00depends=([^\x00]*)\x00", raw)
        if not depends or b"vermagic=" + VERSION.encode() + b" " not in raw:
            raise ValueError("Unrecognized module for " + name)
        for dependency in depends[1].decode().split(","):
            if dependency:
                add(dependency.replace("-", "_"))
        visiting.remove(name)
        ordered[name] = raw

    for name in DRIVERS:
        add(name)
    if set(ordered) | {"scsi_mod"} != ALL_BOOT_DRIVERS:
        raise ValueError("The selected kernel boot module closure differs from its reviewed inventory.")
    return ordered


def make_initramfs(base, busybox, lvm):
    modules = boot_modules(base)
    script = (Path(__file__).with_name("el5_init.sh")).read_text()
    return pack_initramfs(modules, script, busybox, lvm)


def pack_initramfs(modules, script, busybox, lvm, *, extra=None, compression=6):
    loads = "\n".join(f'$B insmod /mods/{name}.ko || fail "loading {name}"' for name in modules)
    entries = {name: (stat.S_IFDIR | 0o755, b"") for name in (
        "bin", "sbin", "mods", "dev", "sys", "proc", "root", "etc", "etc/lvm", "var", "var/lock", "var/lock/lvm", "tmp")}
    entries.update({
        "bin/busybox": (0o100755, busybox), "bin/sh": (0o120777, b"busybox"),
        "sbin/lvm": (0o100755, lvm), "init": (0o100755, script.replace("# LOAD_MODULES", loads).encode()),
        "dev/console": (0o020600, b""),
    })
    for name, raw in modules.items():
        entries[f"mods/{name}.ko"] = (0o100644, raw)
    if extra:
        entries.update(extra)
    raw = bytearray()
    entries["TRAILER!!!"] = (0, b"")
    devices = {"dev/console": (5, 1), "dev/ttyS0": (4, 64)}
    for i, (name, (mode, data)) in enumerate(entries.items(), 1):
        filename = name.encode() + b"\0"
        major, minor = devices.get(name, (0, 0))
        fields = (i, mode, 0, 0, 1, 0, len(data), 0, 0, major, minor, len(filename), 0)
        raw.extend(b"070701" + b"".join(b"%08x" % x for x in fields) + filename)
        raw.extend(bytes(-len(raw) % 4))
        raw.extend(data)
        raw.extend(bytes(-len(raw) % 4))
    return gzip.compress(raw, compresslevel=compression, mtime=0)


def bootstrap_tools(directory):
    payload = subprocess.check_output(["bsdtar", "-xOf", str(directory / "bb.deb"), "data.tar.xz"])
    with tarfile.open(fileobj=io.BytesIO(payload)) as package:
        busybox = package.extractfile("./bin/busybox").read()
    lvm = subprocess.check_output(["bsdtar", "-xOf", str(directory / "lvm.rpm"), "./sbin/lvm.static"])
    return busybox, lvm


def build(working, output, package_dir=None):
    directory = package_dir or working
    packages(directory, download=package_dir is None)
    modname = "lib/modules/" + VERSION
    subprocess.run(["bsdtar", "-xf", str(directory / "ol6.rpm"), "-C", str(working),
                    "./" + modname, *("./boot/" + name for name in (KERNEL, CONFIG, SYSTEM_MAP))], check=True)
    base = working / modname
    # The two dangling header/devel symlinks belong to a separate development
    # package. Building modules inside the old guest is outside this profile.
    for link in ("build", "source"):
        (base / link).unlink()
    # ELF debug build-ID links also point to a separate debuginfo package.
    for link in (base / "vdso/.build-id").glob("*/*.debug"):
        if link.is_symlink():
            link.unlink()
    subprocess.run(["depmod", "-a", "-b", str(working), VERSION], check=True)
    busybox, lvm = bootstrap_tools(directory)
    output.mkdir(parents=True, exist_ok=True)
    for name in (KERNEL, CONFIG, SYSTEM_MAP):
        shutil.copyfile(working / "boot" / name, output / name)
    (output / INITRD).write_bytes(make_initramfs(base, busybox, lvm))
    manifest = {"boot": {name: digest(output / name) for name in (KERNEL, INITRD, CONFIG, SYSTEM_MAP)}, "modules": {}}
    with tarfile.open(output / "modules.tar.gz", "w:gz", compresslevel=3) as archive:
        for path in sorted(base.rglob("*")):
            name = path.relative_to(base).as_posix()
            if path.is_symlink() or not (path.is_dir() or path.is_file()):
                raise ValueError("Unexpected kernel package member " + name)
            entry = archive.gettarinfo(str(path), name)
            entry.uid = entry.gid = entry.mtime = 0
            entry.uname = entry.gname = "root"
            if entry.isdir():
                archive.addfile(entry)
            else:
                manifest["modules"][name] = digest(path)
                with path.open("rb") as source:
                    archive.addfile(entry, source)
    (output / "manifest.json").write_text(json.dumps(manifest, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--packages", type=Path, help="Use the same three pinned package files from a local directory.")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as scratch:
        build(Path(scratch), args.output, args.packages)
