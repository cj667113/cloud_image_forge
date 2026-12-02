"""Read kernel-specific module indexes and conventional initrd paths."""
from pathlib import PurePosixPath
import re


KERNEL_VERSION = re.compile(r"(?!\.{1,2}\Z)[A-Za-z0-9_.+~-]+\Z")
MODULE_FILE = re.compile(r"([A-Za-z0-9_-]+)\.ko(?:\.(?:xz|gz|zst))?\Z")


def find_initrd(g, version):
    """Find an installed archive for this kernel. Boot-menu selection is separate."""
    names = (f"/boot/initramfs-{version}.img", f"/boot/initrd.img-{version}",
             f"/boot/initrd-{version}", f"/boot/initrd-{version}.img")
    from .kernel_kit import INITRD, VERSION
    if version == VERSION:
        names += ("/boot/" + INITRD,)
    return next((path for path in names if g.is_file(path)), None)


def module_names(entries, supported, *, version=None, guest=None):
    """Read archive member names or the exact kernel's depmod/builtin index.

    An installed module must exist. Older depmod versions write absolute paths.
    Verify their resolved location inside the guest's kernel tree as well.
    """
    result = set()
    roots = (f"/lib/modules/{version}/", f"/usr/lib/modules/{version}/")
    for entry in entries:
        path = entry.split(":", 1)[0].strip()
        match = MODULE_FILE.fullmatch(path.rsplit("/", 1)[-1])
        if not match:
            continue
        name = match[1].replace("-", "_")
        if name not in supported or "\0" in path or ".." in PurePosixPath(path).parts:
            continue
        absolute = path.startswith("/")
        if absolute and version is not None and not path.startswith(roots):
            continue
        if guest is not None:
            try:
                if not guest.is_file(path if absolute else roots[0] + path):
                    continue
                if absolute and not guest.realpath(path).startswith(roots):
                    continue
            except RuntimeError:
                continue
        result.add(name)
    return result
