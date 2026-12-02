"""Offline Linux image inspection and transformations.

Guest filesystems are only opened inside a libguestfs appliance. The original
image is never writable; every build starts with a standalone working copy.
"""
from __future__ import annotations

from contextlib import contextmanager
import errno
import fcntl
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import shutil
import signal
import struct
import subprocess
import sys
import tarfile
import tempfile
from typing import Callable
from uuid import uuid4

from . import architecture as architecture_policy
from .architecture import (SUPPORTED_ARCHES, customization_requires_execution, execution_blocker,
                           execution_capability, normalize_arch, recipe_execution_blocker)


MIB = 1024 * 1024
GIB = 1024 * MIB
CONFIG_FILES = (
    "/etc/fstab", "/etc/default/grub", "/etc/crontab",
    "/etc/modules-load.d/cloud-image-forge.conf",
    "/etc/modprobe.d/cloud-image-forge.conf",
)
TOOLS = ("qemu-img", "virt-resize", "virt-customize", "virt-sparsify")
DEVICE = re.compile(r"/dev/[A-Za-z0-9_+./-]+\Z")
PACKAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+:=~%-]*\Z")
SERVICE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.@:-]*\.(service|timer|socket|target)\Z")


class EngineError(ValueError):
    """An image or recipe cannot safely be processed."""


def _run(args: list[str], log: Callable[[str], None] | None = None) -> str:
    env = dict(os.environ, LIBGUESTFS_BACKEND="direct")
    if log:
        log("Running " + args[0])
    def terminate_group(process):
        # virt-* tools start QEMU children; terminating only the parent leaves
        # those children holding open an image after the job has failed.
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait()

    def read_tail(stream):
        length = stream.tell()
        stream.seek(max(0, length - 2 * MIB))
        return stream.read().decode("utf-8", errors="replace")

    # Spool tool output to temporary files, bounding retained output in memory.
    # In particular, guest package-manager output must not fill the API heap.
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        try:
            process = subprocess.Popen(args, stdout=stdout, stderr=stderr, env=env,
                                       start_new_session=True)
        except FileNotFoundError as exc:
            raise EngineError(f"Missing {args[0]}; use the Linux Docker deployment.") from exc
        try:
            process.wait(timeout=int(os.getenv("FORGE_COMMAND_TIMEOUT", "7200")))
        except subprocess.TimeoutExpired as exc:
            terminate_group(process)
            raise EngineError(f"{args[0]} exceeded the configured execution timeout; its process group was stopped.") from exc
        except BaseException:
            terminate_group(process)
            raise
        output, error = read_tail(stdout), read_tail(stderr)
        if process.returncode:
            if error.strip() and output.strip():
                detail = "stderr:\n" + error.strip()[-2400:] + "\nstdout:\n" + output.strip()[-2400:]
            else:
                detail = (error or output).strip()[-5000:]
            raise EngineError(f"{args[0]} failed ({process.returncode}): {detail}")
        return output


def _run_guest_script(work, script, log, *, allow_network=False, relabel=True):
    """Keep script bodies out of tool errors; run only in the guest appliance."""
    with tempfile.TemporaryDirectory(prefix="forge-guest-script-") as directory:
        path = Path(directory) / "prepare.sh"
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as stream:
            stream.write("#!/bin/sh\n" + script + "\n")
        command = ["virt-customize", "--format", "qcow2", "-a", str(work),
                   "--network" if allow_network else "--no-network", "--run", str(path)]
        if relabel:
            command.append("--selinux-relabel")
        return _run(command, log)


def _validate_vmdk(path: Path, header: bytes) -> None:
    """Accept embedded, standalone sparse VMDKs before QEMU reads a parent.

    QEMU reads parentFileNameHint from a fixed 20-sector descriptor window,
    independently of descriptorSize. Check that same window, including comments.
    https://github.com/qemu/qemu/blob/v7.2.0/block/vmdk.c
    """
    version = struct.unpack_from("<I", header, 4)[0]
    capacity = struct.unpack_from("<Q", header, 12)[0]
    offset, sectors = struct.unpack_from("<QQ", header, 28)
    length = path.stat().st_size
    if version not in (1, 2, 3) or not capacity:
        raise EngineError("Unsupported VMDK sparse header; export a standalone monolithicSparse or streamOptimized disk.")
    if not (0 < offset <= MIB // 512 and 0 < sectors <= MIB // 512
            and (offset + sectors) * 512 <= length):
        raise EngineError("VMDK needs a complete embedded descriptor; split disks and external extents are unsupported.")
    with path.open("rb") as stream:
        stream.seek(offset * 512)
        raw = stream.read(max(sectors * 512, 20 * 512))
        descriptor = raw.split(b"\0", 1)[0]
        # A reference in a comment also matters: QEMU searches with strstr.
        if b"parentfilenamehint" in descriptor.lower():
            raise EngineError("VMDK parent/backing-file references are not accepted; flatten the disk before importing.")
        try:
            text = descriptor.decode("ascii")
        except UnicodeDecodeError as exc:
            raise EngineError("Invalid VMDK embedded descriptor.") from exc
        parents = re.findall(r'^\s*parentCID\s*=\s*([0-9a-fA-F]+)\s*$', text, re.M)
        kinds = re.findall(r'^\s*createType\s*=\s*"([^"]+)"\s*$', text, re.M)
        if parents != ["ffffffff"] and parents != ["FFFFFFFF"]:
            raise EngineError("VMDK snapshots and missing or ambiguous parentCID are unsupported; flatten the disk first.")
        if len(kinds) != 1 or kinds[0] not in {"monolithicSparse", "streamOptimized"}:
            raise EngineError("Only self-contained monolithicSparse and streamOptimized VMDK disks are supported.")
        extents = [line.strip() for line in text.splitlines()
                   if re.match(r"^\s*(?:RW|RDONLY|NOACCESS)\b", line)]
        extent = re.fullmatch(r'(?:RW|RDONLY)\s+(\d+)\s+SPARSE\s+"([^"\r\n]+)"', extents[0]) if len(extents) == 1 else None
        if not extent or int(extent[1]) != capacity:
            raise EngineError("VMDK must contain one embedded sparse extent matching its disk capacity; split disks are unsupported.")
        # An embedded extent's historical name is descriptive: uploads rename
        # the file, and QEMU uses the already-open sparse image for this extent.
        if struct.unpack_from("<Q", header, 56)[0] == 0xffffffffffffffff:
            stream.seek(max(0, length - 1536))
            footer = stream.read(1536)
            if (len(footer) != 1536 or footer[512:516] != b"KDMV"
                    or struct.unpack_from("<II", footer, 8) != (0, 3)
                    or footer[1024:1040] != bytes(16)):
                raise EngineError("VMDK stream footer is missing or invalid. The file may be incomplete or damaged; finish downloading or re-export it before importing.")
            if footer[516:520] != header[4:8] or footer[524:532] != header[12:20] or footer[540:556] != header[28:44]:
                raise EngineError("VMDK footer disagrees with its sparse header; re-export the disk before importing.")


def _input_format(path: Path) -> str:
    """Read headers before QEMU can follow references to external host files."""
    if not path.is_file() or path.is_symlink():
        raise EngineError("Image must be a regular, non-symlink file.")
    with path.open("rb") as stream:
        header = stream.read(512)
        if len(header) < 512:
            raise EngineError("Image is too short to contain a disk.")
        stream.seek(-512, os.SEEK_END)
        footer = stream.read(512)
    if header[:4] == b"QFI\xfb":
        version = struct.unpack_from(">I", header, 4)[0]
        backing_offset, backing_size = struct.unpack_from(">QI", header, 8)
        encrypted = struct.unpack_from(">I", header, 32)[0]
        if version not in (2, 3):
            raise EngineError("Only QCOW2 versions 2 and 3 are supported.")
        if backing_offset or backing_size:
            raise EngineError("Backing-file images are not accepted; flatten the image before importing.")
        if encrypted:
            raise EngineError("Encrypted images are not supported.")
        if version == 3:
            features = struct.unpack_from(">Q", header, 72)[0]
            if features & 4:
                raise EngineError("QCOW2 external data files are not accepted.")
            if features & 2:
                raise EngineError("QCOW2 is marked corrupt.")
            if features & ~31:
                raise EngineError("Unsupported QCOW2 incompatible features.")
        return "qcow2"
    if footer[:8] == b"conectix" or header[:8] == b"conectix":
        selected = footer if footer[:8] == b"conectix" else header
        disk_type = struct.unpack_from(">I", selected, 60)[0]
        if disk_type not in (2, 3):
            raise EngineError("Only standalone fixed or dynamic VHD is supported; differencing VHD is rejected.")
        return "vpc"
    if header.startswith(b"KDMV"):
        _validate_vmdk(path, header)
        return "vmdk"
    if (header.startswith((b"COWD", b"# Disk DescriptorFile", b"vhdxfile", b"QED\x00"))
            or path.suffix.lower() in {".vmdk", ".vdi", ".vhdx", ".ova", ".oci", ".tar", ".gz"}
            or b"Oracle VM VirtualBox Disk Image" in header):
        raise EngineError("Import a standalone QCOW2, raw disk, VHD, or self-contained sparse VMDK; VMDK descriptor-only files, split disks, and archives are unsupported.")
    return "raw"


def _image_info(path: Path, fmt: str | None = None) -> dict:
    fmt = fmt or _input_format(path)
    info = json.loads(_run(["qemu-img", "info", "--output=json", "-f", fmt, str(path)]))
    if info.get("backing-filename") or info.get("full-backing-filename") or info.get("encrypted"):
        raise EngineError("Image must be standalone and unencrypted.")
    data = info.get("format-specific", {}).get("data", {})
    if data.get("data-file") or data.get("encrypt"):
        raise EngineError("External data and encrypted images are unsupported.")
    size = info.get("virtual-size", 0)
    max_size = int(os.getenv("FORGE_MAX_VIRTUAL_GIB", "2048")) * GIB
    if not 0 < size <= max_size:
        raise EngineError(f"Virtual disk size must be at most {max_size // GIB} GiB.")
    return info


def _create_working_copy(source: Path, fmt: str, info: dict, work: Path, log):
    """Clone an ordinary QCOW2 inode when supported, otherwise flatten with QEMU."""
    data = info.get("format-specific", {}).get("data", {})
    can_clone = (sys.platform == "linux" and fmt == "qcow2"
                 and info.get("dirty-flag") is False and data.get("compat") == "1.1"
                 and data.get("corrupt") is False and not info.get("snapshots") and not data.get("bitmaps"))
    # Reserve the destination for both paths. qemu-img convert can overwrite an
    # existing file, including one created while an unsuccessful clone is retried.
    with work.open("xb") as output:
        try:
            if can_clone:
                with source.open("rb") as original:
                    try:
                        # Linux FICLONE on x86_64/ARM64; named in Python 3.12+.
                        fcntl.ioctl(output.fileno(), getattr(fcntl, "FICLONE", 0x40049409), original.fileno())
                    except OSError as exc:
                        if exc.errno not in {errno.EXDEV, errno.EOPNOTSUPP, errno.ENOTTY, errno.EINVAL,
                                             errno.ENOSYS, errno.EPERM}:
                            raise
                    else:
                        log("Created an independent copy-on-write QCOW2 working image")
                        _run(["qemu-img", "check", "-f", "qcow2", str(work)], log)
                        return
            log("Creating an independent QCOW2 working copy")
            _run(["qemu-img", "convert", "-f", fmt, "-O", "qcow2", str(source), str(work)], log)
        except BaseException:
            work.unlink(missing_ok=True)
            raise


@contextmanager
def _guest(path: Path, fmt: str, readonly: bool = True):
    try:
        import guestfs
    except ImportError as exc:
        raise EngineError("Python libguestfs is unavailable; use the Linux Docker deployment.") from exc
    handle = guestfs.GuestFS(python_return_dict=True)
    try:
        handle.set_backend("direct")
        handle.set_network(False)
        handle.add_drive_opts(str(path), format=fmt, readonly=readonly)
        handle.launch()
        yield handle
        if not readonly:
            handle.sync()
        handle.umount_all()
        handle.shutdown()
    finally:
        handle.close()


def _mount(handle, root: str, readonly: bool) -> dict:
    points = dict(handle.inspect_get_mountpoints(root))
    # inspect_os identifies the root independently of fstab. Mount that device
    # even when an old UUID or a persistent alias appears in the root entry.
    points["/"] = root
    for mountpoint, device in sorted(points.items(), key=lambda item: len(item[0])):
        if not mountpoint.startswith("/") or ".." in PurePosixPath(mountpoint).parts:
            raise EngineError("Invalid mountpoint in guest filesystem.")
        try:
            if readonly:
                handle.mount_ro(device, mountpoint)
            else:
                handle.mount(device, mountpoint)
        except RuntimeError as exc:
            raise EngineError(f"Unable to mount guest {mountpoint} ({device}); all configured local filesystems must be available.") from exc
    # Persistent by-id/by-uuid names are valid mount inputs, but they are not
    # device inventory keys. Use the devices actually mounted by the appliance.
    return {mountpoint: device for device, mountpoint in handle.mountpoints().items()}


def read_export_os(path: Path):
    """Identify a legacy export without running a complete build inspection."""
    from .destinations import _operating_system
    if _input_format(path) != "qcow2":
        raise EngineError("The published disk is not a standalone QCOW2")
    with _guest(path, "qcow2", readonly=True) as guest:
        root = _roots(guest)
        labels = _operating_system({
            "os": {"name": guest.inspect_get_product_name(root), "distro": guest.inspect_get_distro(root)},
            "oci_evidence": {"os_version": {"major": guest.inspect_get_major_version(root),
                                            "minor": guest.inspect_get_minor_version(root)}}})
        return {**labels, "architecture": normalize_arch(guest.inspect_get_arch(root))}


def _roots(handle) -> str:
    roots = handle.inspect_os()
    if len(roots) != 1:
        raise EngineError("Exactly one Linux operating system on one standalone disk is required.")
    if handle.inspect_get_type(roots[0]) != "linux":
        raise EngineError("Only Linux guest operating systems are supported.")
    if normalize_arch(handle.inspect_get_arch(roots[0])) not in SUPPORTED_ARCHES:
        raise EngineError("Supported guest architectures are x86_64 and ARM64 (aarch64) Linux; 32-bit images are unsupported.")
    return roots[0]


def _allowed_file(path: str) -> bool:
    return path in CONFIG_FILES or bool(re.fullmatch(
        r"/etc/(cron\.d/[A-Za-z0-9_-]+|systemd/system/[A-Za-z0-9_][A-Za-z0-9_.@:-]*\.service)", path))


def _validate_fstab(content: str, handle=None) -> None:
    """Check edited fstab syntax and mandatory local filesystem identities.

    This intentionally does not claim to validate filesystem-specific options,
    remote mounts, PARTUUID, direct device aliases, or the eventual cloud boot.
    """
    for number, line in enumerate(content.splitlines(), 1):
        fields = []
        for field in line.split():
            if field.startswith("#"):
                break
            fields.append(field)
        if not fields:
            continue
        if not 4 <= len(fields) <= 6:
            raise EngineError(f"fstab line {number} needs 4–6 whitespace-separated fields; escape spaces as \\040.")
        source, mountpoint, filesystem, options = fields[:4]
        if any(not re.fullmatch(r"[0-9]+", value) for value in fields[4:]):
            raise EngineError(f"fstab line {number} dump and fsck fields must be nonnegative integers.")
        if not mountpoint.startswith("/") and not (filesystem == "swap" and mountpoint in {"none", "swap", "-"}):
            raise EngineError(f"fstab line {number} needs an absolute mountpoint (or 'none' for swap).")
        if not handle:
            continue
        optional = bool({"noauto", "nofail", "_netdev"} & set(options.split(",")))
        if optional and mountpoint != "/":
            continue
        tag, _, identity = source.partition("=")
        if tag not in {"UUID", "LABEL"}:
            continue
        if len(identity) >= 2 and identity[0] == identity[-1] and identity[0] in "\"'":
            identity = identity[1:-1]
        identity = re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), identity)
        if not identity or "\x00" in identity:
            raise EngineError(f"fstab line {number} has an invalid filesystem identity.")
        try:
            finder = handle.findfs_uuid if tag == "UUID" else handle.findfs_label
            finder(identity)
        except RuntimeError as exc:
            raise EngineError(f"fstab line {number}: required {source} for {mountpoint} does not exist in the image. Use the correct identity, or nofail/noauto for a future optional volume.") from exc


def _write_guest(handle, path: str, content: str, *, validate_mounts=True) -> None:
    if not _allowed_file(path):
        raise EngineError(f"Editing {path} is not allowed.")
    if len(content.encode()) > MIB or "\x00" in content:
        raise EngineError("Configuration files must be UTF-8 text, at most 1 MiB, without NUL bytes.")
    if path == "/etc/fstab":
        _validate_fstab(content, handle if validate_mounts else None)
    if handle.is_symlink(path):
        raise EngineError(f"Refusing to replace symlink {path}; use a regular configuration file.")
    metadata = handle.statns(path) if handle.is_file(path) else None
    handle.mkdir_p(str(PurePosixPath(path).parent))
    # guestfs.write truncates the existing inode, retaining its extended attributes.
    handle.write(path, content.encode())
    if metadata:
        handle.chmod(metadata["st_mode"] & 0o7777, path)
        handle.chown(metadata["st_uid"], metadata["st_gid"], path)
    else:
        handle.chmod(0o644, path)
        handle.chown(0, 0, path)


def _grub_assignment(content: str, name: str, value: str) -> str:
    line = f"{name}={shlex.quote(value)}"
    pattern = re.compile(rf"^{re.escape(name)}=.*$", re.MULTILINE)
    if pattern.search(content):
        return pattern.sub(lambda _: line, content)
    return content.rstrip("\n") + "\n" + line + "\n"


def _relabel_edited_files(g, paths):
    """Use appliance setfiles for foreign-ISA file edits, never guest programs."""
    config = "/etc/selinux/config"
    if not paths or not g.is_file(config):
        return
    if g.filesize(config) > 65536:
        raise EngineError("SELinux configuration exceeds the inspection limit.")
    value = g.read_file(config)
    text = value.decode("utf-8") if isinstance(value, bytes) else value
    settings = {}
    for key in ("SELINUX", "SELINUXTYPE"):
        matches = re.findall(r"^\s*" + key + r"\s*=\s*['\"]?([A-Za-z0-9_-]+)['\"]?\s*(?:#.*)?$", text, re.M)
        if len(set(matches)) > 1:
            raise EngineError("Ambiguous SELinux configuration; use a matching-architecture worker for relabeling.")
        settings[key] = matches[-1] if matches else None
    if settings["SELINUX"] == "disabled":
        return
    if settings["SELINUX"] not in {"enforcing", "permissive"} or not settings["SELINUXTYPE"]:
        raise EngineError("SELinux policy cannot be resolved safely; use a matching-architecture worker for relabeling.")
    contexts = "/etc/selinux/" + settings["SELINUXTYPE"] + "/contexts/files/file_contexts"
    if not g.is_file(contexts):
        raise EngineError("SELinux file contexts are missing; guest file edits cannot be relabeled safely.")
    try:
        for path in paths:
            g.selinux_relabel(contexts, path, force=True)
    except RuntimeError as exc:
        raise EngineError("Appliance SELinux relabeling failed; use a matching-architecture worker.") from exc


def source_ssh_access_blocker(inspection: dict, recipe: dict) -> str | None:
    """Check the imported guest when its SSH inventory still describes the build."""
    options = recipe.get("ssh_access")
    if not options or "launch" not in (inspection.get("ssh_access") or {}):
        return None
    # Earlier customization can change packages, services or login accounts.
    # Those builds validate the resulting working disk in apply_access.
    if any(recipe.get(key) for key in ("packages_install", "packages_remove", "files", "services")):
        return None
    if options.get("modernize_server") and (inspection["ssh_access"].get("modern_server") or {}).get("kernel_unsupported"):
        from .kernel_profile import PROFILES
        from .native_el5 import PROFILE as NATIVE_EL5
        platform = recipe.get("platform_migration") or {}
        if recipe.get("kernel_default") or (platform.get("enabled") and platform.get("kernel_profile") in (*PROFILES, NATIVE_EL5)):
            return None  # apply_access validates the boot kernel after the requested kernel change.
    for key in ("platform_migration", "boot_migration"):
        migration = recipe.get(key) or {}
        if migration.get("enabled") and migration.get("install_packages"):
            return None
    if recipe.get("oci") and (recipe["oci"].get("guest") or {}).get("prepare", True):
        return None
    from .ssh_access import plan_access
    plan = plan_access(inspection, options)
    if plan["blockers"]:
        return "SSH access: " + " ".join(plan["blockers"])
    return None


def _generic_initramfs_rebuild(recipe):
    """Select the native refresh when the destination has no initramfs builder."""
    platform = recipe.get("platform_migration") or {}
    preserve = platform.get("enabled") and platform.get("strategy") == "preserve"
    if platform.get("enabled") and not preserve and platform.get("boot_attachment") != "ide":
        return False
    oci = recipe.get("oci")
    if oci is not None and oci.get("guest", {}).get("prepare", True):
        return False
    if recipe.get("rebuild_initramfs"):
        return True
    # Explicit Boot edits still need an updated archive before the
    # preservation baseline is recorded.
    if preserve or (oci is not None and not platform.get("enabled")):
        return bool(recipe.get("kernel_default") or recipe.get("kernel_args") is not None
                    or recipe.get("packages_install") or recipe.get("packages_remove")
                    or any(f["path"].startswith(("/etc/modules-load.d/", "/etc/modprobe.d/"))
                           for f in recipe.get("files", [])))
    return True


def _validate_recipe(recipe: dict, inspection: dict) -> None:
    if recipe.get("mount_policy", "auto") not in {"auto", "labels", "preserve"}:
        raise EngineError("Mount policy must be auto, labels or preserve.")
    if normalize_arch(inspection.get("os", {}).get("arch")) not in SUPPORTED_ARCHES:
        raise EngineError("A detected x86_64 or ARM64 (aarch64) guest architecture is required; refresh inspection.")
    if recipe.get("services") and inspection.get("sysv"):
        raise EngineError("Systemd service actions require a systemd guest. This image uses SysV init.")
    execution_error = recipe_execution_blocker(inspection, recipe)
    if execution_error:
        raise EngineError(execution_error)
    if recipe.get("ssh_access") is not None:
        from .models import SSHAccess
        try:
            SSHAccess.model_validate(recipe["ssh_access"])
        except ValueError as exc:
            # Do not include rejected input (possibly pasted private material).
            raise EngineError("Invalid SSH access options; use supported usernames and public keys.") from exc
        access_error = source_ssh_access_blocker(inspection, recipe)
        if access_error:
            raise EngineError(access_error)
    platform = recipe.get("platform_migration") or {}
    if platform.get("enabled") and platform.get("strategy", "reconfigure") == "preserve":
        if any(platform.get(name, False) for name in ("install_packages", "configure_network", "configure_serial_console")):
            raise EngineError("Preserve and validate cannot request hardware configuration changes; select Reconfigure.")
        if recipe.get("oci") is not None and recipe["oci"].get("guest", {}).get("prepare", True):
            raise EngineError("Preserve and validate requires OCI guest preparation disabled.")
    target = recipe.get("target", "generic")
    fmt = recipe.get("output_format", "qcow2")
    target_formats = {"aws": "raw", "azure": "vhd", "gcp": "gcp"}
    if target not in {*target_formats, "oci", "generic"} or fmt not in {"qcow2", "raw", "vhd", "gcp", "oci"}:
        raise EngineError("Unknown export target or format.")
    if target == "oci" and fmt not in {"qcow2", "oci"}:
        raise EngineError("oci requires qcow2 or oci output.")
    if fmt == "oci" and (target != "oci" or recipe.get("oci") is None):
        raise EngineError("An OCI image archive requires the Oracle Cloud target and OCI settings.")
    if target in target_formats and fmt != target_formats[target]:
        raise EngineError(f"{target} requires {target_formats[target]} output.")
    if recipe.get("oci") is not None and target != "oci":
        raise EngineError("OCI capability preparation requires the OCI export target.")
    size = recipe.get("disk_size_gib")
    if size is not None and (not math.isfinite(size) or not 0 < size <= int(os.getenv("FORGE_MAX_VIRTUAL_GIB", "2048"))):
        raise EngineError("Requested virtual disk size is outside the allowed range.")
    if (recipe.get("storage_resize") or {}).get("enabled"):
        from .storage import plan_storage
        if recipe.get("partition_changes") or recipe.get("expand_partition") or recipe.get("expand_lv") or (recipe.get("storage_rebuild") or {}).get("enabled"):
            raise EngineError("Automatic storage sizing cannot be combined with legacy resize or rebuild actions.")
        automatic = plan_storage(inspection, recipe["storage_resize"], size, mount_policy=recipe.get("mount_policy", "auto"))
        if not automatic["ready"]:
            raise EngineError("Automatic storage sizing blocked: " + " ".join(automatic["blockers"]))
        if automatic["layout"]["disk_size_after"] > int(os.getenv("FORGE_MAX_VIRTUAL_GIB", "2048")) * GIB:
            raise EngineError("Automatic disk growth exceeds FORGE_MAX_VIRTUAL_GIB.")
    if (recipe.get("storage_rebuild") or {}).get("enabled"):
        from .storage import plan_rebuild
        if recipe.get("partition_changes") or recipe.get("expand_partition") or recipe.get("expand_lv"):
            raise EngineError("Filesystem rebuild cannot be combined with direct partition or LV expansion actions.")
        storage_plan = plan_rebuild(inspection, recipe["storage_rebuild"], size,
                                    mount_policy=recipe.get("mount_policy", "auto"))
        if not storage_plan["ready"]:
            raise EngineError("Storage rebuild blocked: " + " ".join(storage_plan["blockers"]))
    for item in recipe.get("files", []):
        if not _allowed_file(item["path"]):
            raise EngineError(f"Editing {item['path']} is not allowed.")
        if item["path"] == "/etc/fstab":
            _validate_fstab(item["content"])
    seen = set()
    known = {p["device"]: p for p in inspection.get("partitions", [])}
    for item in recipe.get("partition_changes", []):
        dev, size_mib = item["device"], item["size_mib"]
        if dev in seen or dev not in known or not re.fullmatch(r"/dev/sda[1-9][0-9]*", dev):
            raise EngineError("Partition changes must name unique inspected /dev/sda partitions.")
        if not math.isfinite(size_mib) or size_mib < 16:
            raise EngineError("Partition sizes must be at least 16 MiB.")
        if int(size_mib * MIB) < known[dev]["size"] and known[dev].get("filesystem") not in {"ext2", "ext3", "ext4"}:
            raise EngineError("Direct shrinking requires an ext2/3/4 partition. For XFS and LVM, enable filesystem rebuild and review its supported-layout checks.")
        seen.add(dev)
    expand = recipe.get("expand_partition")
    if expand and (expand not in known or expand in seen or not re.fullmatch(r"/dev/sda[1-9][0-9]*", expand)):
        raise EngineError("Expansion must name an inspected partition without a separate size change.")
    lv = recipe.get("expand_lv")
    if lv and (lv not in known or not known[lv].get("logical_volume") or not expand):
        raise EngineError("LV expansion requires an inspected logical volume and a partition to expand.")
    for item in recipe.get("services", []):
        if not SERVICE.fullmatch(item["name"]) or item["action"] not in {"enable", "disable", "mask", "unmask"}:
            raise EngineError("Invalid systemd unit or action.")
    for package in recipe.get("packages_install", []) + recipe.get("packages_remove", []):
        if not PACKAGE.fullmatch(package):
            raise EngineError("Invalid package name.")
    if recipe.get("packages_install") and not recipe.get("allow_network"):
        raise EngineError("Package installation requires explicit guest network access.")
    kernel = recipe.get("kernel_default")
    if kernel and (kernel not in inspection.get("kernels", []) or not re.fullmatch(r"/boot/vmlinuz-[A-Za-z0-9_.+~-]+", kernel)):
        raise EngineError("Default kernel must name an inspected installed /boot/vmlinuz-* image.")


def _merge_mount_receipts(previous, current):
    """Rebase final identities without losing an earlier critical repair."""
    if not previous:
        return current
    result = dict(current)
    for key in ("changes", "uuid_map", "warnings"):
        result[key] = []
        for item in previous.get(key, []) + current.get(key, []):
            if item not in result[key]:
                result[key].append(item)
    result["changed"] = bool(previous.get("changed") or current.get("changed"))
    result["boot_reference_check_required"] = bool(previous.get("boot_reference_check_required")
                                                   or current.get("boot_reference_check_required"))
    return result


def _package_gcp(output, conversion, log):
    tar = shutil.which("gtar") or shutil.which("tar")
    if tar and "GNU tar" in _run([tar, "--version"]):
        # Keep holes from qemu-img's sparse RAW output. A large empty
        # region needs only an extent in the provider's oldgnu archive.
        _run([tar, "--format=oldgnu", "--sparse", "-czf", str(output),
              "-C", str(conversion.parent), "disk.raw"], log)
    else:
        with tarfile.open(output, "w:gz", format=tarfile.GNU_FORMAT) as archive:
            archive.add(conversion, arcname="disk.raw", recursive=False)


def _inspect_editor(g):
    """Collect wizard-only files and unit dependencies during source inspection."""
    files = {}
    editable = list(CONFIG_FILES)
    for directory, suffix in (("/etc/cron.d", ""), ("/etc/systemd/system", ".service")):
        if g.is_dir(directory):
            editable.extend(f"{directory}/{name}" for name in g.ls(directory)
                            if name.endswith(suffix) and _allowed_file(f"{directory}/{name}"))
    for filename in editable:
        if g.is_file(filename) and not g.is_symlink(filename) and g.filesize(filename) <= MIB:
            value = g.read_file(filename)
            files[filename] = value.decode("utf-8", errors="replace") if isinstance(value, bytes) else value
        elif filename in CONFIG_FILES:
            files[filename] = ""
    services = set()
    for directory in ("/usr/lib/systemd/system", "/lib/systemd/system", "/etc/systemd/system"):
        if g.is_dir(directory):
            services.update(name for name in g.ls(directory) if SERVICE.fullmatch(name))
    from .systemd import inspect_systemd
    systemd = inspect_systemd(g)
    result = {"files": files, "services": sorted(services), "systemd": systemd}
    if not systemd.get("available"):
        from .sysv import inspect_sysv
        try:
            sysv = inspect_sysv(g)
        except RuntimeError as exc:
            systemd.setdefault("warnings", []).append(f"Could not inspect SysV startup configuration: {exc}")
        else:
            if sysv:
                result["sysv"] = sysv
    return result


class ImageEngine:
    def capabilities(self) -> dict:
        missing = [name for name in TOOLS if not shutil.which(name)]
        if importlib.util.find_spec("guestfs") is None:
            missing.append("python3-guestfs")
        worker = architecture_policy.worker_arch()
        return {"available": not missing, "missing": missing,
                "worker_arch": worker, "guest_architectures": list(SUPPORTED_ARCHES),
                "guest_execution_architectures": [worker] if worker in SUPPORTED_ARCHES else [],
                "input_formats": ["qcow2", "raw", "vhd", "vmdk"],
                "output_formats": ["qcow2", "raw", "vhd", "gcp", "oci"],
                "kvm": os.access("/dev/kvm", os.R_OK | os.W_OK),
                "resize": "Partition and LVM growth, offline ext2/3/4 shrink, and a validated filesystem rebuild for supported GPT/UEFI XFS and LVM layouts."}

    def inspect(self, path: Path, *, include_editor=True, include_preparation=True) -> dict:
        """Inspect the guest and collect the evidence needed by the caller."""
        path = Path(path)
        fmt = _input_format(path)
        path = path.resolve()
        info = _image_info(path, fmt)
        if fmt == "qcow2":
            _run(["qemu-img", "check", "-f", fmt, str(path)])
        with _guest(path, fmt) as g:
            from .boot import detect_boot
            from .uefi import inspect_layout, inspect_prerequisites
            root = _roots(g)
            architecture = normalize_arch(g.inspect_get_arch(root))
            boot = detect_boot(g, architecture=architecture)
            migration_layout = inspect_layout(g) if include_preparation else None
            filesystems = g.list_filesystems()
            points = _mount(g, root, True)
            partitions = []
            lvs = g.lvs()
            for device in list(g.list_partitions()) + list(lvs):
                mountpoint = next((mp for mp, dev in points.items() if dev == device), None)
                try:
                    uuid = g.vfs_uuid(device)
                except RuntimeError:
                    uuid = None
                partition = {"device": device, "size": g.blockdev_getsize64(device),
                             "filesystem": filesystems.get(device, "unknown"),
                             "mountpoint": mountpoint, "uuid": uuid,
                             "logical_volume": device in lvs}
                if mountpoint:
                    stats = g.statvfs(mountpoint)
                    partition["used"] = (stats["blocks"] - stats["bfree"]) * stats["frsize"]
                    partition["free"] = stats["bavail"] * stats["frsize"]
                partitions.append(partition)
            os_info = {"name": g.inspect_get_product_name(root), "distro": g.inspect_get_distro(root),
                       "arch": architecture, "root": root}
            kernels = sorted(g.glob_expand("/boot/vmlinuz-*"))
            result = {"format": fmt, "virtual_size": info["virtual-size"],
                      "actual_size": path.stat().st_size, "allocated_size": info.get("actual-size"),
                      "os": os_info, "execution": execution_capability(architecture), "partitions": partitions,
                      "kernels": kernels, "boot": boot,
                      "warnings": ["Bootability and cloud-agent compatibility require a test launch after export."]}
            if include_editor:
                result.update(_inspect_editor(g))
            if not include_preparation:
                from .storage import inspect_mount_references
                result["mount_reconciliation"] = inspect_mount_references(g, root)
                return result
            from .initramfs import ReadOnlyInitrdGuest
            from .oci_guest import inspect_guest
            archive_guest = ReadOnlyInitrdGuest(g)
            oci_evidence = inspect_guest(archive_guest, root, partitions, kernels, boot=boot)
            try:
                migration_guest = inspect_prerequisites(g, root, partitions, migration_layout)
            except RuntimeError as exc:
                migration_guest = {"errors": [f"Cannot inspect optional UEFI migration prerequisites: {exc}"]}
            from .storage import inspect_storage
            from .platform import inspect_platform
            storage = inspect_storage(archive_guest, root, partitions, migration_layout)
            platform = inspect_platform(archive_guest, root, partitions, kernels, oci_evidence=oci_evidence)
            if boot.get("grub_legacy"):
                from .emulated_ide import guided_ide_eligible, inspect_emulated_ide
                from .legacy_virtio import inspect_legacy_virtio
                platform["legacy_virtio"] = inspect_legacy_virtio(archive_guest, root, partitions, boot)
                platform["emulated_ide"] = inspect_emulated_ide(archive_guest, root, partitions, boot, oci_evidence["kernels"])
                platform["emulated_ide_eligible"] = guided_ide_eligible({**result, "platform": platform})
                if (architecture == "x86_64" and os_info["distro"] == "centos"
                        and oci_evidence.get("os_version", {}).get("major") == 5):
                    from .modern_kernel import inspect_modern_kernel
                    from .kernel_profile import PROFILES, evidence_errors, evidence_key
                    from .native_el5 import inspect_native
                    inspected = {**result, "platform": platform, "oci_evidence": oci_evidence}
                    for profile in PROFILES:
                        key = evidence_key(profile)
                        platform[key] = inspect_modern_kernel(archive_guest, root, partitions, boot, kernel_profile=profile)
                        platform[key + "_eligible"] = not evidence_errors(inspected, kernel_profile=profile)
                    native = inspect_native(archive_guest, inspected, migration_layout)
                    platform["modern_kernel_uek6_bm"] = native
                    platform["modern_kernel_uek6_bm_eligible"] = not native["errors"]
            from .ssh_access import inspect_access
            from .el5_ssh_server import selected_kernel
            ssh_access = inspect_access(g, architecture, selected_kernel(platform, boot))
        return {**result, "oci_evidence": oci_evidence,
                "uefi_migration": {"version": 1, "layout": migration_layout, "guest": migration_guest},
                "storage": storage, "platform": platform, "ssh_access": ssh_access,
                "mount_reconciliation": platform.get("fstab")}

    def _resize(self, work: Path, destination: Path, inspection: dict, recipe: dict, log, *, inspected_work=False) -> Path:
        if (recipe.get("storage_resize") or {}).get("enabled"):
            from .storage import plan_storage
            plan = plan_storage(inspection, recipe["storage_resize"], recipe.get("disk_size_gib"), mount_policy=recipe.get("mount_policy", "auto"))
            if not plan["ready"]:
                raise EngineError("Automatic storage sizing blocked: " + " ".join(plan["blockers"]))
            if plan["mode"] == "rebuild":
                return self._resize(work, destination, inspection,
                                    {**recipe, "storage_resize": None, "storage_rebuild": recipe["storage_resize"],
                                     "disk_size_gib": plan["layout"]["disk_size_after"] / GIB}, log, inspected_work=inspected_work)
            from .growth import grow
            grown = grow(work, destination / f"grown-{uuid4().hex}.qcow2", inspection,
                         recipe["storage_resize"], recipe.get("disk_size_gib"), log, inspected_work=inspected_work)
            if grown != work:
                work.unlink()
            return grown
        if (recipe.get("storage_rebuild") or {}).get("enabled"):
            from .storage import rebuild
            rebuilt = rebuild(work, destination / f"rebuilt-{uuid4().hex}.qcow2", inspection, recipe, log,
                              inspected_work=inspected_work)
            if rebuilt != work:
                work.unlink()
            return rebuilt
        old_size = inspection["virtual_size"]
        new_size = int(recipe["disk_size_gib"] * GIB) if recipe.get("disk_size_gib") else old_size
        changes = recipe.get("partition_changes", [])
        expand = recipe.get("expand_partition")
        if not changes and not expand and new_size == old_size:
            return work
        if new_size < old_size and not changes:
            raise EngineError("Disk shrink requires explicit ext2/3/4 partition size changes; truncation is never used.")
        # Provider alignment only needs the measured capacity of the working disk.
        known = {p["device"]: p for p in inspection.get("partitions", [])}
        shrink = [item for item in changes if int(item["size_mib"] * MIB) < known[item["device"]]["size"]]
        if shrink:
            log("Shrinking ext filesystems offline in the disposable working copy")
            with _guest(work, "qcow2", readonly=False) as g:
                for item in shrink:
                    # Leave 1 MiB below the partition boundary for alignment rounding.
                    size = (int(item["size_mib"] * MIB) // 1024) * 1024 - MIB
                    g.e2fsck(item["device"], forceall=True)
                    g.resize2fs_size(item["device"], size)
        if not changes and not expand and new_size > old_size:
            # virt-resize also relocates GPT backup metadata; qemu-img resize alone does not.
            log("Growing disk capacity; partition sizes remain as specified")
        resized = destination / f"resized-{uuid4().hex}.qcow2"
        _run(["qemu-img", "create", "-f", "qcow2", str(resized), str(new_size)], log)
        command = ["virt-resize", "--format", "qcow2", "--output-format", "qcow2",
                   "--unknown-filesystems", "error", "--align-first", "never", "--no-extra-partition"]
        for item in changes:
            command += ["--resize", f"{item['device']}={int(item['size_mib'] * MIB)}b"]
        if expand:
            command += ["--expand", expand]
        if recipe.get("expand_lv"):
            command += ["--LV-expand", recipe["expand_lv"]]
        command += [str(work), str(resized)]
        _run(command, log)
        work.unlink()
        return resized

    def _customize(self, work: Path, inspection: dict, recipe: dict, log) -> None:
        mount_receipt = None
        foreign = execution_blocker(inspection.get("os", {}).get("arch"))
        if foreign and customization_requires_execution(recipe):
            raise EngineError(foreign)
        files = recipe.get("files", [])
        args = recipe.get("kernel_args")
        if files or args is not None:
            log("Writing guest configuration files")
            with _guest(work, "qcow2", readonly=False) as g:
                _mount(g, _roots(g), False)
                for item in files:
                    if item["path"] == "/etc/fstab" and recipe.get("mount_policy", "auto") != "preserve":
                        _write_guest(g, item["path"], item["content"], validate_mounts=False)
                    else:
                        _write_guest(g, item["path"], item["content"])
                if args is not None:
                    value = g.read_file("/etc/default/grub") if g.is_file("/etc/default/grub") else b""
                    content = value.decode() if isinstance(value, bytes) else value
                    _write_guest(g, "/etc/default/grub", _grub_assignment(content, "GRUB_CMDLINE_LINUX", args))
                if foreign:
                    _relabel_edited_files(g, [item["path"] for item in files])
        if any(item["path"] == "/etc/fstab" for item in files):
            from .storage import reconcile_mounts
            # Native tools mount from fstab themselves, so reconcile explicit
            # edits before launching a guest package or service command.
            mount_receipt = reconcile_mounts(work, inspection, recipe.get("mount_policy", "auto"), log)
        if foreign:
            # File writes and labeling use appliance-native tools. Never ask
            # virt-customize to execute a foreign /bin/sh or labeling fallback.
            return mount_receipt
        command = ["virt-customize", "--format", "qcow2", "-a", str(work),
                   "--network" if recipe.get("allow_network") else "--no-network"]
        changed = bool(files or args is not None)
        for field, option in (("packages_install", "--install"), ("packages_remove", "--uninstall")):
            if recipe.get(field):
                command += [option, ",".join(recipe[field])]
                changed = True
        for item in recipe.get("services", []):
            command += ["--run-command", "systemctl --root=/ " + item["action"] + " " + shlex.quote(item["name"])]
            changed = True
        if recipe.get("kernel_default"):
            command += ["--run-command", "command -v grubby >/dev/null || { echo 'Default kernel selection requires grubby in this guest' >&2; exit 1; }; grubby --set-default=" + shlex.quote(recipe["kernel_default"])]
            changed = True
        if args is not None:
            # BLS distributions store per-entry arguments separately from /etc/default/grub.
            # grubby --args adds arguments and replaces values for existing argument names.
            command += ["--run-command", "if command -v grubby >/dev/null; then grubby --update-kernel=ALL --args=" + shlex.quote(args) + "; fi"]
        from .kernel_profile import installed_initrd_profile, refresh_installed_initrd
        rebuild = _generic_initramfs_rebuild(recipe)
        managed = installed_initrd_profile(inspection) if rebuild else None
        if rebuild and not managed:
            log("Rebuilding the guest initramfs for each installed non-rescue kernel")
            command += ["--run", str(Path(__file__).with_name("rebuild_initramfs.sh"))]
            changed = True
        if recipe.get("regenerate_grub") or args is not None or any(item["path"] == "/etc/default/grub" for item in files):
            command += ["--run-command", "if command -v update-grub >/dev/null; then update-grub; elif command -v grub2-mkconfig >/dev/null && test -d /boot/grub2; then grub2-mkconfig -o /boot/grub2/grub.cfg; else echo 'No supported GRUB configuration generator found' >&2; exit 1; fi"]
            changed = True
        if changed:
            # This also restores SELinux labels after direct file edits. Older and newer
            # virt-customize releases accept this compatibility option.
            command += ["--selinux-relabel"]
            if (inspection.get("oci_evidence", {}).get("os_version", {}).get("major") == 5
                    and inspection["os"].get("distro") in {"centos", "rhel", "oraclelinux"}
                    and normalize_arch(inspection["os"].get("arch")) == "x86_64"):
                append = (os.environ.get("LIBGUESTFS_APPEND", "") + " vsyscall=emulate").strip()
                command = ["env", "LIBGUESTFS_APPEND=" + append, *command]
            _run(command, log)
        if managed:
            refresh_installed_initrd(work, inspection, managed, log)
        return mount_receipt

    def build(self, source: Path, destination_dir: Path, inspection: dict, recipe: dict,
              log: Callable[[str], None]) -> dict:
        source, destination_dir = Path(source), Path(destination_dir).resolve()
        fmt = _input_format(source)
        source = source.resolve()
        _validate_recipe(recipe, inspection)
        from .uefi import plan_migration, migrate
        migration_options = recipe.get("boot_migration")
        migration_plan = plan_migration(inspection, migration_options, recipe.get("allow_network", False))
        if migration_plan["requested"] and not migration_plan["ready_to_migrate"]:
            raise EngineError("UEFI migration blocked: " + " ".join(migration_plan["blockers"]))
        from .platform import plan_platform, prepare_platform, verify_platform
        from .storage import reconcile_mounts, verify_mounts, verify_mount_boot_references
        mount_policy = recipe.get("mount_policy", "auto")
        platform_options = recipe.get("platform_migration")
        platform_plan = plan_platform(inspection, platform_options, recipe.get("allow_network", False),
                                      recipe.get("oci"), target_provider=recipe.get("target", "generic"),
                                      boot_migration=migration_options, mount_policy=mount_policy)
        if platform_plan["requested"] and not platform_plan["ready"]:
            raise EngineError("Hardware compatibility blocked: " + " ".join(platform_plan["blockers"]))
        from .storage import plan_recipe_storage
        storage_plan = plan_recipe_storage(inspection, recipe)
        oci_config = None
        if recipe.get("oci") is not None:
            from .oci import OciConfig, compatibility_plan
            oci_config = OciConfig.model_validate(recipe["oci"])
            preflight = compatibility_plan(inspection, oci_config, recipe.get("allow_network", False), migration_options,
                                           platform_migration=platform_options, mount_policy=mount_policy)
            if preflight["blockers"]:
                raise EngineError("OCI preparation blocked: " + " ".join(preflight["blockers"]))
            if recipe.get("output_format") == "oci":
                from .oci_archive import image_metadata
                image_metadata(oci_config, inspection,
                               shape_resolution=preflight.get("shape_compatibility_resolution"))
        if not self.capabilities()["available"]:
            raise EngineError("Image tools are unavailable. Run the supplied Linux Docker container.")
        destination_dir.mkdir(parents=True, exist_ok=True)
        if source.parent == destination_dir:
            raise EngineError("Build output must use a separate directory from the source image.")
        fresh = _image_info(source, fmt)
        if fresh["virtual-size"] != inspection["virtual_size"]:
            raise EngineError("The source image changed after inspection; import it again.")
        work = destination_dir / "working.qcow2"
        if work.exists():
            raise EngineError("Build directory already contains a working image.")
        final_format = recipe.get("output_format", "qcow2")
        target = recipe.get("target", "generic")
        warnings = ["Output format validated; cloud import and boot testing have not been performed."]
        if storage_plan["requested"]:
            warnings.extend(storage_plan["warnings"])
        if target == "oci" and final_format != "oci":
            warnings.append("Import as QCOW2 and verify firmware, launch mode, agents, and destination boot-volume sizing. OCI metadata is not bundled.")
        if recipe.get("kernel_args") is not None:
            warnings.append("On grubby/BLS guests, requested kernel arguments update matching names and retain other existing arguments.")
        _create_working_copy(source, fmt, fresh, work, log)
        initial_mount_receipt = reconcile_mounts(work, inspection, mount_policy, log)
        from .storage import normalize_rebuild_boot_references
        # fstab reconciliation changes no device identities. The GRUB rewrite
        # checks the live UUIDs and file hash against its projected mapping.
        storage_boot_receipt = normalize_rebuild_boot_references(
            work, inspection, storage_plan.get("projected_boot_updates", []), log)
        inspected_work = storage_plan["requested"] and (initial_mount_receipt["changed"] or storage_boot_receipt["changed"])
        resize_inspection = self.inspect(work, include_editor=False) if inspected_work else inspection
        before_resize = work
        work = self._resize(work, destination_dir, resize_inspection, recipe, log, inspected_work=inspected_work)
        edit_mount_receipt = self._customize(work, resize_inspection, recipe, log)
        mount_receipt = initial_mount_receipt
        if isinstance(edit_mount_receipt, dict):
            mount_receipt = _merge_mount_receipts(mount_receipt, edit_mount_receipt)
        if (work != before_resize or storage_boot_receipt["changed"] or recipe.get("files")
                or customization_requires_execution(recipe, include_ssh=False)):
            # Package scripts, edits and filesystem changes may have altered mounts.
            mount_receipt = _merge_mount_receipts(mount_receipt, reconcile_mounts(work, resize_inspection, mount_policy, log))
        warnings.extend(mount_receipt.get("warnings", []))
        prepared_inspection = None
        if migration_plan["requested"]:
            customized = self.inspect(work, include_editor=False)
            migration = migrate(work, customized, migration_options, recipe.get("allow_network", False), log)
            migration_plan = migration["plan"]
            warnings.extend(migration["warnings"])
            reconciled = reconcile_mounts(work, customized, mount_policy, log)
            mount_receipt = _merge_mount_receipts(mount_receipt, reconciled)
            if not reconciled["changed"]:
                prepared_inspection = migration["inspection"]
        platform_receipt = None
        if platform_plan["requested"]:
            # Preservation starts after the user's explicit storage/kernel/file
            # edits. It never substitutes planned readiness for this inspection.
            log("Checking the working disk against the hardware profile")
            customized = prepared_inspection if prepared_inspection is not None else self.inspect(work, include_editor=False)
            platform_receipt = prepare_platform(work, customized, platform_options, recipe.get("allow_network", False), log,
                                                oci_config=recipe.get("oci"), target_provider=target, mount_policy=mount_policy,
                                                inspected_work=True,
                                                defer_initramfs_to_oci=bool(oci_config and oci_config.guest.prepare))
            prepared_inspection = platform_receipt.pop("_inspection", None)
            if platform_receipt.get("added_esp"):
                # Native preparation adds a verified filesystem to the disk and fstab.
                updated = reconcile_mounts(work, prepared_inspection, mount_policy, log)
                mount_receipt = _merge_mount_receipts(mount_receipt, updated)
                if updated["changed"]:
                    prepared_inspection = None
            warnings.extend(platform_receipt["warnings"])
        if oci_config is not None:
            from .oci_guest import prepare_guest
            # Manual package/configuration edits may invalidate the original evidence.
            log("Checking the working disk against OCI image requirements")
            customized = prepared_inspection if prepared_inspection is not None else self.inspect(work, include_editor=False)
            preparation = prepare_guest(work, customized, oci_config.model_dump(),
                                        recipe.get("allow_network", False), log,
                                        extra_required_modules=platform_plan.get("required_modules", []) if platform_plan["requested"] else (),
                                        platform_migration=platform_options, mount_policy=mount_policy,
                                        deferred_platform=(platform_receipt or {}).get("deferred_initramfs"))
            if (platform_receipt or {}).get("deferred_initramfs") and not preparation.get("combined_verified"):
                raise EngineError("Deferred hardware initramfs preparation was not completed and verified by OCI preparation.")
            prepared_inspection = preparation.pop("_inspection", None)
            warnings.extend(preparation["warnings"])
            if platform_plan["requested"] and preparation.get("verified_initrds"):
                platform_receipt = preparation
        ssh_receipt = None
        from .ssh_access import meaningful as ssh_requested, apply_access, verify_access
        if ssh_requested(recipe.get("ssh_access")):
            # Authentication settings are explicit user edits and must follow
            # cloud/provider preparation, which can rewrite cloud-init policy.
            customized = prepared_inspection if prepared_inspection is not None else self.inspect(work, include_editor=False)
            ssh_receipt = apply_access(work, customized, recipe["ssh_access"], log)
            prepared_inspection = None
            warnings.extend(ssh_receipt["warnings"])
            if platform_plan["requested"] and (platform_options or {}).get("strategy") == "preserve":
                # Re-establish the hardware preservation baseline after these
                # explicitly requested auth edits, then enforce it at export.
                customized = self.inspect(work, include_editor=False)
                platform_receipt = prepare_platform(work, customized, platform_options, recipe.get("allow_network", False), log,
                                                    oci_config=recipe.get("oci"), target_provider=target, mount_policy=mount_policy,
                                                    inspected_work=True)
                prepared_inspection = platform_receipt.pop("_inspection", None)
        # A plain export needs fresh boot, kernel and mount evidence. Only the
        # additional verifiers below consume preparation and initramfs evidence.
        needs_preparation_evidence = (oci_config is not None or migration_plan["requested"]
                                      or platform_plan["requested"] or storage_plan["requested"]
                                      or bool(mount_receipt.get("boot_reference_check_required")))
        if recipe.get("sparsify", True):
            log("Discarding unused guest filesystem blocks")
            _run(["virt-sparsify", "--in-place", "--format", "qcow2", str(work)], log)
            prepared_inspection = None
        aligned_size = None
        if final_format in {"gcp", "vhd"}:
            alignment = GIB if final_format == "gcp" else MIB
            size = (prepared_inspection["virtual_size"] if prepared_inspection is not None
                    else _image_info(work)["virtual-size"])
            aligned_size = ((size + alignment - 1) // alignment) * alignment
            if size != aligned_size:
                # Disk-only growth needs the current capacity. Check the QCOW2
                # before virt-resize relocates GPT, then inspect the aligned guest.
                if prepared_inspection is None:
                    _run(["qemu-img", "check", "-f", "qcow2", str(work)], log)
                work = self._resize(work, destination_dir, {"virtual_size": size},
                                    {"disk_size_gib": aligned_size / GIB}, log)
                prepared_inspection = None
        # Each real working-image inspection includes a QCOW2 consistency check.
        if prepared_inspection is None:
            log("Inspecting the customized guest")
            result_inspection = self.inspect(work, include_editor=False, include_preparation=needs_preparation_evidence)
        else:
            log("Using the final inspected guest state; no disk changes since preparation")
            result_inspection = prepared_inspection
        if normalize_arch(result_inspection.get("os", {}).get("arch")) != normalize_arch(inspection["os"]["arch"]):
            raise EngineError("Export changed or lost the guest CPU architecture; architecture conversion is unsupported.")
        if inspection.get("kernels") and not result_inspection.get("kernels"):
            raise EngineError("Customization removed every detected kernel; at least one boot kernel must remain.")
        virtual_size = result_inspection["virtual_size"]
        if aligned_size is not None and virtual_size != aligned_size:
            raise EngineError("Aligned working image has unexpected virtual capacity.")
        if migration_plan["requested"]:
            final_boot = result_inspection.get("boot") or {}
            if "UEFI_64" not in final_boot.get("supported_firmware", []):
                raise EngineError("Final export lost UEFI support after migration; export was stopped.")
            if migration_plan["layout"]["action"] != "already_uefi":
                from .uefi import _preserved
                preserved = _preserved(migration["inspection"]["uefi_migration"]["layout"], result_inspection.get("uefi_migration", {}).get("layout", {}))
                if not preserved:
                    raise EngineError("Final export changed disk structures after UEFI migration.")
                if "BIOS" not in final_boot.get("supported_firmware", []) or not any(loader.get("fallback") and loader.get("device") == migration_plan["layout"]["esp_device"] for loader in final_boot.get("efi_loaders", [])):
                    raise EngineError("Final export must preserve BIOS and the installed UEFI fallback after migration.")
        if oci_config is not None:
            selected = oci_config.capabilities.get("Compute.Firmware")
            required = (selected.values or [selected.default_value]) if selected else []
            supported = (result_inspection.get("boot") or {}).get("supported_firmware", [])
            missing = [firmware for firmware in required if firmware not in supported]
            if missing:
                raise EngineError("Final OCI image lacks verified installed firmware support for "
                                  + ", ".join(missing) + "; export was stopped.")
        storage_result = None
        if storage_plan["requested"]:
            from .storage import verify_storage
            storage_result = verify_storage(result_inspection, storage_plan, expected_disk_size=virtual_size)
            if not storage_result["ready"]:
                raise EngineError("Final storage rebuild verification failed: " + " ".join(storage_result["blockers"]))
            storage_result["plan"] = storage_plan
            storage_result["boot_reference_updates"] = storage_boot_receipt
        platform_result = None
        if platform_plan["requested"]:
            platform_result = verify_platform(result_inspection, platform_options, oci_config=recipe.get("oci"),
                                              target_provider=target, receipt=platform_receipt, mount_policy=mount_policy)
            if not platform_result["ready"]:
                raise EngineError("Final hardware compatibility verification failed: " + " ".join(platform_result["blockers"]))
            if platform_receipt and platform_receipt.get("combined_platform"):
                from .oci_guest import verify_shared_preparation
                shared = verify_shared_preparation(result_inspection, oci_config, platform_options, platform_receipt,
                                                   mount_policy=mount_policy)
                if not shared["ready"]:
                    raise EngineError("Final combined hardware/OCI verification failed: " + " ".join(shared["blockers"]))
        ssh_result = verify_access(work, ssh_receipt)
        if ssh_result is not None and not ssh_result["ready"]:
            raise EngineError("Final SSH access verification failed: " + " ".join(ssh_result["blockers"]))
        from .storage import plan_mounts
        final_mounts = plan_mounts(result_inspection, mount_policy, require_original=True)
        mount_result = verify_mounts(work, mount_receipt, inspection=final_mounts if final_mounts.get("file_state") else None)
        if not mount_result["ready"]:
            raise EngineError("Final mount verification failed: " + " ".join(mount_result["blockers"]))
        boot_mount_result = verify_mount_boot_references(result_inspection, mount_receipt)
        if not boot_mount_result["ready"]:
            raise EngineError("Final boot mount verification failed: " + " ".join(boot_mount_result["blockers"]))
        mount_result.update(policy=mount_policy, changes=mount_receipt.get("changes", []),
                            uuid_map=mount_receipt.get("uuid_map", []), boot_references=boot_mount_result)
        shape_resolution = None
        if oci_config is not None:
            from .oci_shapes import resolve_shape_compatibility
            shape_resolution = resolve_shape_compatibility(result_inspection, oci_config, platform_options,
                                                          project_platform=False)
            if shape_resolution["excluded_explicit"]:
                reasons = dict.fromkeys(item["reason"] for item in shape_resolution["excluded_explicit"])
                raise EngineError("Final OCI shape verification failed: " + " ".join(reasons))
        filenames = {"qcow2": "image.qcow2", "raw": "image.raw", "vhd": "image.vhd", "gcp": "image.tar.gz", "oci": "image.oci"}
        output = destination_dir / filenames[final_format]
        conversion = (destination_dir / "disk.raw" if final_format == "gcp" else
                      destination_dir / "archive-disk.qcow2" if final_format == "oci" else output)
        qemu_format = {"qcow2": "qcow2", "raw": "raw", "vhd": "vpc", "gcp": "raw", "oci": "qcow2"}[final_format]
        command = ["qemu-img", "convert", "-f", "qcow2", "-O", qemu_format]
        if final_format in {"qcow2", "oci"}:
            command += ["-o", "compat=1.1,compression_type=zlib,cluster_size=131072"]
            if recipe.get("compress", True):
                command += ["-c"]
        elif final_format == "vhd":
            command += ["-o", "subformat=fixed,force_size"]
        command += [str(work), str(conversion)]
        log("Converting to " + ("QCOW2 for the OCI archive" if final_format == "oci" else final_format))
        _run(command, log)
        if final_format in {"qcow2", "oci"}:
            _run(["qemu-img", "check", "-f", "qcow2", str(conversion)], log)
        log("Comparing every guest-visible byte after format conversion")
        _run(["qemu-img", "compare", "-f", "qcow2", "-F", qemu_format, str(work), str(conversion)], log)
        output_info = _image_info(conversion, qemu_format)
        if output_info["virtual-size"] != virtual_size:
            raise EngineError("Export virtual capacity differs from the prepared disk.")
        archive_receipt = None
        if final_format == "oci":
            from .oci_archive import write_archive
            log("Packaging output.QCOW2 and image_metadata.json as an OCI image archive")
            archive_receipt = write_archive(output, conversion, oci_config, result_inspection, log,
                                            shape_resolution=shape_resolution)
            warnings.extend(archive_receipt.get("warnings", []))
            conversion.unlink()
        elif final_format == "gcp":
            log("Packaging a root-level disk.raw for Google Cloud")
            _package_gcp(output, conversion, log)
            conversion.unlink()
        if archive_receipt is not None:
            output_sha256 = archive_receipt["archive_sha256"]
        else:
            log("Calculating artifact SHA-256")
            with output.open("rb") as stream:
                output_sha256 = hashlib.file_digest(stream, "sha256").hexdigest()
        work.unlink()
        from .destinations import _operating_system
        return {"artifact_path": str(output), "filename": output.name, "format": final_format,
                "architecture": normalize_arch(result_inspection["os"]["arch"]),
                "virtual_size": virtual_size, "sha256": output_sha256, "warnings": warnings,
                "boot": result_inspection.get("boot"),
                "storage_rebuild": storage_result if not (recipe.get("storage_resize") or {}).get("enabled") else None,
                "storage_resize": storage_result if (recipe.get("storage_resize") or {}).get("enabled") else None,
                "platform_migration": platform_result, "ssh_access": ssh_result,
                "mount_reconciliation": mount_result,
                **({"shape_compatibility_resolution": shape_resolution} if shape_resolution is not None else {}),
                **({"oci_archive_os": _operating_system(result_inspection)} if oci_config and final_format == "qcow2" else {}),
                **({"oci_archive": archive_receipt} if archive_receipt is not None else {})}
