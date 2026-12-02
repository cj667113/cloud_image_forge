"""GRUB Legacy / nash preparation for a VM exposing transitional PCI VirtIO block.

The original boot menu entry and initrd stay on disk. The alternate initrd keeps
the guest's own early userspace and loads installed modules before device discovery.
"""
from __future__ import annotations

import gzip
import hashlib
import io
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath
import re
import stat
import tempfile
import zlib

from .architecture import normalize_arch
from .initramfs import parse_file


DISK_MODULES = ("virtio", "virtio_ring", "virtio_pci", "virtio_blk")
NIC_MODULE = "virtio_net"
DEVICE_IDS = {
    "virtio_pci": ("pci:v00001AF4d00001000sv00001AF4sd00000001bc02sc00i00",
                   "pci:v00001AF4d00001001sv00001AF4sd00000002bc01sc00i00"),
    "virtio_net": ("virtio:d00000001v00001AF4",),
    "virtio_blk": ("virtio:d00000002v00001AF4",),
}
IFCFG = "/etc/sysconfig/network-scripts/ifcfg-eth0"
MODPROBE = "/etc/modprobe.conf"
SUFFIX = "-forge-virtio-blk.img"
TITLE_SUFFIX = " (Forge VirtIO block)"
MIB = 1024 * 1024


def _digest(value):
    return hashlib.sha256(value).hexdigest()


def _file(g, path, limit):
    from .platform import _safe_path
    _safe_path(g, path)
    size = g.filesize(path) if g.is_file(path) else 0
    if not 0 < size <= limit:
        raise ValueError(f"Expected a bounded, nonempty regular file at {path}.")
    data = b"".join(g.pread(path, min(MIB, size - offset), offset) for offset in range(0, size, MIB))
    if len(data) != size:
        raise ValueError(f"Could not read all of {path}.")
    return data


def _text(g, path, limit=256 * 1024):
    data = _file(g, path, limit).decode("utf-8")
    if "\x00" in data or "\r" in data:
        raise ValueError(f"Unsupported text encoding or line ending in {path}.")
    return data


def _menu(text, disk_partition, mountpoint, root):
    """Clone only a conventional, literal root/kernel/initrd stanza."""
    titles = list(re.finditer(r"^title[ \t]+([^\n]+)$", text, re.M))
    globals_text = text[:titles[0].start()] if titles else text
    defaults = list(re.finditer(r"^default[ \t]*=[ \t]*(\d+)[ \t]*$", globals_text, re.M))
    if (len(defaults) != 1 or int(defaults[0][1]) >= len(titles) or
            any(line.strip() and not line.lstrip().startswith("#") and not re.fullmatch(
                r"(?:default[ \t]*=[ \t]*\d+|timeout[ \t]*=[ \t]*\d+|hiddenmenu|splashimage=\(hd0,\d+\)/[\w./-]+)", line.strip())
                for line in globals_text.splitlines())):
        raise ValueError("GRUB Legacy needs a numeric default and a conventional local boot menu.")
    selected = int(defaults[0][1])
    generated = [i for i, title in enumerate(titles) if title[1].endswith(TITLE_SUFFIX)]
    entries = [text[title.start():titles[i+1].start() if i+1 < len(titles) else len(text)].rstrip("\n")
               for i, title in enumerate(titles)]
    if generated:
        if generated != [selected] or selected != len(entries)-1:
            raise ValueError("The existing Forge GRUB entry is ambiguous or is not the selected default.")
        fallback_title = titles[selected][1][:-len(TITLE_SUFFIX)]
        originals = [i for i, title in enumerate(titles) if title[1] == fallback_title]
        if len(originals) != 1:
            raise ValueError("The original GRUB fallback entry is missing or ambiguous.")
        original = originals[0]
    else:
        original = selected
        if sum(title[1] == titles[original][1] for title in titles) != 1:
            raise ValueError("GRUB's selected title is ambiguous.")
    entry = entries[original]
    commands = [line.strip() for line in entry.splitlines()[1:] if line.strip() and not line.lstrip().startswith("#")]
    prefix = "/boot/" if mountpoint == "/" else "/"
    if len(commands) != 3 or commands[0] != f"root (hd0,{disk_partition-1})":
        raise ValueError("Expected a single local GRUB root, kernel and initrd in the selected entry.")
    kernel = re.fullmatch(r"kernel\s+" + re.escape(prefix) + r"vmlinuz-([\w.+-]+)\s+([\w/=. ,:+-]+)", commands[1])
    if not kernel or [v for v in kernel[2].split() if v.startswith("root=")] != ["root=" + root]:
        raise ValueError("GRUB must select the independently inspected LVM root by its stable name.")
    version = kernel[1]
    original_name = prefix + "initrd-" + version + ".img"
    new_name = prefix + "initrd-" + version + SUFFIX
    if commands[2].split() != ["initrd", original_name]:
        raise ValueError("GRUB's selected initrd does not match its installed kernel.")
    new_entry = re.sub(r"^(title[^\n]+)$", r"\1" + TITLE_SUFFIX, entry, count=1, flags=re.M)
    new_entry = re.sub(r"^(\s*initrd[ \t]+)" + re.escape(original_name) + r"(?=[ \t]*$)",
                       lambda m: m[1] + new_name, new_entry, count=1, flags=re.M)
    if generated and entries[selected] != new_entry:
        raise ValueError("The selected Forge GRUB entry differs from the verified fallback kernel and arguments.")
    base = text[:titles[selected].start()].rstrip("\n") if generated else text.rstrip("\n")
    # Canonicalize the numeric default in the baseline so adding the alternate
    # entry does not alter the proof of the complete source/fallback menu.
    default = defaults[0]
    normalized = base[:default.start(1)] + str(original) + base[default.end(1):]
    if generated:
        new_menu = text
    else:
        new_menu = base[:default.start(1)] + str(len(entries)) + base[default.end(1):] + "\n" + new_entry + "\n"
    return version, bool(generated), new_menu, _digest(normalized.encode())


def _modules(g, version, required=(*DISK_MODULES, NIC_MODULE), device_ids=DEVICE_IDS):
    base = "/lib/modules/" + version + "/"
    paths = {}
    for line in _text(g, base + "modules.dep", 16*MIB).splitlines():
        raw, colon, deps = line.partition(":")
        name = PurePosixPath(raw).name.removesuffix(".ko")
        if name not in required:
            continue
        relative = raw.removeprefix(base)
        if (not colon or name in paths or not raw.endswith(".ko") or
                not re.fullmatch(r"[A-Za-z0-9_./+-]+", relative) or relative.startswith("/") or
                str(PurePosixPath(relative)) != relative or ".." in PurePosixPath(relative).parts):
            raise ValueError(f"Ambiguous or unverified installed module path for {name}.")
        if name in DISK_MODULES and any(PurePosixPath(d).name.removesuffix(".ko") not in DISK_MODULES[:DISK_MODULES.index(name)] for d in deps.split()):
            raise ValueError(f"Additional early boot dependencies for {name} require manual preparation.")
        paths[name] = base + relative
    missing = set(required) - paths.keys()
    if missing:
        raise ValueError("Missing installed kernel modules: " + ", ".join(sorted(missing)))
    modules = {}
    for name, path in paths.items():
        data = _file(g, path, 4*MIB)
        if (data[:6] != b"\x7fELF\x02\x01" or data[16:20] != b"\x01\x00\x3e\x00" or
                b"vermagic=" + version.encode() + b" " not in data):
            raise ValueError(f"Module {name} does not match this x86_64 kernel version.")
        # Check upstream device IDs in the module's own modinfo. Transitional
        # VirtIO net and block use PCI 1af4:1000 and 1af4:1001 respectively.
        aliases = [s.decode("ascii") for s in re.findall(rb"(?:^|\x00)alias=([\x21-\x7e]+)(?=\x00)", data)]
        if any(not any(fnmatchcase(device, alias) for alias in aliases) for device in device_ids.get(name, ())):
            raise ValueError(f"Module {name} does not advertise the required PCI or VirtIO device.")
        modules[name] = data
    return modules


def _unpack(image):
    decoder = zlib.decompressobj(31)
    raw = decoder.decompress(image, 64*MIB + 1)
    if len(raw) > 64*MIB or not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
        raise ValueError("Expected one bounded gzip-compressed nash initrd.")
    return raw


def _alternate(original, modules, root):
    """Preserve newc headers, metadata, links and data except /init and new drivers."""
    raw = _unpack(original)
    archive = parse_file(io.BytesIO(raw))
    nash = archive._regular_target("bin/nash")
    if (archive.kinds.get("init") != stat.S_IFREG or archive.kinds.get("lib") != stat.S_IFDIR or
            not nash):
        raise ValueError("A regular nash init and module directory are required.")
    if any(f"lib/{name}.ko" in archive.kinds for name in DISK_MODULES):
        raise ValueError("The source initrd already has a custom VirtIO layout; its load order cannot be inferred.")
    # parse_file has already checked every header, size, name and alignment.
    offset, patched = 0, False
    new = bytearray()
    while raw[offset:offset+6] == b"070701":
        header = raw[offset:offset+110]
        length = int(header[94:102], 16)
        size = int(header[54:62], 16)
        name = raw[offset+110:offset+109+length].decode()
        while name.startswith("./"):
            name = name[2:]
        start = (offset + 110 + length + 3) & ~3
        end = (start + size + 3) & ~3
        if name == "TRAILER!!!":
            if not patched or any(raw[end:]):
                raise ValueError("Expected one nash CPIO archive with an executable, patched init.")
            for i, module in enumerate(DISK_MODULES):
                filename = f"lib/{module}.ko".encode() + b"\x00"
                data = modules[module]
                # Unique inode numbers are unnecessary for single-link regular files.
                fields = (i+1, stat.S_IFREG | 0o644, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(filename), 0)
                new.extend(b"070701" + b"".join(b"%08x" % f for f in fields) + filename)
                new.extend(bytes(-len(new) % 4))
                new.extend(data)
                new.extend(bytes(-len(new) % 4))
            new.extend(raw[offset:end])
            return bytes(new)
        if name == nash and not int(header[14:22], 16) & 0o111:
            raise ValueError("The boot archive's nash interpreter is not executable.")
        if name == "init":
            init = raw[start:start+size]
            anchor = b"\nmkblkdevs\n"
            mkroot = re.search(rb"^mkrootdev\s+[^\n]* " + re.escape(root.encode()) + rb"[ \t]*$", init, re.M)
            discovery = init.find(anchor)
            activate = init.find(b"\nlvm vgchange -ay ")
            if (not init.startswith(b"#!/bin/nash\n") or not mkroot or not 0 < discovery < activate < mkroot.start() or
                    not init.rstrip().endswith(b"\nswitchroot") or int(header[38:46], 16) != 1 or
                    not int(header[14:22], 16) & 0o111):
                raise ValueError("The nash program does not establish the inspected LVM root after device discovery.")
            loads = b"".join(b"insmod /lib/" + mod.encode() + b".ko\n" for mod in DISK_MODULES)
            init = init.replace(anchor, b"\n" + loads + anchor[1:], 1)
            new.extend(header[:54] + b"%08x" % len(init) + raw[offset+62:start] + init)
            new.extend(bytes(-len(new) % 4))
            patched = True
        else:
            new.extend(raw[offset:end])
        offset = end
    raise ValueError("Missing nash initrd trailer.")


def _network(g, nic=NIC_MODULE):
    system_network = _text(g, "/etc/sysconfig/network")
    if re.findall(r"^\s*NETWORKING\s*=\s*([^\s#]+)", system_network, re.M) != ["yes"]:
        raise ValueError("Legacy network preparation requires NETWORKING=yes in /etc/sysconfig/network.")
    ifcfg = _text(g, IFCFG)
    assignments = {}
    for line in ifcfg.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        match = re.fullmatch(r"(DEVICE|ONBOOT|BOOTPROTO|HWADDR|TYPE)=([\w:.-]+)", line)
        if not match or match[1] in assignments:
            raise ValueError("Legacy network preparation requires a simple, unambiguous DHCP eth0 configuration.")
        assignments[match[1]] = match[2]
    if (assignments.get("DEVICE"), assignments.get("ONBOOT"), assignments.get("BOOTPROTO")) != ("eth0", "yes", "dhcp"):
        raise ValueError("Legacy network preparation requires eth0 to enable DHCP at boot.")
    modprobe = _text(g, MODPROBE)
    if any(name.replace("-", "_") in ({*DISK_MODULES, NIC_MODULE} if nic == NIC_MODULE else {nic})
           for name in re.findall(r"^[ \t]*(?:blacklist|install)[ \t]+([^\s#]+)", modprobe, re.M)):
        raise ValueError("A required driver is disabled in /etc/modprobe.conf.")
    aliases = re.findall(r"^[ \t]*alias[ \t]+eth0[ \t]+([^\n#]+?)[ \t]*(?:#.*)?$", modprobe, re.M)
    if len(aliases) != 1 or aliases[0] not in {"e1000", NIC_MODULE}:
        raise ValueError("Legacy network preparation requires a known eth0 module alias.")
    edits = {IFCFG: re.sub(r"^HWADDR=[^\n]+\n?", "", ifcfg, flags=re.M),
             MODPROBE: re.sub(r"^([ \t]*alias[ \t]+eth0[ \t]+)(?:e1000|virtio_net)\b", r"\g<1>" + nic, modprobe, flags=re.M)}
    return {path: value.encode() for path, value in edits.items() if value != {IFCFG: ifcfg, MODPROBE: modprobe}[path]}


def _boot_location(g, root, partitions, boot):
    proof = boot.get("grub_legacy") or {}
    partition = next((p for p in partitions if p["device"] == proof.get("device")), {})
    mountpoint = partition.get("mountpoint")
    location = proof.get("config", "")
    if mountpoint not in ("/", "/boot") or location not in {"/grub/grub.conf", "/grub/menu.lst", "/boot/grub/grub.conf", "/boot/grub/menu.lst"}:
        raise ValueError("The verified GRUB Legacy configuration must be on the mounted boot filesystem.")
    grub = mountpoint.rstrip("/") + location
    if (grub not in {"/boot/grub/grub.conf", "/boot/grub/menu.lst"} or
            not re.fullmatch(r"/dev/sda[1-4]", partition["device"]) or
            not re.fullmatch(r"/dev/[\w.+-]+/[\w.+-]+", root) or g.lvm_canonical_lv_name(root) != root):
        raise ValueError("Expected a verified primary boot partition and a named LVM root.")
    if g.inspect_get_major_version(root) != 5 or g.inspect_get_arch(root) != "x86_64":
        raise ValueError("This boot profile requires an x86_64 EL5 nash guest.")
    return grub, int(partition["device"][-1]), mountpoint


def _boot_entry(g, root, partitions, boot, evidence):
    grub, number, mountpoint = _boot_location(g, root, partitions, boot)
    menu = _text(g, grub)
    version, prepared, new_menu, fallback = _menu(menu, number, mountpoint, root)
    evidence.update(selected_kernel=version, prepared=prepared)
    if not re.fullmatch(r"2\.6\.18-[\w.+-]*el5[\w.+-]*", version):
        raise ValueError("The selected kernel is outside the supported EL5 nash family.")
    kernel = "/boot/vmlinuz-" + version
    from .platform import _safe_path
    _safe_path(g, kernel)
    if not g.is_file(kernel) or not g.filesize(kernel):
        raise ValueError("The GRUB-selected kernel is missing.")
    return grub, kernel, version, prepared, new_menu, fallback


def _state(g, root, partitions, boot, evidence, *, collect_writes=False, refresh_initrd=False):
    from .platform import _safe_path
    grub, kernel, version, prepared, new_menu, fallback = _boot_entry(g, root, partitions, boot, evidence)
    modules = _modules(g, version)
    original = "/boot/initrd-" + version + ".img"
    alternate = "/boot/initrd-" + version + SUFFIX
    source = _file(g, original, 32*MIB)
    projected = _alternate(source, modules, root)
    _safe_path(g, alternate)
    if prepared:
        if _unpack(_file(g, alternate, 32*MIB)) != projected:
            raise ValueError("The selected VirtIO initrd differs from the verified original archive and installed modules.")
    elif g.exists(alternate):
        raise ValueError("The proposed alternate initrd filename is already in use.")
    network = _network(g)
    evidence.update(network_ready=not network, config=grub, alternate=alternate,
                    fallback_menu_sha256=fallback, fallback_initrd_sha256=_digest(source),
                    kernel_sha256=g.checksum("sha256", kernel), alternate_cpio_sha256=_digest(projected),
                    nic_sha256=_digest(modules[NIC_MODULE]))
    if collect_writes:
        if not prepared or refresh_initrd:
            network[alternate] = gzip.compress(projected, compresslevel=6, mtime=0)
        if not prepared:
            network[grub] = new_menu.encode()
        return network


def inspect_legacy_virtio(g, root, partitions, boot):
    if not boot.get("grub_legacy"):
        return {}
    result = {"version": 1, "errors": []}
    try:
        _state(g, root, partitions, boot, result)
    except (RuntimeError, ValueError, AttributeError, OSError, zlib.error) as exc:
        result["errors"].append(str(exc))
    return result


def plan_legacy_virtio(inspection, options, plan, target_provider, oci_config, boot_migration):
    from .storage import plan_mounts
    blockers = plan["blockers"]
    evidence = inspection.get("platform", {}).get("legacy_virtio") or {}
    if target_provider != "generic" or oci_config:
        blockers.append("This profile requires a transitional VirtIO block disk. OCI paravirtualized boot uses a VirtIO SCSI controller and needs the virtio_scsi driver.")
    if (options.get("target") != "vm" or options.get("network_attachment") != "paravirtualized"
            or options.get("strategy", "reconfigure") not in {"reconfigure", "preserve"}):
        blockers.append("Select a VM with transitional VirtIO block and VirtIO networking.")
    if options.get("configure_serial_console", False) or options.get("install_packages") or (boot_migration or {}).get("enabled"):
        blockers.append("Use the guest's existing BIOS, console and packages for legacy VirtIO preparation.")
    arch = normalize_arch(inspection.get("os", {}).get("arch"))
    if arch != "x86_64" or inspection.get("boot", {}).get("mode") != "bios":
        blockers.append("Legacy VirtIO block requires verified x86_64 GRUB Legacy BIOS boot.")
    if evidence.get("version") != 1 or (not evidence.get("errors") and not all(
            evidence.get(key) for key in ("selected_kernel", "fallback_menu_sha256", "fallback_initrd_sha256",
                                           "alternate_cpio_sha256", "kernel_sha256", "nic_sha256"))):
        blockers.append("Refresh inspection to verify GRUB Legacy, its selected nash initrd and matching VirtIO drivers.")
    blockers.extend(evidence.get("errors", []))
    platform = inspection.get("platform") or {}
    if platform.get("persistent_network_files"):
        blockers.append("Persistent guest NIC naming must be resolved before legacy VirtIO preparation.")
    if set(platform.get("blacklisted_modules", [])) & {*DISK_MODULES, NIC_MODULE}:
        blockers.append("Required legacy VirtIO drivers are disabled by the guest.")
    if options.get("strategy") == "preserve" and not evidence.get("prepared"):
        blockers.append("Select Reconfigure to add the alternate VirtIO boot entry on the working copy.")
    if not options.get("configure_network", True) and not evidence.get("network_ready"):
        blockers.append("Enable network configuration to adapt the eth0 alias and DHCP MAC binding for VirtIO.")
    mounts = plan_mounts(inspection, plan["mount_policy"], require_original=True)
    blockers.extend(mounts.get("errors", []))
    plan.update(required_modules=[*DISK_MODULES, NIC_MODULE], effective_firmware="BIOS",
                provider_supported=False, initramfs_backend="nash", network_backend="network-scripts",
                ready=not blockers)
    if evidence.get("version") == 1 and not evidence.get("prepared"):
        plan["actions"].append("Add and select an alternate GRUB Legacy entry with the guest's VirtIO block drivers. Keep the original kernel entry and initrd.")
    if options.get("configure_network") and not evidence.get("network_ready"):
        plan["actions"].append("Use virtio_net for eth0 and remove its old DHCP MAC binding.")
    plan["warnings"].append("The destination must present transitional VirtIO PCI block and network devices. A launch on the selected hypervisor is still required.")
    return plan


def verify_legacy_virtio(inspection, options, plan, receipt=None):
    evidence = inspection.get("platform", {}).get("legacy_virtio") or {}
    blockers = plan["blockers"]
    if not (evidence.get("prepared") and evidence.get("network_ready")):
        blockers.append("The selected VirtIO GRUB entry, alternate initrd and DHCP network must verify on the output disk.")
    if receipt is not None:
        previous = receipt.get("legacy_virtio") or {}
        if not previous or evidence != previous:
            blockers.append("The verified legacy boot, fallback or network evidence changed after preparation.")
    plan.update(ready=not blockers, verified=not blockers)
    return plan


def write_alternate(g, live, content):
    from .engine import EngineError
    path = live["alternate"]
    if g.is_symlink(path) or (g.exists(path) and (
            not live["prepared"] or g.statns(path)["st_nlink"] != 1
            or _digest(_unpack(_file(g, path, 32*MIB))) != live["alternate_cpio_sha256"])):
        raise EngineError("An existing alternate initrd would be overwritten.")
    with tempfile.NamedTemporaryFile() as staging:
        staging.write(content)
        staging.flush()
        g.upload(staging.name, path)
    original = "/boot/initrd-" + live["selected_kernel"] + ".img"
    attributes = g.statns(original)
    g.chown(attributes["st_uid"], attributes["st_gid"], path)
    g.chmod(attributes["st_mode"] & 0o7777, path)
    if _digest(_unpack(_file(g, path, 32*MIB))) != live["alternate_cpio_sha256"]:
        raise EngineError("Rebuilt legacy VirtIO initramfs failed verification.")


def prepare_legacy_virtio(work: Path, inspection, options, plan, log):
    from .engine import EngineError, ImageEngine, _guest, _mount, _relabel_edited_files, _roots
    previous = inspection["platform"]["legacy_virtio"]
    for action in plan["actions"]:
        log(action)
    with _guest(work, "qcow2", readonly=True) as g:
        root = _roots(g)
        _mount(g, root, True)
        live = {"version": 1, "errors": []}
        edits = _state(g, root, inspection["partitions"], inspection["boot"], live, collect_writes=True,
                       refresh_initrd=options.get("strategy", "reconfigure") == "reconfigure")
    if live != previous:
        raise EngineError("The working disk's legacy boot or driver evidence changed after planning.")
    if not options.get("configure_network", True) and (IFCFG in edits or MODPROBE in edits):
        raise EngineError("The working disk requires network changes that are disabled in this recipe.")
    if edits:
        if options.get("strategy") == "preserve":
            raise EngineError("Legacy preservation requires a previously prepared disk.")
        # Apply the boot selector last. Operations run only on the build's dedicated copy.
        with _guest(work, "qcow2", readonly=False) as g:
            _mount(g, _roots(g), False)
            for path, content in edits.items():
                if path == live["alternate"]:
                    write_alternate(g, live, content)
                else:
                    # Editing regular single-link files in place retains ownership, mode and xattrs.
                    if g.statns(path)["st_nlink"] != 1:
                        raise EngineError(f"Legacy preparation cannot replace a hard-linked {path}.")
                    g.write(path, content)
            _relabel_edited_files(g, [live["alternate"]] if live["alternate"] in edits else [])
    after = ImageEngine().inspect(work, include_editor=False) if edits else inspection
    new = after["platform"].get("legacy_virtio") or {}
    if (new.get("errors") or not new.get("prepared") or not new.get("network_ready") or
            any(new.get(key) != value for key, value in previous.items() if key not in {"prepared", "network_ready"})):
        raise EngineError("Legacy VirtIO output, original fallback or DHCP verification failed: " + " ".join(new.get("errors", [])))
    return {**plan, "verified": True, "legacy_virtio": new, "_inspection": after}
