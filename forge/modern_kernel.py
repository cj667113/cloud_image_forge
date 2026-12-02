"""Install a parallel Oracle UEK boot chain on an inspected CentOS 5 working disk."""
from __future__ import annotations

import json
from pathlib import Path
import re
import tempfile

from .emulated_ide import _network_service
from .kernel_kit import VERSION
from .kernel_profile import PROFILE, PROFILES, UEK6_PROFILE, evidence_key
from .legacy_virtio import IFCFG, MODPROBE, MIB, _boot_location, _digest, _file, _menu, _network, _text
from .platform import _safe_path

KIT = Path("/opt/forge-el5-kernel")
UEK6_KIT = Path("/opt/forge-el5-uek6")
MODULES = "/lib/modules/" + VERSION
GRUB_DEFAULT = re.compile(r"^(default[ \t]*=[ \t]*)(\d+)([ \t]*)$", re.M)
GRUB_SERIAL = "serial --unit=0 --speed=115200\nterminal --timeout=5 serial console\n"
GRUB_GRAPHICS = re.compile(r"^[ \t]*(?:hiddenmenu|splashimage=[^\n]+)[ \t]*$", re.M)
DISABLED_GRAPHICS = "# Forge text menu: "
# Both devices receive kernel output. Keeping tty1 as /dev/console prevents
# EL5 kudzu from adding a second serial getty and granting ttyS0 root login.
KERNEL_SERIAL = " console=ttyS0,115200n8 console=tty1"
# On OCI E5 this UEK4 initcall panics while patching the PV ticketlock key.
# Its KVM wait hook was installed earlier, so a second vCPU must never start.
KVM_SPINLOCK_ARG = "initcall_blacklist=kvm_spinlock_init_jump"
SINGLE_VCPU_ARG = "nr_cpus=1"
KVM_BOOT_ARGS = KVM_SPINLOCK_ARG + " " + SINGLE_VCPU_ARG
INITTAB = "/etc/inittab"
AGETTY = "/sbin/agetty"
SERIAL_GETTY = AGETTY + " -L 115200 ttyS0 vt100"


STANDALONE_RECOVERY = "Oracle UEK4 recovery (1 vCPU)"
STANDALONE_UEK6 = "CentOS 5.11 - Oracle UEK6 (E5 multicore)"
UEK6_ARGS = "vsyscall=emulate"


def _kit_dir(profile):
    return KIT if profile == PROFILE else UEK6_KIT


def _title(profile):
    return "Forge " + profile.removeprefix("el5_").upper() + " (" + PROFILES[profile].VERSION + ")"


def _boot_menu(text, number, mountpoint, root, *, enable_serial=False, kernel_profile=PROFILE):
    """Verify each managed stanza before switching the default; retain all source entries."""
    titles = list(re.finditer(r"^title[ \t]+([^\n]+)$", text, re.M))
    if not titles or not text.endswith("\n"):
        raise ValueError("Expected a complete GRUB Legacy menu ending with a newline.")
    preamble = text[:titles[0].start()]
    defaults = list(GRUB_DEFAULT.finditer(preamble))
    if len(defaults) != 1:
        raise ValueError("Expected exactly one numeric GRUB default.")
    selected = int(defaults[0][2])
    if defaults[0][2] != str(selected) or selected >= len(titles):
        raise ValueError("GRUB needs a canonical decimal default selecting an existing title.")
    managed_titles = (_title(PROFILE), _title(UEK6_PROFILE), STANDALONE_UEK6, STANDALONE_RECOVERY)
    managed = [i for i, title in enumerate(titles) if title[1].startswith(managed_titles)]
    fallback = selected
    selected_profile = None
    standalone = False
    had_serial = bool(managed) and preamble.endswith(GRUB_SERIAL)
    if managed:
        if selected != len(titles)-1:
            raise ValueError("The managed kernel must be the selected final GRUB entry.")
        title = titles[selected][1]
        standalone = title == STANDALONE_UEK6
        if standalone:
            # The previously distributed UEK6 archive has one source stanza,
            # a one-vCPU UEK4 recovery stanza and the selected UEK6 stanza.
            if managed != [1, 2] or selected != 2 or titles[1][1] != STANDALONE_RECOVERY:
                raise ValueError("The standalone UEK6 boot menu or fallback is ambiguous.")
            selected_profile, fallback = UEK6_PROFILE, 0
        else:
            selected_profile = UEK6_PROFILE if title.startswith(_title(UEK6_PROFILE)) else PROFILE
            marker = re.fullmatch(re.escape(_title(selected_profile)) + r" - fallback (\d+)", title)
            if managed != [selected] or not marker or int(marker[1]) >= selected:
                raise ValueError("The Forge kernel menu entry or its fallback selection is ambiguous.")
            fallback = int(marker[1])
        if kernel_profile == PROFILE and selected_profile == UEK6_PROFILE:
            raise ValueError("UEK6 is already selected. Use its destination profile to retain multicore boot.")
    elif any(line.startswith(DISABLED_GRAPHICS) for line in preamble.splitlines()):
        raise ValueError("The source GRUB menu contains an ambiguous Forge text-menu marker.")

    first_managed = titles[managed[0]].start() if managed else len(text)
    entries = text[titles[0].start():first_managed]
    original_preamble = preamble.removesuffix(GRUB_SERIAL) if had_serial else preamble
    if managed:
        original_preamble = re.sub("^" + re.escape(DISABLED_GRAPHICS), "", original_preamble, flags=re.M)
    def select(header, index):
        return GRUB_DEFAULT.sub(lambda m: m[1] + str(index) + m[3], header, count=1)
    base = select(original_preamble, fallback) + entries
    version, legacy_prepared, _, _ = _menu(base, number, mountpoint, root)
    if legacy_prepared or not re.fullmatch(r"2\.6\.18-[\w.+-]*el5[\w.+-]*", version):
        raise ValueError("Select the original EL5 2.6.18 GRUB kernel and initrd as the fallback.")
    end = titles[fallback+1].start() if fallback+1 < len(titles) else len(text)
    entry = text[titles[fallback].start():end]
    args = re.search(r"^\s*kernel\s+\S+\s+([^\n]+)$", entry, re.M)[1].split()
    if sorted(args) != sorted(["ro", "root=" + root]):
        raise ValueError("The kernel profile needs the stock read-only LVM root arguments in the source entry.")

    prefix = "/boot/" if mountpoint == "/" else "/"
    def stanza(profile, title, extra, serial):
        kit = PROFILES[profile]
        cmdline = f"ro root={root} udevtimeout=30" + (" " + extra if extra else "") + (KERNEL_SERIAL if serial else "")
        return (f"title {title}\n\troot (hd0,{number-1})\n"
                f"\tkernel {prefix}{kit.KERNEL} {cmdline}\n\tinitrd {prefix}{kit.INITRD}\n")
    def managed_title(profile):
        return f"{_title(profile)} - fallback {fallback}"

    if managed:
        if standalone:
            valid = [stanza(PROFILE, STANDALONE_RECOVERY, KVM_BOOT_ARGS, True)
                     + stanza(UEK6_PROFILE, STANDALONE_UEK6, UEK6_ARGS, True)]
        else:
            args_seen = (KVM_BOOT_ARGS, KVM_SPINLOCK_ARG, "") if selected_profile == PROFILE else (UEK6_ARGS,)
            valid = [stanza(selected_profile, managed_title(selected_profile), a, had_serial) for a in args_seen]
        previous_header = select(original_preamble, selected)
        if any(line.startswith(DISABLED_GRAPHICS) for line in preamble.splitlines()):
            previous_header = GRUB_GRAPHICS.sub(lambda m: DISABLED_GRAPHICS + m[0], previous_header)
        if had_serial:
            previous_header += GRUB_SERIAL
        if text[first_managed:] not in valid or preamble != previous_header or (standalone and not had_serial):
            raise ValueError("The selected Oracle UEK GRUB entry differs from the expected kernel, initrd or LVM root.")
    header = select(original_preamble, len(titles)-len(managed))
    header = GRUB_GRAPHICS.sub(lambda m: DISABLED_GRAPHICS + m[0], header)
    serial = enable_serial or had_serial
    menu = (header + (GRUB_SERIAL if serial else "") + entries
            + stanza(kernel_profile, managed_title(kernel_profile), KVM_BOOT_ARGS if kernel_profile == PROFILE else UEK6_ARGS, serial))
    return version, selected_profile == kernel_profile, _digest(base.encode()), menu


def _serial_getty(g):
    _safe_path(g, AGETTY)
    if not g.is_file(AGETTY) or not g.statns(AGETTY)["st_mode"] & 0o111:
        raise ValueError("Serial login requires an executable /sbin/agetty on CentOS 5.")
    content = _text(g, INITTAB)
    entries = [line.split(":", 3) for line in content.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    serial = [entry for entry in entries if len(entry) == 4 and re.search(r"\bttyS0\b", entry[3])]
    ids = [entry[0] for entry in entries]
    if serial:
        entry = serial[0]
        if (len(serial) == 1 and ids.count(entry[0]) == 1 and set("2345") <= set(entry[1])
                and entry[2] == "respawn" and entry[3].split() == SERIAL_GETTY.split()):
            return None
        raise ValueError("Review the existing ttyS0 login entry in /etc/inittab before enabling the serial console.")
    if g.statns(INITTAB)["st_nlink"] != 1:
        raise ValueError("Cannot enable serial login in a hard-linked /etc/inittab.")
    sid = next((name for name in ("S0", "cS0", "fgS0") if name not in ids), None)
    if sid is None:
        raise ValueError("No free SysV init ID for the serial login entry.")
    return (content + ("" if content.endswith("\n") else "\n") + f"{sid}:2345:respawn:{SERIAL_GETTY}\n").encode()


def _regular_hash(g, path):
    _safe_path(g, path)
    if not g.is_file(path) or not 0 < g.filesize(path) <= 64*MIB:
        raise ValueError(f"Expected a bounded, nonempty regular boot file at {path}.")
    return g.checksum("sha256", path)


def _module_hash(hashes):
    return _digest(json.dumps(hashes, sort_keys=True, separators=(",", ":")).encode())


def _el5_module_index(g, manifest):
    # EL5 modprobe opens paths in the text index relative to its caller's cwd.
    # The worker's kmod generates paths relative to the kernel module tree.
    path = MODULES + "/modules.dep"
    data = _file(g, path, 8*MIB)
    prefix = (MODULES + "/").encode()
    relative = data.replace(prefix, b"")
    if _digest(relative) != manifest["modules"].get("modules.dep"):
        raise ValueError("Installed UEK4 modules.dep differs from the worker kernel kit.")
    # Every nonempty token in this digest-verified depmod output is a module path
    # (the first one on each line ends in a colon).
    absolute = re.sub(rb"(?<!\S)(?=\S)", lambda _: prefix, relative)
    if data == absolute:
        return None
    if data != relative or g.statns(path)["st_nlink"] != 1:
        raise ValueError("Cannot update modified or hard-linked UEK4 modules.dep.")
    return absolute


def _verify_payload(g, manifest, kernel_profile=PROFILE):
    modules = "/lib/modules/" + PROFILES[kernel_profile].VERSION
    for name, expected in manifest["boot"].items():
        if _regular_hash(g, "/boot/" + name) != expected:
            raise ValueError("Installed UEK boot file differs from the worker kernel kit: " + name)
    _safe_path(g, modules)
    with tempfile.NamedTemporaryFile() as sums:
        g.checksums_out("sha256", modules, sums.name)
        if Path(sums.name).stat().st_size > 4*MIB:
            raise ValueError("UEK module inventory exceeds its size limit.")
        hashes = {}
        for line in Path(sums.name).read_text().splitlines():
            match = re.fullmatch(r"([0-9a-f]{64})  \./([\w./+-]+)", line)
            if not match or match[2] in hashes:
                raise ValueError("Invalid checksum record in the installed UEK module tree.")
            hashes[match[2]] = match[1]
    if kernel_profile == UEK6_PROFILE:
        # The UEK6 kit contains the absolute depmod index used by native EL5.
        # Its complete module and index hashes must match verbatim.
        if "modules.dep" not in hashes or hashes != manifest["modules"]:
            raise ValueError("Installed UEK6 modules or module indexes differ from the worker kernel kit.")
        return None
    index_update = _el5_module_index(g, manifest)
    # The text index has two accepted encodings of the identical dependency
    # graph. All its modules and the other indexes must match the kit exactly.
    if "modules.dep" not in hashes or {**hashes, "modules.dep": manifest["modules"]["modules.dep"]} != manifest["modules"]:
        raise ValueError("Installed UEK modules or module indexes differ from the worker kernel kit.")
    return index_update


def _space(g, path, needed):
    info = g.statvfs(path)
    free = info["bavail"] * info["frsize"]
    if free < needed:
        raise ValueError(f"{path} needs at least {needed // MIB} MiB free for the parallel kernel.")


def _inspect(g, root, partitions, boot, *, enable_serial=False, kernel_profile=PROFILE):
    kit = PROFILES[kernel_profile]
    directory = _kit_dir(kernel_profile)
    modules = "/lib/modules/" + kit.VERSION
    bios = boot.get("mode") == "bios" or (
        kernel_profile == UEK6_PROFILE and boot.get("mode") == "dual" and "BIOS" in boot.get("supported_firmware", []))
    if (not bios or not boot.get("grub_legacy") or g.inspect_get_distro(root) != "centos"
            or g.inspect_get_arch(root) != "x86_64" or g.inspect_get_major_version(root) != 5
            or not re.fullmatch(r"/dev/[A-Za-z0-9_+.][\w.+-]*/[A-Za-z0-9_+.][\w.+-]*", root)
            or g.vfs_type(root) != "ext3"):
        raise ValueError("The kernel profile needs x86_64 CentOS 5, BIOS GRUB Legacy and a named ext3 LVM root.")
    # The early initramfs has the ordinary device-mapper target. Thin, RAID,
    # cached and snapshot LVs need additional activation machinery.
    pvs, vgs, lvs = g.pvs_full(), g.vgs_full(), g.lvs_full()
    vg, lv = root.split("/")[2:]
    if (len(vgs) != 1 or vgs[0]["vg_name"] != vg or vgs[0]["vg_fmt"] != "lvm2" or vgs[0]["vg_sysid"]
            or not pvs or any(not re.fullmatch(r"/dev/sda[1-9]\d*", pv["pv_name"]) for pv in pvs)
            or not any(item["lv_name"] == lv for item in lvs)
            or any(not item["lv_attr"].startswith("-w") or item["origin"] or item["mirror_log"] or item["move_pv"]
                   for item in lvs)):
        raise ValueError("The initramfs requires ordinary local LVM2 volumes on the disk's partitions.")
    grub, number, mountpoint = _boot_location(g, root, partitions, boot)
    grub_text = _text(g, grub)
    version, prepared, fallback, menu = _boot_menu(grub_text, number, mountpoint, root, enable_serial=enable_serial, kernel_profile=kernel_profile)
    preamble = grub_text[:re.search(r"^title[ \t]", grub_text, re.M).start()]
    serial_error = None
    try:
        inittab = _serial_getty(g)
    except (ValueError, RuntimeError) as exc:
        inittab = None
        serial_error = str(exc)
    _network_service(g)
    edits = _network(g)
    network_hashes = {path: _digest(_text(g, path).encode()) for path in (MODPROBE, IFCFG)}
    rules = re.findall(r"^[ \t]*(?:blacklist|install)[ \t]+([\w-]+)\b", _text(g, MODPROBE), re.M)
    if {name.replace("-", "_") for name in rules} & kit.ALL_BOOT_DRIVERS:
        raise ValueError("A required boot or network driver is disabled in /etc/modprobe.conf.")
    manifest_path = directory / "manifest.json"
    if not manifest_path.is_file():
        raise ValueError("The worker image is missing its pinned kernel kit.")
    manifest = json.loads(manifest_path.read_text())
    module_index_ready = prepared and _verify_payload(g, manifest, kernel_profile) is None
    if not prepared:
        for path in (modules, *("/boot/" + name for name in manifest["boot"])):
            _safe_path(g, path)
            if g.exists(path):
                raise ValueError("The parallel kernel destination is already in use: " + path)
        boot_space, module_space = (24, 420) if kernel_profile == UEK6_PROFILE else (16, 180)
        _space(g, "/boot", boot_space*MIB)
        _space(g, "/lib/modules", (module_space + (0 if mountpoint == "/boot" else boot_space))*MIB)
    titles = list(re.finditer(r"^title[ \t]+([^\n]+)$", grub_text, re.M))
    default = int(GRUB_DEFAULT.search(preamble)[2])
    end = titles[default+1].start() if default+1 < len(titles) else len(grub_text)
    selected_entry = grub_text[titles[default].start():end]
    selected_words = re.search(r"^\s*kernel\s+(\S+)\s+([^\n]+)", selected_entry, re.M)
    selected_kernel = selected_words[1].rsplit("/", 1)[-1].removeprefix("vmlinuz-")
    selected_args = selected_words[2].split()
    evidence = {
        "version": 1, "errors": [], "prepared": prepared, "network_ready": not edits, "candidate_kernel": kit.VERSION,
        "module_index_ready": module_index_ready,
        "text_menu_ready": prepared and not GRUB_GRAPHICS.search(preamble),
        "serial_console_ready": preamble.endswith(GRUB_SERIAL) and selected_entry.count(KERNEL_SERIAL + "\n") == 1
                                and inittab is None and serial_error is None,
        "serial_console_error": serial_error,
        "selected_kernel": selected_kernel, "fallback_kernel": version, "fallback_menu_sha256": fallback,
        "fallback_kernel_sha256": _regular_hash(g, "/boot/vmlinuz-" + version),
        "fallback_initrd_sha256": _regular_hash(g, "/boot/initrd-" + version + ".img"),
        "initrd_sha256": manifest["boot"][kit.INITRD], "modules_sha256": _module_hash(manifest["modules"]),
        "root": root, "grub": grub, "network_config_sha256": network_hashes,
        "projected_network_sha256": {path: _digest(edits[path]) if path in edits else value
                                     for path, value in network_hashes.items()},
    }
    if kernel_profile == UEK6_PROFILE:
        evidence["uek6_boot_args_ready"] = prepared and UEK6_ARGS in selected_args and SINGLE_VCPU_ARG not in selected_args
        evidence["selected_menu_sha256"] = _digest(grub_text.encode())
    else:
        evidence["pv_spinlock_init_skipped"] = prepared and KVM_SPINLOCK_ARG in selected_args
        evidence["single_vcpu"] = prepared and SINGLE_VCPU_ARG in selected_args
    for path in (*edits, grub):
        if g.statns(path)["st_nlink"] != 1:
            raise ValueError(f"Cannot update hard-linked EL5 configuration {path}.")
    return evidence, edits, menu, manifest, inittab


def inspect_modern_kernel(g, root, partitions, boot, kernel_profile=PROFILE):
    try:
        return _inspect(g, root, partitions, boot, kernel_profile=kernel_profile)[0]
    except (RuntimeError, ValueError, AttributeError, OSError) as exc:
        return {"version": 1, "errors": [str(exc)]}


def verify_modern_kernel(inspection, options, plan, receipt=None):
    profile = options.get("kernel_profile", PROFILE)
    kit = PROFILES[profile]
    key = evidence_key(profile)
    evidence = inspection.get("platform", {}).get(key) or {}
    if (evidence.get("version") != 1 or evidence.get("errors") != [] or evidence.get("prepared") is not True
            or evidence.get("selected_kernel") != kit.VERSION or evidence.get("network_ready") is not True):
        plan["blockers"].append("The exported disk must select the pinned Oracle kernel GRUB entry and retain its original fallback and DHCP configuration.")
    if receipt is not None and receipt.get(key) != evidence:
        plan["blockers"].append("The inspected kernel boot, module tree, original fallback or network configuration changed after preparation.")
    if evidence.get("module_index_ready") is not True:
        plan["blockers"].append("The exported module dependency index must use paths compatible with CentOS 5 modprobe.")
    if profile == PROFILE and (evidence.get("pv_spinlock_init_skipped") is not True or evidence.get("single_vcpu") is not True):
        plan["blockers"].append("The selected UEK4 kernel must skip the KVM spinlock initializer and limit the guest to one vCPU.")
    if profile == UEK6_PROFILE and evidence.get("uek6_boot_args_ready") is not True:
        plan["blockers"].append("The selected UEK6 kernel needs EL5 vsyscall emulation and multicore boot.")
    if evidence.get("text_menu_ready") is not True:
        plan["blockers"].append("The exported disk needs a text GRUB menu for headless BIOS boot.")
    if options.get("configure_serial_console") and evidence.get("serial_console_ready") is not True:
        plan["blockers"].append("The exported disk must enable the GRUB, kernel and SysV login console on ttyS0 at 115200 baud.")
    plan.update(ready=not plan["blockers"], verified=not plan["blockers"])
    return plan


def refresh_kit_initrd(g, profile, manifest, log):
    from .engine import EngineError
    kit = PROFILES[profile]
    directory = _kit_dir(profile)
    path = "/boot/" + kit.INITRD
    if g.statns(path)["st_nlink"] != 1:
        raise EngineError("Cannot refresh a hard-linked Forge initramfs.")
    log("Refreshing the selected Forge initramfs from the verified kernel kit")
    g.upload(str(directory / kit.INITRD), path)
    if _regular_hash(g, path) != manifest["boot"][kit.INITRD]:
        raise EngineError("The refreshed Forge initramfs differs from its kit.")


def prepare_modern_kernel(work, inspection, options, plan, log):
    from .engine import EngineError, ImageEngine, _guest, _mount, _relabel_edited_files, _roots
    profile = options.get("kernel_profile")
    if options.get("strategy") != "reconfigure" or profile not in PROFILES or plan.get("blockers"):
        raise EngineError("The parallel kernel installation requires an eligible, explicitly selected Reconfigure recipe.")
    kit = PROFILES[profile]
    directory = _kit_dir(profile)
    modules = "/lib/modules/" + kit.VERSION
    key = evidence_key(profile)
    baseline = inspection["platform"][key]
    for action in plan["actions"]:
        log(action)
    with _guest(work, "qcow2", readonly=False) as g:
        root = _roots(g)
        _mount(g, root, False)
        serial = options.get("configure_serial_console", False)
        live, edits, menu, manifest, inittab = _inspect(g, root, inspection["partitions"], inspection["boot"], enable_serial=serial, kernel_profile=profile)
        if live != baseline:
            raise EngineError("The working disk's source kernel, boot, network or package evidence changed after planning.")
        if edits and not options.get("configure_network", True):
            raise EngineError("Network preparation is required to release the previous interface binding.")
        if serial and live["serial_console_error"]:
            raise EngineError(live["serial_console_error"])
        index_update = None
        if not live["prepared"]:
            g.mkdir(modules)
            g.chmod(0o755, modules)
            g.tar_in(str(directory / "modules.tar.gz"), modules, compress="gzip")
            new_paths = [modules]
            for name in manifest["boot"]:
                path = "/boot/" + name
                g.upload(str(directory / name), path)
                g.chmod(0o600 if name == kit.INITRD else 0o644, path)
                new_paths.append(path)
            _relabel_edited_files(g, new_paths)
            index_update = _verify_payload(g, manifest, profile)
        else:
            refresh_kit_initrd(g, profile, manifest, log)
            if not live["module_index_ready"]:
                index_update = _el5_module_index(g, manifest)
        if index_update is not None:
            g.write(modules + "/modules.dep", index_update)
        for path, contents in edits.items():
            g.write(path, contents)
        if serial and inittab is not None:
            g.write(INITTAB, inittab)
        if menu != _text(g, live["grub"]):
            g.write(live["grub"], menu.encode())
    after = ImageEngine().inspect(work, include_editor=False)
    expected = {**baseline, "prepared": True, "selected_kernel": kit.VERSION, "network_ready": True,
                "network_config_sha256": baseline["projected_network_sha256"]}
    expected["module_index_ready"] = True
    if profile == UEK6_PROFILE:
        expected["uek6_boot_args_ready"] = True
        expected["selected_menu_sha256"] = _digest(menu.encode())
    else:
        expected["pv_spinlock_init_skipped"] = True
        expected["single_vcpu"] = True
    expected["text_menu_ready"] = True
    if serial:
        expected["serial_console_ready"] = True
    checked = verify_modern_kernel(after, options, plan, {key: expected})
    if not checked["ready"]:
        raise EngineError("Kernel installation verification failed. " + " ".join(checked["blockers"]))
    return {**checked, key: expected, "_inspection": after}
