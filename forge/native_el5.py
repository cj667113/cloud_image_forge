"""Boot CentOS 5 on compatible x86 bare-metal hardware with UEK6 and firmware iSCSI."""
from pathlib import Path
import json
import os
import re

from . import kernel_kit_uek6 as kit
from .boot import EFI_GUID, _pe_application
from .kernel_profile import UEK6_PROFILE, evidence_errors
from .oci_shapes import BM_CONFIRM_NIC_SHAPES, BM_MLX5_SHAPES, BM_X86_CNIC_SHAPES, platform_launch_mode
from .uefi import GIB, MIB, _fstab_with_esp, _preserved, _safe_directory, append_esp, inspect_layout

PROFILE = "el5_uek6_bm"
KEY = "modern_kernel_uek6_bm"
KIT = Path("/opt/forge-el5-uek6")
ESP = "/boot/efi"
EFI_CONFIGS = ("/EFI/BOOT/grub.cfg", "/EFI/debian/grub.cfg")
FIRMWARE = "UEFI_64"
NATIVE_INITRD_PATH = "/EFI/forge/" + kit.NATIVE_INITRD
PREVIOUS_NATIVE_INITRDS = {
    "b2a7bf129ffbac1a2268b01af6690b2098691fd75c6ac6a714ac08ced0ff3ff8",
    "2f91f2904782ceba2beb120e01e6f062d40bbd50b163df4751130d36a53dd2cf",
    "3b2ae7455afc1463bae4222462edfb203db9e4c6a63bd260036863db5e1a01c9",
    "69be9b29823c579bf5117ae1d9889136412c978ff93c952609d2d0d72aaed6f4",
    "9bbf64db6e95bbb2c51b4e96d000dc008d72bb8e5cc276c3273f9d37ef2e10cb",
}


def _efi_config(uuid, root, *, legacy_banner=False):
    if not re.fullmatch(r"[0-9a-fA-F]{4}-[0-9a-fA-F]{4}", uuid) or not re.fullmatch(r"/dev/[\w.+-]+/[\w.+-]+", root):
        raise ValueError("The native boot entry needs a unique FAT volume ID and a named LVM root.")
    return (f"serial --unit=0 --speed=115200\nterminal_input console serial\nterminal_output console serial\n"
            f"search --no-floppy --fs-uuid --set=root {uuid}\n"
            f"echo Starting Oracle UEK6 for {'BM.Standard.E5.192' if legacy_banner else 'OCI bare metal'}\n"
            f"linux /EFI/forge/{kit.KERNEL} ro root={root} vsyscall=emulate forge_ibft=1 "
            f"udevtimeout=30 console=ttyS0,115200n8 console=tty1\n"
            f"initrd /EFI/forge/{kit.NATIVE_INITRD}\nboot\n").encode()


def _assets(manifest=None):
    if manifest is None:
        manifest = json.loads((KIT / "manifest.json").read_text())
    return {"/EFI/BOOT/BOOTX64.EFI": (kit.EFI_LOADER, manifest["bare_metal"][kit.EFI_LOADER]),
            "/EFI/forge/" + kit.KERNEL: (kit.KERNEL, manifest["boot"][kit.KERNEL]),
            NATIVE_INITRD_PATH: (kit.NATIVE_INITRD, manifest["bare_metal"][kit.NATIVE_INITRD])}


def _kit_nics(inspection, manifest):
    disabled = (set(inspection.get("platform", {}).get("blacklisted_modules", []))
                | set(inspection.get("oci_evidence", {}).get("blacklisted_modules", [])))
    return sorted(driver for driver in manifest.get("bare_metal_nic_drivers", ["mlx5_core", "virtio_net"])
                  if driver in kit.NATIVE_NIC_DEPENDENCIES and not disabled.intersection(kit.NATIVE_NIC_DEPENDENCIES[driver]))


def available_nics(inspection, *, project):
    native = inspection.get("platform", {}).get(KEY, {})
    if native.get("version") != 1 or native.get("errors") != []:
        return []
    if "nic_drivers" in native:
        return native["nic_drivers"]
    # Old inspections describe the original verified mlx5/VirtIO kit. An
    # upcoming preparation can install the current worker's expanded kit.
    if project:
        try:
            manifest = json.loads((KIT / "manifest.json").read_text())
            if (KIT / kit.NATIVE_INITRD).is_file() and kit.NATIVE_INITRD in manifest["bare_metal"]:
                return _kit_nics(inspection, manifest)
        except (OSError, KeyError, ValueError):
            pass
    return _kit_nics(inspection, {})


def _append_layout(layout):
    if layout.get("partition_table") != "msdos" or layout.get("sector_size") != 512 or not layout.get("free_slot"):
        raise ValueError("The CentOS 5 native conversion requires a 512-byte-sector MBR disk with a free primary partition slot.")
    size = layout["disk_size"]
    start = ((size + MIB - 1) // MIB) * MIB
    after = ((start + 513 * MIB + GIB - 1) // GIB) * GIB
    if after // 512 > 0xffffffff or after > int(os.getenv("FORGE_MAX_VIRTUAL_GIB", "2048")) * GIB:
        raise ValueError("Appending the 512 MiB EFI system partition would exceed the disk size limit.")
    return {"partition_table": "msdos", "esp_device": f"/dev/sda{layout['free_slot']}",
            "start_sector": start // 512, "end_sector": (start + 512 * MIB) // 512 - 1,
            "disk_size_after": after}


def _valid_esp_mount(fstab, uuid, label):
    entries = [fields for line in fstab.splitlines() if (fields := line.partition("#")[0].split())
               and len(fields) >= 2 and fields[1] == ESP]
    if len(entries) != 1 or entries[0][2:] != ["vfat", "umask=0077", "0", "0"]:
        return False
    source = entries[0][0]
    return source.lower() == ("UUID=" + uuid).lower() or (label == "FORGE_EFI" and source == "LABEL=FORGE_EFI")


def inspect_native(g, inspection, layout):
    from .el5_bm_handover import inspect_handover
    from .platform import _safe_path
    try:
        errors = evidence_errors(inspection, kernel_profile=UEK6_PROFILE)
        serial_error = inspection.get("platform", {}).get("modern_kernel_uek6", {}).get("serial_console_error")
        if serial_error:
            errors.append(serial_error)
        if errors or layout.get("errors"):
            raise ValueError(" ".join(errors + layout.get("errors", [])))
        disabled = set(inspection.get("platform", {}).get("blacklisted_modules", []))
        disabled.update(inspection.get("oci_evidence", {}).get("blacklisted_modules", []))
        # Boot storage is mandatory on every route. Physical NIC drivers vary
        # by target and are checked separately from the common iSCSI stack.
        blocked = disabled.intersection({"iscsi_ibft", "iscsi_boot_sysfs", "iscsi_tcp", "scsi_transport_iscsi",
                                         "libiscsi", "libiscsi_tcp"})
        if blocked:
            raise ValueError("The guest disables required iSCSI boot drivers: " + ", ".join(sorted(blocked)))
        manifest = json.loads((KIT / "manifest.json").read_text())
        assets = _assets(manifest)
        if any(not (KIT / name).is_file() or not re.fullmatch("[a-f0-9]{64}", digest) for name, digest in assets.values()):
            raise ValueError("The worker needs the native UEK6 firmware and iSCSI boot assets.")
        nic_drivers = _kit_nics(inspection, manifest)
        handover = inspect_handover(g)
        if handover["errors"] or not handover["ready"]:
            raise ValueError(" ".join(handover["errors"]))
        esps = [p for p in layout["partitions"] if p["type"] in {EFI_GUID, 0xef}]
        _safe_path(g, ESP)
        if not esps:
            selected = _append_layout(layout)
            if g.exists(ESP) and (not g.is_dir(ESP) or g.ls(ESP)):
                raise ValueError("The unmounted EFI directory must be empty before appending the native ESP.")
            return {"version": 1, "prepared": False, "errors": [], "layout": selected, "handover": handover,
                    "nic_drivers": nic_drivers}
        if len(esps) != 1 or not esps[0].get("fat32") or g.mountpoints().get(esps[0]["device"]) != ESP:
            raise ValueError("The existing EFI partition must be the Forge FAT32 ESP mounted at /boot/efi.")
        esp = esps[0]
        config = _efi_config(esp["uuid"], inspection["os"]["root"])
        from .legacy_virtio import _text
        if not _valid_esp_mount(_text(g, "/etc/fstab"), esp["uuid"], g.vfs_label(esp["device"])):
            raise ValueError("The native ESP needs its verified identity and CentOS 5 mount options in fstab.")
        legacy_config = _efi_config(esp["uuid"], inspection["os"]["root"], legacy_banner=True)
        old_banner = False
        for path in EFI_CONFIGS:
            if not g.is_file(ESP + path) or g.filesize(ESP + path) not in {len(config), len(legacy_config)}:
                raise ValueError("The existing ESP has a different firmware configuration; an existing bootloader cannot be overwritten.")
            entry = g.read_file(ESP + path)
            if entry not in {config, legacy_config}:
                raise ValueError("The existing ESP has a different firmware configuration; an existing bootloader cannot be overwritten.")
            old_banner |= entry == legacy_config
        installed = {}
        for path, (_, expected) in assets.items():
            actual = g.checksum("sha256", ESP + path) if g.is_file(ESP + path) else None
            if actual != expected and not (path == NATIVE_INITRD_PATH and actual in PREVIOUS_NATIVE_INITRDS):
                raise ValueError("The installed native boot asset differs from the worker kit: " + path)
            installed[path] = actual
        if (_pe_application(g, ESP + "/EFI/BOOT/BOOTX64.EFI")["architecture"] != "x86_64"
                or FIRMWARE not in inspection["boot"]["supported_firmware"]
                or not (handover["prepared"] or handover.get("upgrade_available"))):
            raise ValueError("Native preparation requires installed x86_64 EFI fallback boot and SysV iSCSI network handover.")
        result = {"version": 1, "prepared": True, "errors": [], "esp_device": esp["device"], "esp_uuid": esp["uuid"],
                  "assets": installed, "handover": handover, "nic_drivers": nic_drivers}
        if old_banner:
            result["update_efi_config"] = True
        if old_banner or installed[NATIVE_INITRD_PATH] != assets[NATIVE_INITRD_PATH][1]:
            result.update(prepared=False, update_initrd=True)
        if handover.get("upgrade_available"):
            result.update(prepared=False, update_handover=True)
        return result
    except (OSError, KeyError, ValueError, RuntimeError, AttributeError) as exc:
        return {"version": 1, "prepared": False, "errors": [str(exc)]}


def native_shapes(options):
    """Shapes whose control-plane NIC profile matches this explicit route."""
    network, nic = options.get("network_attachment"), options.get("nic_driver")
    confirmed = options.get("native_nic_shape")
    if network == "paravirtualized" and nic is None and confirmed is None:
        return BM_X86_CNIC_SHAPES
    if network == "vfio":
        if confirmed in BM_CONFIRM_NIC_SHAPES and nic not in {None, "auto"}:
            if nic == "mlx5_core":
                return (confirmed, *BM_MLX5_SHAPES)
            return (confirmed,)
        if confirmed is None and nic in {"mlx5_core", "auto"}:
            return BM_MLX5_SHAPES
    return ()


def _nic_driver(options):
    if options.get("network_attachment") == "paravirtualized":
        return "virtio_net"
    driver = options.get("nic_driver")
    return "mlx5_core" if driver == "auto" else driver


def _required_modules(options):
    return [name for name in kit.NATIVE_DRIVERS if name not in kit.NATIVE_PHYSICAL_NICS or name == _nic_driver(options)]


def hardware_errors(inspection, options, config, *, require_prepared):
    from .oci_guest import STORAGE_KEYS, _flag, _values
    errors = evidence_errors(inspection, kernel_profile=UEK6_PROFILE, require_prepared=require_prepared)
    native = inspection.get("platform", {}).get(KEY, {})
    if native.get("version") != 1 or native.get("errors") != []:
        errors.extend(native.get("errors") or ["Refresh inspection to check native UEK6 firmware and iSCSI prerequisites."])
    if require_prepared and not native.get("prepared"):
        errors.append("The exported disk must contain the verified native EFI/iSCSI boot chain.")
    shapes = native_shapes(options)
    network = options.get("network_attachment")
    if (options.get("kernel_profile") != PROFILE or options.get("strategy", "reconfigure") != "reconfigure"
            or options.get("target") != "bare_metal" or options.get("boot_attachment") != "iscsi"
            or not shapes
            or options.get("install_packages") or not options.get("configure_network", True)
            or not options.get("configure_serial_console", True)):
        errors.append("The native CentOS 5 profile requires matching bare-metal networking, firmware iSCSI, network preparation and a serial console.")
    driver = _nic_driver(options)
    if shapes and driver not in available_nics(inspection, project=not require_prepared):
        errors.append(f"The inspected UEK6 iSCSI boot kit does not have an enabled {driver} driver. Refresh inspection to check the worker kit.")
    if config is not None:
        config = config.model_dump() if hasattr(config, "model_dump") else config
        launch = platform_launch_mode("bare_metal", "iscsi", network)
        expected = {**dict.fromkeys(STORAGE_KEYS, "ISCSI"), "Compute.Firmware": FIRMWARE,
                    "Network.AttachmentType": "PARAVIRTUALIZED" if network == "paravirtualized" else "VFIO",
                    "Compute.LaunchMode": launch}
        imported = config.get("import_options", {})
        if (any(set(_values(config, key)) != {value} for key, value in expected.items())
                or imported.get("launch_mode") != launch):
            errors.append(f"Select {launch} launch, UEFI, {expected['Network.AttachmentType']} networking and iSCSI volumes for this bare-metal image.")
        if any(_flag(config, key) for key in ("Compute.SecureBoot", "Compute.AMD_SecureEncryptedVirtualization",
                                              "Network.IPv6Only", "Storage.Iscsi.MultipathDeviceSupported",
                                              "Storage.ConsistentVolumeNaming", "Storage.ParaVirtualization.EncryptionInTransit")):
            errors.append("The CentOS 5 native configuration uses ordinary IPv4 firmware iSCSI without Secure Boot or multipath.")
    return errors


def plan_native(inspection, options, plan, provider, config, migration):
    from .storage import plan_mounts
    plan["blockers"].extend(hardware_errors(inspection, options, config, require_prepared=False))
    if config:
        model = config.model_dump() if hasattr(config, "model_dump") else config
        selected = {row.get("shape") for row in model.get("import_options", {}).get("shape_compatibility", [])}
        if not selected or not selected.issubset(native_shapes(options)):
            plan["blockers"].append("Select one or more bare-metal shapes that match the selected CentOS 5 network profile.")
    if provider != "oci" or (migration or {}).get("enabled"):
        plan["blockers"].append("Select the OCI native destination by itself; it installs its own firmware boot entry.")
    plan["blockers"].extend(plan_mounts(inspection, plan["mount_policy"], require_original=True).get("errors", []))
    native = inspection.get("platform", {}).get(KEY, {})
    if native.get("update_initrd"):
        plan["actions"].append("Update the Forge iSCSI initramfs on the existing EFI system partition.")
    if native.get("update_handover"):
        plan["actions"].append("Update the CentOS network scripts to retain management access on the iSCSI boot interface.")
    if not native.get("esp_device") and not native.get("prepared"):
        plan["actions"].extend(["Install stock Oracle UEK6 and retain the original CentOS kernel.",
                                "Append a 512 MiB FAT32 EFI system partition on the working disk.",
                                "Install x86_64 EFI GRUB and the firmware iSCSI initramfs."])
    plan["warnings"].append("Direct external-image boot on OCI bare metal is experimental. Oracle documents BYOI support for VM shapes.")
    plan.update(ready=not plan["blockers"], kernel_profile=PROFILE, effective_firmware=FIRMWARE,
                initramfs_backend="forge-uek6-iscsi", network_backend="network-scripts",
                required_modules=_required_modules(options))
    return plan


def native_guest_plan(inspection, config, options, *, project):
    errors = hardware_errors(inspection, options, config, require_prepared=not project)
    guest = config.get("guest", {})
    if any(guest.get(k, True) for k in ("prepare", "configure_cloud_init", "configure_serial_console")) or guest.get("install_packages"):
        errors.append("Use OCI validation only with native CentOS 5 hardware preparation.")
    return {"changes": [], "blockers": errors, "warnings": [], "required_modules": _required_modules(options),
            "packages": [], "architecture": "x86_64", "initramfs_backend": "forge-uek6-iscsi",
            "network_backend": "network-scripts", "iscsi_boot": True, "multipath": False}


def verify_native(inspection, options, plan, receipt=None):
    native = inspection.get("platform", {}).get(KEY, {})
    errors = hardware_errors(inspection, options, None, require_prepared=True)
    uek6 = inspection.get("platform", {}).get("modern_kernel_uek6", {})
    if not uek6.get("serial_console_ready"):
        errors.append("The exported CentOS 5 image needs an enabled serial login.")
    if receipt and (receipt.get(KEY) != native or receipt.get("modern_kernel_uek6") != uek6):
        errors.append("The native boot payload, firmware configuration or source fallback changed after preparation.")
    plan["blockers"].extend(errors)
    plan.update(ready=not plan["blockers"], verified=not plan["blockers"], **{KEY: native, "modern_kernel_uek6": uek6})
    return plan


def _update_installed(work, inspection, log):
    from .el5_bm_handover import install_handover
    from .engine import EngineError, _guest, _mount, _roots
    native = inspection["platform"][KEY]
    with _guest(work, "qcow2", readonly=False) as g:
        root = _roots(g)
        layout = inspect_layout(g)
        if root != inspection["os"]["root"] or layout != inspection["uefi_migration"]["layout"]:
            raise EngineError("The native disk layout changed before the iSCSI initramfs update.")
        _mount(g, root, not native.get("update_handover"))
        current = inspect_native(g, inspection, layout)
        if current != native or not current.get("esp_device"):
            raise EngineError("The installed EFI boot chain changed before the native boot update.")
        name, digest = _assets()[NATIVE_INITRD_PATH]
        log("Updating the Forge iSCSI initramfs on the existing EFI system partition")
        if not current.get("update_handover"):
            g.remount(ESP, rw=True)
        staged = g.mktemp(ESP + "/EFI/forge/initrd-XXXXXX")
        try:
            g.upload(str(KIT / name), staged)
            if g.checksum("sha256", staged) != digest:
                raise EngineError("The replacement iSCSI initramfs failed verification.")
            g.rename(staged, ESP + NATIVE_INITRD_PATH)
        finally:
            g.rm_f(staged)
        if current.get("update_efi_config"):
            config = _efi_config(current["esp_uuid"], root)
            for path in EFI_CONFIGS:
                staged = g.mktemp(ESP + path.rsplit("/", 1)[0] + "/grub-XXXXXX")
                try:
                    g.write(staged, config)
                    if g.read_file(staged) != config:
                        raise EngineError("The replacement EFI boot entry failed verification.")
                    g.rename(staged, ESP + path)
                finally:
                    g.rm_f(staged)
        if current.get("update_handover"):
            log("Updating the managed CentOS network scripts for the iSCSI boot interface")
            install_handover(g, current["handover"])


def _verify_preparation(work, options, plan, baseline):
    from .engine import EngineError, ImageEngine
    result = ImageEngine().inspect(work, include_editor=False)
    checked = verify_native(result, options, plan)
    if not checked["ready"] or not _preserved(baseline, result["uefi_migration"]["layout"]):
        raise EngineError("Native CentOS 5 preparation failed verification. " + " ".join(checked["blockers"]))
    return {**checked, "_inspection": result}


def prepare_native(work, inspection, options, plan, log):
    from .el5_bm_handover import install_handover
    from .engine import EngineError, _guest, _mount, _roots, _run, _write_guest
    from .modern_kernel import prepare_modern_kernel
    native = inspection["platform"][KEY]
    if native.get("esp_device"):
        _update_installed(work, inspection, log)
        return _verify_preparation(work, options, plan, inspection["uefi_migration"]["layout"])
    vm = {**options, "kernel_profile": UEK6_PROFILE, "target": "vm", "boot_attachment": "paravirtualized",
          "network_attachment": "paravirtualized", "nic_driver": None}
    vm.pop("native_nic_shape", None)
    vm_result = prepare_modern_kernel(work, inspection, vm, {**plan, "actions": plan["actions"][:1]}, log)
    refreshed = vm_result["_inspection"]
    baseline = refreshed["uefi_migration"]["layout"]
    selected = refreshed["platform"][KEY]
    if selected.get("errors") or selected.get("layout") != native["layout"]:
        raise EngineError("Native EFI partition layout changed during kernel preparation.")
    layout = selected["layout"]
    log("Appending a 512 MiB FAT32 ESP and installing the native iSCSI boot chain")
    _run(["qemu-img", "resize", "-f", "qcow2", str(work), str(layout["disk_size_after"])], log)
    with _guest(work, "qcow2", readonly=False) as g:
        if not _preserved(baseline, inspect_layout(g)):
            raise EngineError("Original partitions or boot code changed before creating the ESP.")
        append_esp(g, layout)
        if not _preserved(baseline, inspect_layout(g)):
            raise EngineError("Creating the EFI system partition changed the original disk layout.")
        root = _roots(g)
        _mount(g, root, False)
        _safe_directory(g, ESP)
        g.mount(layout["esp_device"], ESP)
        uuid = g.vfs_uuid(layout["esp_device"])
        config = _efi_config(uuid, root)
        for directory in ("/EFI/BOOT", "/EFI/debian", "/EFI/forge"):
            _safe_directory(g, ESP + directory)
        for path, (name, expected) in _assets().items():
            g.upload(str(KIT / name), ESP + path)
            if g.checksum("sha256", ESP + path) != expected:
                raise EngineError("EFI boot asset verification failed: " + path)
        for path in EFI_CONFIGS:
            g.write(ESP + path, config)
        _write_guest(g, "/etc/fstab", _fstab_with_esp(g.read_file("/etc/fstab").decode(), uuid, fsck=False))
        install_handover(g, selected["handover"])
    return {**_verify_preparation(work, options, plan, baseline), "added_esp": layout["esp_device"]}
