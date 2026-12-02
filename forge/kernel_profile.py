"""Readiness of the explicitly selected CentOS 5 BIOS/OCI kernel installation."""
import re

from . import kernel_kit, kernel_kit_uek6
from .architecture import normalize_arch
from .kernel_kit import VERSION as KERNEL_VERSION


PROFILE = "el5_uek4"
UEK6_PROFILE = "el5_uek6"
PROFILES = {PROFILE: kernel_kit, UEK6_PROFILE: kernel_kit_uek6}
CPU_LIMIT_WARNING = "This UEK4 guest can use only one vCPU, even when the OCI shape provides more."


def evidence_key(kernel_profile):
    return {PROFILE: "modern_kernel", UEK6_PROFILE: "modern_kernel_uek6"}[kernel_profile]


def _evidence(inspection, kernel_profile):
    return inspection.get("platform", {}).get(evidence_key(kernel_profile)) or {}


def evidence_errors(inspection, *, require_prepared=False, kernel_profile=PROFILE):
    if kernel_profile not in PROFILES:
        return ["Select a supported CentOS 5 replacement kernel."]
    kit = PROFILES[kernel_profile]
    label = kernel_profile.removeprefix("el5_").upper()
    hardware = inspection.get("platform", {})
    evidence = _evidence(inspection, kernel_profile)
    guest = inspection.get("oci_evidence", {})
    os_info = inspection.get("os", {})
    boot = inspection.get("boot", {})
    bios = boot.get("mode") == "bios" or (
        kernel_profile == UEK6_PROFILE and boot.get("mode") == "dual" and "BIOS" in boot.get("supported_firmware", []))
    if (normalize_arch(os_info.get("arch")) != "x86_64" or os_info.get("distro") != "centos"
            or guest.get("os_version", {}).get("major") != 5 or not bios or not boot.get("grub_legacy")):
        return ["The replacement kernel requires CentOS 5 x86_64 with an installed BIOS GRUB Legacy bootloader."]
    if evidence.get("errors"):
        return list(evidence["errors"])
    prepared = evidence.get("prepared")
    fallback = evidence.get("fallback_kernel")
    if (evidence.get("version") != 1 or evidence.get("errors") != [] or type(prepared) is not bool
            or type(evidence.get("network_ready")) is not bool or evidence.get("candidate_kernel") != kit.VERSION
            or not isinstance(fallback, str) or not re.fullmatch(r"2\.6\.18-[\w.+-]*el5[\w.+-]*", fallback)
            or (prepared and evidence.get("selected_kernel") != kit.VERSION)
            or (not prepared and evidence.get("selected_kernel") not in (
                (fallback, KERNEL_VERSION) if kernel_profile == UEK6_PROFILE else (fallback,)))
            or not all(re.fullmatch(r"[0-9a-f]{64}", evidence.get(key) or "") for key in (
                "fallback_menu_sha256", "fallback_kernel_sha256", "fallback_initrd_sha256", "initrd_sha256", "modules_sha256"))):
        return ["Refresh inspection to check the original GRUB entry and the replacement kernel and initramfs."]
    if require_prepared and not (prepared and evidence["network_ready"]):
        return [f"The exported disk must select the installed {label} kernel in GRUB and have portable DHCP on eth0."]
    if require_prepared and evidence.get("text_menu_ready") is not True:
        return [f"The exported {label} disk needs a text GRUB menu for headless BIOS boot."]
    if require_prepared and evidence.get("module_index_ready") is not True:
        return [f"The exported {label} module dependency index must use paths compatible with CentOS 5 modprobe."]
    if require_prepared and kernel_profile == PROFILE and (evidence.get("pv_spinlock_init_skipped") is not True or evidence.get("single_vcpu") is not True):
        return ["The selected UEK4 kernel must skip the KVM spinlock initializer and limit the guest to one vCPU."]
    if kernel_profile == UEK6_PROFILE and require_prepared and evidence.get("uek6_boot_args_ready") is not True:
        return ["The exported UEK6 boot entry must enable EL5 vsyscall emulation and allow all guest CPUs."]
    if hardware.get("persistent_network_files"):
        return ["Remove the guest's persistent network naming rules so eth0 can follow its new VirtIO adapter."]
    disabled = (set(hardware.get("blacklisted_modules", [])) | set(guest.get("blacklisted_modules", []))) & set(kit.ALL_BOOT_DRIVERS)
    if disabled:
        return ["Required drivers are disabled in the guest: " + ", ".join(sorted(disabled)) + "."]
    return []


def _option_errors(inspection, options):
    kernel_profile = options.get("kernel_profile")
    if (kernel_profile not in PROFILES or options.get("target") != "vm"
            or options.get("strategy", "reconfigure") != "reconfigure" or options.get("boot_attachment") != "paravirtualized"
            or options.get("network_attachment") != "paravirtualized"
            or options.get("install_packages") or options.get("nic_driver")):
        return ["Select kernel installation on a VM with ordinary paravirtualized storage and networking."]
    evidence = _evidence(inspection, kernel_profile)
    serial_error = evidence.get("serial_console_error")
    if options.get("configure_serial_console") and serial_error:
        return [serial_error]
    if not options.get("configure_network", True) and not evidence.get("network_ready"):
        return ["Enable network preparation so the replacement kernel can use eth0 for DHCP."]
    return []


def configuration_errors(config):
    from .oci_guest import STORAGE_KEYS, _flag, _values

    expected = {key: "PARAVIRTUALIZED" for key in (*STORAGE_KEYS, "Network.AttachmentType", "Compute.LaunchMode")}
    expected["Compute.Firmware"] = "BIOS"
    if (config.get("import_options", {}).get("launch_mode") != "PARAVIRTUALIZED"
            or any(set(_values(config, key)) != {value} for key, value in expected.items())):
        return ["Select BIOS and paravirtualized import, launch, networking, boot and data volumes for the replacement kernel."]
    if any(_flag(config, key) for key in ("Compute.SecureBoot", "Compute.AMD_SecureEncryptedVirtualization", "Network.IPv6Only",
                                          "Storage.Iscsi.MultipathDeviceSupported", "Storage.ConsistentVolumeNaming")):
        return ["The replacement kernel profile uses BIOS, IPv4 DHCP and ordinary paravirtualized volumes."]
    if _flag(config, "Storage.ParaVirtualization.EncryptionInTransit"):
        return ["Disable paravirtualized in-transit encryption for this imported CentOS 5 image."]
    return []


def hardware_errors(inspection, options, config, *, require_prepared):
    profile = options.get("kernel_profile")
    if profile not in PROFILES:
        return ["Select a supported CentOS 5 replacement kernel."]
    errors = (evidence_errors(inspection, require_prepared=require_prepared, kernel_profile=profile)
              + _option_errors(inspection, options) + configuration_errors(config))
    evidence = _evidence(inspection, profile)
    if require_prepared and options.get("configure_serial_console") and evidence.get("serial_console_ready") is not True:
        errors.append("The exported guest needs a working ttyS0 boot console and serial login.")
    return errors


def plan_installation(inspection, options, plan, provider, config, migration):
    from .oci import OciConfig
    from .storage import plan_mounts

    profile = options.get("kernel_profile")
    errors = plan["blockers"]
    if profile not in PROFILES:
        errors.append("Select a supported CentOS 5 replacement kernel.")
        plan["ready"] = False
        return plan
    kit = PROFILES[profile]
    label = profile.removeprefix("el5_").upper()
    errors.extend(evidence_errors(inspection, kernel_profile=profile))
    errors.extend(_option_errors(inspection, options))
    if provider != "oci":
        errors.append("Select an OCI destination for this kernel.")
    if (migration or {}).get("enabled"):
        errors.append("Retain the installed BIOS bootloader for this kernel.")
    if config is not None:
        model = config if isinstance(config, OciConfig) else OciConfig.model_validate(config)
        errors.extend(configuration_errors(model.model_dump()))
    errors.extend(plan_mounts(inspection, plan["mount_policy"], require_original=True).get("errors", []))
    evidence = _evidence(inspection, profile)
    if evidence.get("prepared"):
        plan["actions"].append(f"Validate the selected {label} kernel, its initramfs and the original fallback entry.")
    else:
        plan["actions"].append(f"Install Oracle {label} {kit.VERSION} alongside the original kernel and select it in GRUB.")
    if not evidence.get("text_menu_ready"):
        plan["actions"].append("Configure a text GRUB menu so the BIOS can boot the disk with or without a VGA adapter.")
    if profile == PROFILE:
        plan["warnings"].append(CPU_LIMIT_WARNING)
        if not evidence.get("pv_spinlock_init_skipped") or not evidence.get("single_vcpu"):
            plan["actions"].append("Skip the UEK4 KVM spinlock initializer and boot one vCPU to avoid a multi-CPU guest hang.")
    elif not evidence.get("uek6_boot_args_ready"):
        plan["actions"].append("Enable vsyscall emulation for CentOS 5 userspace and preserve multicore boot.")
    if not evidence.get("network_ready") and options.get("configure_network", True):
        plan["actions"].append("Configure CentOS network scripts for DHCP on the VirtIO network adapter.")
    if options.get("configure_serial_console") and not evidence.get("serial_console_ready"):
        plan["actions"].append(f"Enable GRUB, {label} kernel output and a SysV login prompt on ttyS0 at 115200 baud.")
    plan.update(ready=not errors, kernel_profile=profile, effective_firmware="BIOS", initramfs_backend="forge-" + label.lower(),
                network_backend="network-scripts", required_modules=list(kit.DRIVERS))
    return plan


def oci_guest_plan(inspection, config, options, *, project):
    profile = options.get("kernel_profile")
    errors = hardware_errors(inspection, options, config, require_prepared=not project)
    guest = config.get("guest", {})
    if (guest.get("prepare", True) or guest.get("configure_cloud_init", True)
            or guest.get("configure_serial_console", True) or guest.get("install_packages")):
        errors.append("Use OCI guest validation only. The hardware profile handles CentOS boot and console preparation.")
    warnings = [CPU_LIMIT_WARNING] if profile == PROFILE else []
    warnings.append("The guest retains its existing login configuration. OCI metadata SSH key injection requires cloud-init.")
    return {"changes": [], "blockers": errors, "warnings": warnings,
            "required_modules": list(PROFILES[profile].DRIVERS) if profile in PROFILES else [],
            "packages": [], "architecture": "x86_64", "initramfs_backend": "forge-" + (profile or "").removeprefix("el5_"),
            "network_backend": "network-scripts", "iscsi_boot": False, "multipath": False}

def installed_initrd_profile(inspection):
    """Identify the selected destination-owned initramfs on a reimport."""
    from .native_el5 import KEY as native_key
    platform = inspection.get("platform", {})
    for key in (native_key, "modern_kernel_uek6", "modern_kernel", "legacy_virtio"):
        evidence = platform.get(key) or {}
        selected = evidence.get("prepared") or (key == native_key and (evidence.get("update_initrd") or evidence.get("update_handover")))
        if selected and not evidence.get("errors"):
            return key
    return None


def refresh_installed_initrd(work, inspection, key, log):
    """Refresh the selected boot archive and its managed native network handover."""
    from .engine import EngineError, _guest, _mount, _roots
    from .native_el5 import KEY as native_key, _update_installed
    from . import legacy_virtio, modern_kernel
    if key == native_key:
        _update_installed(work, inspection, log)
        return
    with _guest(work, "qcow2", readonly=False) as g:
        root = _roots(g)
        _mount(g, root, False)
        if key == "legacy_virtio":
            live = {}
            edits = legacy_virtio._state(g, root, inspection["partitions"], inspection["boot"], live,
                                         collect_writes=True, refresh_initrd=True)
            if not live["prepared"]:
                raise EngineError("The selected legacy VirtIO entry changed before initramfs preparation.")
            log("Rebuilding the selected legacy VirtIO initramfs")
            legacy_virtio.write_alternate(g, live, edits[live["alternate"]])
        else:
            profile = next(p for p in PROFILES if evidence_key(p) == key)
            live, _, _, manifest, _ = modern_kernel._inspect(
                g, root, inspection["partitions"], inspection["boot"], kernel_profile=profile)
            if not live["prepared"]:
                raise EngineError("The selected UEK entry changed before initramfs preparation.")
            modern_kernel.refresh_kit_initrd(g, profile, manifest, log)
