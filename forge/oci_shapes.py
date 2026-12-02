"""Bounded OCI shape suggestions, separate from guest and cloud boot readiness.

Only the documented AMD Standard PV VM group is expanded automatically.  A
shape's ISA/device class is useful compatibility evidence, not proof that every
application or CPU-specific binary will run on another processor generation.
"""
from __future__ import annotations

from .architecture import normalize_arch


CHECKED_ON = "2026-12-01"
SOURCES = [
    "https://docs.oracle.com/en-us/iaas/Content/Compute/References/extended-memory-vm-instances.htm",
    "https://docs.oracle.com/en-us/iaas/Content/Compute/References/computeshapes.htm",
    "https://discourse.ubuntu.com/t/netplan-0-106-call-for-testing/33932",
    "https://docs.oracle.com/en-us/iaas/Content/Compute/Tasks/edit-launch-options.htm",
    "https://docs.oracle.com/en-us/iaas/tools/python/latest/api/core/models/oci.core.models.Instance.html#oci.core.models.Instance.ipxe_script",
    "https://docs.oracle.com/en-us/iaas/Content/Compute/References/bringyourownimage.htm",
    "https://docs.oracle.com/en-us/iaas/releasenotes/changes/ab602453-37ce-4ae0-8917-8d50c43e5360/index.htm",
    "https://docs.oracle.com/en-us/iaas/Content/Marketplace/build-image.htm",
    "https://fortinetweb.s3.amazonaws.com/docs.fortinet.com/v2/attachments/7d55ae6f-8e83-11ec-9fd1-fa163e15d75b/FortiAnalyzer-7.2-New_Features_Guide.pdf#page=117",
]
ARM_STANDARD_PV = ("VM.Standard.A1.Flex", "VM.Standard.A2.Flex", "VM.Standard.A4.Flex")
# E4 and E5 physical NIC observations both identify ConnectX adapters.
# Newer CNIC bare-metal shapes present a VirtIO Ethernet PCI device instead.
BM_MLX5_SHAPES = ("BM.Standard.E4.128", "BM.Standard.E5.192")
BM_X86_CNIC_SHAPES = ("BM.Standard.E6.Ax.192", "BM.Standard4.Ax.120")
BM_CONFIRM_NIC_SHAPES = ("BM.Standard.E6.256", "BM.Standard3.64")
# Oracle's X7 release announcement, and the published Standard3.Flex launch
# with BIOS, IDE and E1000. CPU manufacturer alone cannot establish emulation.
EMULATED_STANDARD2_SIZES = {f"VM.Standard2.{cpu}": (cpu, memory) for cpu, memory in (
    (1, 15), (2, 30), (4, 60), (8, 120), (16, 240), (24, 320))}
EMULATED_VM_SHAPES = ("VM.Standard3.Flex", *EMULATED_STANDARD2_SIZES)
# Standard limits only. Extended-memory configurations are left to explicit
# entries; they must never be silently inferred for another shape.
AMD_STANDARD_PV = {
    "VM.Standard.E4.Flex": {"max_ocpus": 64, "max_memory_gbs": 1024},
    "VM.Standard.E5.Flex": {"max_ocpus": 126, "max_memory_gbs": 1024},
    "VM.Standard.E6.Flex": {"max_ocpus": 126, "max_memory_gbs": 1454},
}


# Standard and documented extended Flex ranges (minimum CPUs, maximum CPUs, maximum GiB).
FLEX_RANGES = {
    **{name: [(1, limits["max_ocpus"], limits["max_memory_gbs"])] for name, limits in AMD_STANDARD_PV.items()},
    "VM.Standard3.Flex": [(1, 32, 512), (14, 56, 896)], "VM.Standard4.Ax.Flex": [(1, 39, 360)],
    "VM.Standard.E6.Ax.Flex": [(1, 94, 712)], "VM.Optimized3.Flex": [(1, 18, 256)],
    "VM.Standard.A1.Flex": [(1, 76, 472)], "VM.Standard.A2.Flex": [(1, 78, 946)],
    "VM.Standard.A4.Flex": [(1, 45, 700)], "VM.Standard.A4.Ax.Flex": [(1, 45, 720)],
}
FLEX_RANGES["VM.Standard.E4.Flex"].append((28, 114, 1760))
FLEX_RANGES["VM.Standard.E5.Flex"].append((28, 126, 2098))
FIXED_SIZES = {
    **{name: [size] for name, size in EMULATED_STANDARD2_SIZES.items()},
    "BM.Standard3.64": [(64, 1024)], "BM.Standard4.Ax.120": [(120, 1152)],
    "BM.Standard.E4.128": [(128, 2048)], "BM.Standard.E5.192": [(192, 2304)],
    "BM.Standard.E6.256": [(256, 3072)], "BM.Standard.E6.Ax.192": [(192, 1536)],
    "BM.Standard.A1.160": [(160, 1024)], "BM.Standard.A4.48": [(48, 768)], "BM.Standard.A4.Ax.48": [(48, 768)],
    "VM.DenseIO.E4.Flex": [(8, 128), (16, 256), (32, 512)],
    "VM.DenseIO.E5.Flex": [(cpu, cpu * 12) for cpu in range(8, 49, 8)],
    "VM.DenseIO.E6.Ax.Flex": [(cpu, cpu * 12) for cpu in range(8, 49, 8)],
}


def fits_shape_limits(name, limits):
    """At least one hardware configuration must fit this entry's inclusive limits."""
    min_cpu, max_cpu = limits.get("min_ocpus") or 1, limits.get("max_ocpus") or float("inf")
    min_mem, max_mem = limits.get("min_memory_gbs") or 1, limits.get("max_memory_gbs") or float("inf")
    if name in FIXED_SIZES:
        return any(min_cpu <= cpu <= max_cpu and min_mem <= mem <= max_mem for cpu, mem in FIXED_SIZES[name])
    for lower, upper, total_memory in FLEX_RANGES.get(name, ()):
        if min_mem <= total_memory and max(min_cpu, lower, (min_mem + 63) // 64) <= min(max_cpu, upper, max_mem):
            return True
    return False


def platform_launch_mode(target, boot, network):
    """Preferred OCI mode for the selected guest-facing attachments."""
    if target == "bare_metal":
        return "NATIVE" if boot == "iscsi" and network == "vfio" else "CUSTOM"
    if boot == "ide" and network == "e1000":
        return "EMULATED"
    if boot == "paravirtualized" and network in {"accelerated", "paravirtualized"}:
        return "ACCELERATEDPV" if network == "accelerated" else "PARAVIRTUALIZED"
    return "CUSTOM"


def emulation_os_error(*names):
    for name in names:
        label = (name or "").lower()
        if (label == "rhel" or "red hat enterprise linux" in label or "windows" in label
                or ("oracle" in label and "cloud developer" in label)):
            return f"OCI requires paravirtualized mode for imported {name} images."
    return None


def shape_compatibility_catalog() -> dict:
    return {"version": 1, "checked_on": CHECKED_ON, "sources": list(SOURCES),
            "groups": [{"id": "amd-standard-pv", "architecture": "x86_64", "target": "vm",
                        "boot_attachment": "PARAVIRTUALIZED", "network_attachment": "PARAVIRTUALIZED",
                        "shapes": [{"shape": name, **limits} for name, limits in AMD_STANDARD_PV.items()]},
                       {"id": "intel-emulated", "architecture": "x86_64", "target": "vm",
                        "boot_attachment": "IDE", "network_attachment": "E1000",
                        "shapes": [{"shape": name} for name in EMULATED_VM_SHAPES]}]}


def _bounded_sibling(shape: str, seeds: list[dict]) -> dict | None:
    limits = AMD_STANDARD_PV[shape]
    result = {"shape": shape}
    for suffix in ("ocpus", "memory_gbs"):
        low, high = "min_" + suffix, "max_" + suffix
        result[low] = max([1] + [row[low] for row in seeds if row.get(low) is not None])
        result[high] = min([limits[high]] + [row[high] for row in seeds if row.get(high) is not None])
        if result[low] > result[high]:
            return None
    # Standard Flex has 1..64 GiB per OCPU, with the shape's total memory cap.
    # These independent image limits need at least one valid launch pair. OCI
    # still applies the per-OCPU ratio to each requested launch configuration.
    least_cpu = max(result["min_ocpus"], (result["min_memory_gbs"] + 63) // 64)
    most_cpu = min(result["max_ocpus"], result["max_memory_gbs"])
    return result if least_cpu <= most_cpu else None


def _emulated_drivers(inspection, config, platform, kernels):
    from .emulated_ide import emulated_hardware_errors, uses_el5_emulation
    from .oci_guest import STORAGE_DRIVERS, STORAGE_KEYS

    hardware = inspection.get("platform", {})
    if uses_el5_emulation(inspection):
        # The selected EL5 initrd may use the original PIIX IDE stack, not libata.
        errors = emulated_hardware_errors(inspection, config.model_dump())
        if errors:
            return set(), errors[0]
        evidence = hardware["emulated_ide"]
        if not evidence.get("network_ready") and not (platform.get("strategy") == "reconfigure" and platform.get("configure_network", True)):
            return set(), "Select hardware reconfiguration with networking enabled to prepare the E1000 DHCP interface."
        return set(), None

    operating_system = inspection.get("os", {})
    if error := emulation_os_error(operating_system.get("distro"), operating_system.get("name")):
        return set(), error
    if not kernels:
        return set(), "Refresh inspection to check the kernel's IDE and E1000 drivers."
    required = {"e1000"}
    for key in STORAGE_KEYS:
        setting = config.capabilities.get(key)
        if setting:
            for attachment in setting.values or [setting.default_value]:
                required.update(STORAGE_DRIVERS.get(attachment, ()))
    guest = inspection.get("oci_evidence", {})
    disabled = required & (set(hardware.get("blacklisted_modules", [])) | set(guest.get("blacklisted_modules", [])))
    if disabled:
        return required, f"Required emulated hardware drivers are disabled: {', '.join(sorted(disabled))}."
    return required, None


def shape_eligibility(inspection, config, platform_migration=None, *, planned_uefi=False, verify_guest_firmware=True,
                      project_platform=True):
    """Reasons from the inspected guest and selected defaults for each catalog shape.

    An empty reason means the known hardware parameters match. This does not
    query tenancy capacity or certify a successful cloud boot.
    """
    from .oci import (ARM_SHAPES, X86_SHAPES, BARE_METAL_NETWORK, SHAPE_NETWORK_TYPES,
                      shape_architecture, shape_config_error, launch_configuration_errors)

    from .oci_guest import STORAGE_DRIVERS, vfio_guest_drivers

    arch = normalize_arch(inspection.get("os", {}).get("arch"))
    platform = platform_migration if platform_migration and platform_migration.get("enabled") else {}
    values = {key: setting.default_value for key, setting in config.capabilities.items()}
    boot = values.get("Storage.BootVolumeType")
    network = values.get("Network.AttachmentType")
    firmware = values.get("Compute.Firmware")
    modes = {values.get("Compute.LaunchMode"), config.import_options.launch_mode}
    guest = inspection.get("oci_evidence", {})
    supported_firmware = inspection.get("boot", {}).get("supported_firmware")
    if supported_firmware is None:
        supported_firmware = [mode for mode, verified in guest.get("firmware", {}).items() if verified is True]
    hardware = inspection.get("platform", {})
    legacy = hardware.get("legacy_virtio", {})
    selected = legacy.get("selected_kernel")
    legacy_boot = inspection.get("boot", {})
    is_legacy = bool(legacy_boot.get("grub_legacy")) or any("GRUB Legacy" in line for line in legacy_boot.get("bios_evidence", []))
    platform_boot = {"paravirtualized": "PARAVIRTUALIZED", "iscsi": "ISCSI", "ide": "IDE"}.get(platform.get("boot_attachment"))
    platform_network = {"paravirtualized": "PARAVIRTUALIZED", "accelerated": "ACCELERATEDPV",
                        "vfio": "VFIO", "e1000": "E1000"}.get(platform.get("network_attachment"))
    kernel_modules = []
    kernels = hardware.get("kernels") or guest.get("kernels", {})
    installing_kernel = bool(platform.get("kernel_profile"))
    installation_errors = []
    native_el5 = platform.get("kernel_profile") == "el5_uek6_bm"
    if native_el5:
        from .native_el5 import hardware_errors, native_shapes
        installation_errors = hardware_errors(inspection, platform, config.model_dump(), require_prepared=not project_platform)
    elif installing_kernel:
        from .kernel_profile import hardware_errors
        installation_errors = hardware_errors(inspection, platform, config.model_dump(), require_prepared=not project_platform)
    elif is_legacy or guest.get("version") == 1 or hardware.get("version") == 1:
        for version, kernel in kernels.items():
            installed = set(kernel.get("modules") or []) | set(kernel.get("builtin") or [])
            kernel_modules.append((version, installed))
    unknown_legacy_drivers = is_legacy and (
        not kernels or (selected and selected not in kernels)
        or any("modules" not in kernel and "builtin" not in kernel for kernel in kernels.values()))
    required = set(STORAGE_DRIVERS.get(boot, ()))
    emulated = modes == {"EMULATED"} and boot == "IDE" and network == "E1000"
    emulated_error = None
    if emulated:
        required, emulated_error = _emulated_drivers(inspection, config, platform, kernel_modules)
    if network in {"PARAVIRTUALIZED", "ACCELERATEDPV"}:
        required.update(("virtio_pci", "virtio_net"))
    if network == "VFIO" and platform.get("nic_driver") not in (None, "auto"):
        required.add(platform["nic_driver"])
    missing_vfio_driver = (network == "VFIO" and (kernels or hardware.get("version") == 1 or guest.get("version") == 1)
                           and not vfio_guest_drivers(kernels, platform.get("nic_driver")))
    launch_errors = launch_configuration_errors(config)

    def reason(name):
        bare = name in BARE_METAL_NETWORK
        networks = SHAPE_NETWORK_TYPES.get(name, {"VFIO"} if bare else set())
        if shape_architecture(name) != arch:
            return f"{name} requires {shape_architecture(name)}. The inspected architecture is {arch}."
        if name == "VM.Standard.E5.Flex" and (platform.get("kernel_profile") == "el5_uek4" or
                (not installing_kernel and hardware.get("modern_kernel", {}).get("prepared") is True)):
            return "The selected CentOS 5 UEK4 kernel panics on E5. Select the Oracle UEK6 destination."
        if native_el5 and name not in native_shapes(platform):
            return "This shape does not match the selected CentOS 5 bare-metal network and NIC driver."
        if installation_errors:
            return installation_errors[0]
        if platform.get("boot_attachment") == "virtio_blk_legacy":
            return "OCI paravirtualized boot uses VirtIO SCSI. The selected legacy profile prepares a VirtIO block disk."
        if boot == "PARAVIRTUALIZED" and unknown_legacy_drivers and not installing_kernel:
            return "The boot kernel's driver inventory is missing. Refresh inspection to check VirtIO SCSI support."
        if platform and (("bare_metal" if bare else "vm") != platform.get("target")
                         or platform_boot != boot or platform_network != network):
            return "The selected hardware preparation target or attachments do not match the OCI settings."
        specific = shape_config_error([name], config)
        if specific:
            return specific
        if firmware not in {"UEFI_64", "BIOS"} or (firmware == "BIOS" and (bare or arch == "aarch64")):
            return f"{name} requires a compatible firmware selection."
        if (verify_guest_firmware and firmware not in supported_firmware
                and not (firmware == "UEFI_64" and (planned_uefi or (native_el5 and project_platform)))):
            return "The selected firmware is unavailable in the inspected guest."
        if emulated_error:
            return emulated_error
        if not emulated and boot != ("ISCSI" if bare else "PARAVIRTUALIZED"):
            return (f"{name} requires iSCSI boot in the bare-metal profile." if bare else
                    f"{name} has no cataloged VM profile for {boot} boot.")
        if network not in networks:
            return f"{name} supports only {' or '.join(sorted(networks))} networking with the selected defaults."
        supported_modes = {"NATIVE", "CUSTOM"} if bare else {"CUSTOM", "PARAVIRTUALIZED"}
        if name in EMULATED_VM_SHAPES:
            supported_modes.add("EMULATED")
        if "ACCELERATEDPV" in networks:
            supported_modes.add("ACCELERATEDPV")
        if not modes <= supported_modes:
            return f"{name} does not support the selected launch mode."
        if launch_errors:
            return launch_errors[0]
        if bare and missing_vfio_driver and not native_el5:
            return "Bare-metal VFIO networking requires a supported physical NIC driver shared by all boot kernels."
        if name in BM_MLX5_SHAPES and platform.get("nic_driver") not in {None, "auto", "mlx5_core"}:
            return f"{name} uses mlx5_core on the reviewed hardware."
        drivers = required | ({"mlx5_core"} if name in BM_MLX5_SHAPES else set())
        for version, installed in kernel_modules:
            if missing := drivers - installed:
                if boot == "PARAVIRTUALIZED" and "virtio_scsi" in missing:
                    return f"OCI paravirtualized boot uses VirtIO SCSI. Kernel {version} lacks the virtio_scsi driver."
                return f"Kernel {version} lacks verified drivers for {name}: {', '.join(sorted(missing))}."
        if values.get("Compute.AMD_SecureEncryptedVirtualization"):
            return "The catalog does not establish confidential-computing support for this image and shape."
        return None

    return {name: reason(name) for name in sorted(ARM_SHAPES | X86_SHAPES)}


def resolve_shape_compatibility(inspection: dict, config, platform_migration: dict | None = None, *, planned_uefi=False,
                                verify_guest_firmware=True, project_platform=True) -> dict:
    """Return effective rows without altering the source, recipe, or explicit rows.

    This pure policy is used by both previews and final export. Callers still
    run guest readiness checks; this function does not project missing drivers,
    consult OCI, or claim region availability/import eligibility/boot success.
    """
    from .oci import OciConfig

    config = config if isinstance(config, OciConfig) else OciConfig.model_validate(config)
    options = config.import_options
    explicit = [row.model_dump(exclude_none=True) for row in options.shape_compatibility]
    result = {"version": 1, "checked_on": CHECKED_ON, "mode": options.shape_compatibility_mode,
              "effective_shapes": [], "explicit_shapes": [row["shape"] for row in explicit],
              "added_shapes": [], "skipped_shapes": [], "warnings": [], "sources": list(SOURCES),
              "boot_tested": False}
    if platform_migration and platform_migration.get("enabled") and platform_migration.get("kernel_profile"):
        result["kernel_profile"] = platform_migration["kernel_profile"]
    issues = shape_eligibility(inspection, config, platform_migration, planned_uefi=planned_uefi,
                               verify_guest_firmware=verify_guest_firmware, project_platform=project_platform)
    result["excluded_explicit"] = []
    for row in explicit:
        name = row["shape"]
        issue = issues.get(name, f"The catalog has no verified hardware profile for {name}.")
        if not issue and not fits_shape_limits(name, row):
            issue = f"No documented {name} configuration fits the selected OCPU and memory constraints."
        if issue:
            result["excluded_explicit"].append({"shape": name, "reason": issue})
        else:
            result["effective_shapes"].append(row)
    if any(row["shape"] in EMULATED_STANDARD2_SIZES for row in result["effective_shapes"]):
        result["warnings"].append("Standard2 is a previous-generation Intel X7 family. Orderability ended February 28, 2022. Regional capacity and tenancy access can limit new launches.")
    if not explicit or options.shape_compatibility_mode == "manual" or result["excluded_explicit"]:
        return result
    if options.launch_mode == "EMULATED":
        return result
    names = set(result["explicit_shapes"])
    seeds = [row for row in explicit if row["shape"] in AMD_STANDARD_PV]
    if not seeds:
        result["warnings"].append("Automatic matching currently covers Standard E4, E5 and E6 Flex VMs. Forge will export the shapes you listed.")
        return result
    # Only expand standard PV seeds. A valid manual SR-IOV profile stays exact.
    if any(config.capabilities[key].default_value != "PARAVIRTUALIZED"
           for key in ("Storage.BootVolumeType", "Network.AttachmentType")):
        result["warnings"].append("Automatic sibling matching requires paravirtualized boot and network defaults.")
        return result
    for name in AMD_STANDARD_PV:
        if name in names:
            continue
        if issues[name]:
            result["skipped_shapes"].append({"shape": name, "reason": issues[name]})
            continue
        row = _bounded_sibling(name, seeds)
        if row is None:
            result["skipped_shapes"].append({"shape": name, "reason": "Explicit sibling OCPU/memory constraints have no common valid configuration within this shape's standard limits."})
        elif len(result["effective_shapes"]) >= 100:
            result["skipped_shapes"].append({"shape": name, "reason": "The listed entries have reached the 100-shape limit."})
        else:
            result["effective_shapes"].append(row)
            result["added_shapes"].append({"shape": name, "reason": "Shares the selected AMD VM's paravirtualized boot and network drivers. Its limits fit the selected OCPU and memory ranges."})
    if result["added_shapes"]:
        result["warnings"].append("Check CPU-specific software and the requested OCPU-to-memory ratio on each destination shape.")
    return result
