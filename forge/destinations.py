"""Destination defaults from documented OCI shapes, separate from guest readiness.

No disk content identifies its prior machine or a future physical NIC. The
resolver supplies a reviewable recipe; platform/OCI plans still prove the guest
prerequisites. Catalog membership never certifies a launch or import eligibility.
"""
from copy import deepcopy
import re

from .architecture import normalize_arch
from .oci import (ACCELERATED_VM_SHAPES, ARM_SHAPES, BARE_METAL_NETWORK, PV_ATTACHMENT_VERSION,
                  X86_SHAPES, attachment_version_defaults)
from .oci_guest import HARDWARE_NIC_DRIVERS, verified_nic_bundle
from .oci_shapes import (AMD_STANDARD_PV, ARM_STANDARD_PV, BM_CONFIRM_NIC_SHAPES, BM_MLX5_SHAPES, BM_X86_CNIC_SHAPES,
                         CHECKED_ON, EMULATED_STANDARD2_SIZES, platform_launch_mode, resolve_shape_compatibility)


NIC_DRIVERS = ("auto", *sorted(HARDWARE_NIC_DRIVERS))
# These Standard Flex families share a guest device profile within their ISA.
# Bare-metal groups are derived from the preparation settings below.
VM_PROFILE_GROUPS = {
    "oci:arm-standard-pv": ARM_STANDARD_PV,
    "oci:amd-standard-pv": tuple(AMD_STANDARD_PV),
}
SOURCES = ["https://docs.oracle.com/en-us/iaas/Content/Compute/References/computeshapes.htm",
           "https://docs.oracle.com/en-us/iaas/Content/Compute/Tasks/edit-launch-options.htm",
           "https://blogs.oracle.com/cloud-infrastructure/OCI-Acceleron-ComputeShapes",
           "https://discourse.ubuntu.com/t/netplan-0-106-call-for-testing/33932",
           "https://docs.oracle.com/en-us/iaas/Content/Compute/References/bringyourownimage.htm"]


def _operating_system(inspection):
    """Import labels come from inspected release evidence, never a provider default."""
    operating_system = inspection.get("os", {})
    label = {"ubuntu": "Ubuntu", "debian": "Debian", "oraclelinux": "Oracle Linux",
             "rhel": "Red Hat Enterprise Linux", "fedora": "Fedora", "centos": "CentOS",
             "rocky": "Rocky Linux", "almalinux": "AlmaLinux"}.get(operating_system.get("distro"))
    name = operating_system.get("name")
    if not label and isinstance(name, str) and name.strip():
        label = name.strip()[:255]
    result = {"operating_system": label} if label else {}
    # The product name retains the patch version that inspect_get_major/minor drops.
    version = re.search(r"(?<![\w.])(\d+(?:\.\d+)+)(?![\w.])", name or "")
    if label and version:
        result["operating_system_version"] = version.group(1)
    elif label:
        release = inspection.get("oci_evidence", {}).get("os_version", {})
        major, minor = release.get("major"), release.get("minor")
        if type(major) is int and major > 0 and type(minor) is int and minor >= 0:
            result["operating_system_version"] = f"{major}.{minor}"
    return result


def _required_packages(inspection, platform_options, provider, oci_defaults, boot_migration):
    """Preview explicit download consent with pure plans; never enable it."""
    if platform_options.get("strategy") == "preserve":
        return []
    from .platform import plan_platform
    from .oci import OciConfig, compatibility_plan
    options = {**platform_options, "install_packages": True}
    config = OciConfig.model_validate(oci_defaults) if oci_defaults else None
    if config:
        config.guest.install_packages = True
    platform = plan_platform(inspection, options, True, oci_config=config, target_provider=provider, boot_migration=boot_migration)
    packages = set(platform.get("packages", []))
    if config:
        oci = compatibility_plan(inspection, config, True, boot_migration, platform_migration=options)
        packages.update(oci.get("packages", []))
    return sorted(packages)


def _select_preparation(inspection, platform, oci_defaults, strategy, boot_migration):
    """Resolve a guided selection to the same concrete strategies accepted by builds."""
    from .oci import OciConfig, compatibility_plan
    from .platform import plan_platform

    if strategy == "auto":
        preserve = {**platform, "strategy": "preserve", "install_packages": False,
                    "configure_network": False, "configure_serial_console": False}
        if oci_defaults:
            config = OciConfig.model_validate({**oci_defaults, "guest": {"prepare": False}})
            if not boot_migration and compatibility_plan(inspection, config, platform_migration=preserve,
                                  project_platform=False)["ready_to_build"]:
                platform.update(preserve)
            else:
                # Hardware preparation may supply all missing OCI prerequisites.
                # Actual validate-only execution checks the written disk again.
                planned = {**platform, "install_packages": True}
                validation = compatibility_plan(inspection, config, True, boot_migration, platform_migration=planned)
                oci_defaults["guest"] = {"prepare": not validation["ready_to_build"]}
        elif not boot_migration and plan_platform(inspection, preserve, target_provider="generic")["ready"]:
            platform.update(preserve)
    if oci_defaults:
        oci_defaults.setdefault("guest", {"prepare": platform["strategy"] != "preserve"})


def _destination_firmware(inspection, profile, strategy, result):
    """Resolve the firmware requirement against the inspected boot chain."""
    from .uefi import plan_migration

    boot = inspection.get("boot", {})
    supported = boot.get("supported_firmware", [])
    existing = boot.get("recommended_firmware")
    if existing not in supported:
        existing = next((value for value in ("UEFI_64", "BIOS") if value in supported), None)
    firmware = profile["firmware"] or existing
    action = {"action": "required", "firmware": firmware, "packages": []}
    result["firmware_action"] = action
    if firmware is None:
        action["action"] = "unknown"
        result["blockers"].append("Refresh inspection to identify the image's boot firmware.")
    elif firmware in supported:
        action["action"] = "keep"
    elif strategy == "preserve":
        result["blockers"].append("Preserving this image requires an existing boot chain for the destination firmware.")
    elif profile.get("kernel_profile") == "el5_uek6_bm":
        # This profile installs its own signed loader and iSCSI initramfs.
        # Its platform plan supplies blockers when the source is ineligible.
        native = inspection.get("platform", {}).get("modern_kernel_uek6_bm", {})
        if native.get("version") == 1 and native.get("errors") == [] and native.get("prepared") is False:
            action["action"] = "prepare"
    elif (firmware == "UEFI_64" and "BIOS" in supported and profile["architecture"] == "x86_64"
          and normalize_arch(inspection.get("os", {}).get("arch")) == "x86_64"):
        options = {"enabled": True, "esp_size_mib": 512, "install_packages": True}
        plan = plan_migration(inspection, options, allow_network=True)
        if plan["ready_to_migrate"]:
            action.update(action="prepare", packages=plan["requires_packages"])
            result["boot_migration"] = {**options, "install_packages": bool(plan["requires_packages"])}
        else:
            result["blockers"].extend(plan["blockers"])
    else:
        label = "UEFI" if firmware == "UEFI_64" else "BIOS"
        result["blockers"].append(f"This destination requires an inspected {label} boot chain.")
    return firmware


def _profile(identifier, architecture, target, provider, shape=None):
    bare = target == "bare_metal"
    if bare:
        network = BARE_METAL_NETWORK[shape] if shape else "vfio"
    else:
        network = "accelerated" if shape in ACCELERATED_VM_SHAPES else "paravirtualized"
    physical_nic = network == "vfio"
    return {"id": identifier, "label": shape or f"{'General OCI' if provider == 'oci' else 'Generic'} {'ARM64' if architecture == 'aarch64' else 'x86_64'} {'bare metal' if bare else 'VM'}",
            "provider": provider, "architecture": architecture, "target": target, "shape": shape,
            "shapes": [shape] if shape else [],
            "boot_attachment": "iscsi" if bare else "paravirtualized",
            "network_attachment": network,
            "firmware": "UEFI_64" if bare or architecture == "aarch64" else None,
            "nic_driver": "auto" if physical_nic else None, "requires_nic_driver": physical_nic,
            "experimental": bare, "provider_supported": not bare,
            "sources": SOURCES if provider == "oci" else []}


def destination_catalog():
    profiles = [_profile("oci:" + shape, architecture, "bare_metal" if shape.startswith("BM.") else "vm", "oci", shape)
                for architecture, shapes in (("aarch64", ARM_SHAPES), ("x86_64", X86_SHAPES))
                for shape in sorted(shapes) if shape not in EMULATED_STANDARD2_SIZES]
    emulated = _profile("oci:intel-emulated", "x86_64", "vm", "oci")
    emulated.update(label="VM.Standard3.Flex", shapes=["VM.Standard3.Flex"],
                    boot_attachment="ide", network_attachment="e1000", firmware="BIOS")
    profiles.append(emulated)
    modern = _profile("oci:el5-modern-pv", "x86_64", "vm", "oci")
    modern.update(label=", ".join(AMD_STANDARD_PV), shapes=list(AMD_STANDARD_PV),
                  kernel_profile="el5_uek6", firmware="BIOS")
    profiles.append(modern)
    physical_id = "oci:el5-uek6-bm"
    for identifier, shapes in (
        (physical_id, BM_MLX5_SHAPES),
        ("oci:el5-uek6-bm-cnic", BM_X86_CNIC_SHAPES),
        ("oci:el5-uek6-bm-e6", [BM_CONFIRM_NIC_SHAPES[0]]),
        ("oci:el5-uek6-bm-standard3", [BM_CONFIRM_NIC_SHAPES[1]]),
        ("oci:el5-uek6-bm-e5", ["BM.Standard.E5.192"]),
    ):
        native = _profile(identifier, "x86_64", "bare_metal", "oci", shapes[0])
        native.update(label=", ".join(shapes), shape=None, shapes=list(shapes), kernel_profile="el5_uek6_bm")
        if shapes[0] in BM_CONFIRM_NIC_SHAPES:
            native.update(confirm_nic_driver=True, nic_driver=None)
        else:
            native["required_nic_driver"] = "mlx5_core" if native["requires_nic_driver"] else "virtio_net"
        if identifier == "oci:el5-uek6-bm-e5":
            native.update(group_id=physical_id, nic_driver="mlx5_core")
        profiles.append(native)
    profiles.extend(_profile(f"generic:{architecture}:{target}", architecture, target, "generic")
                    for architecture in ("aarch64", "x86_64") for target in ("vm", "bare_metal"))
    legacy = _profile("generic:x86_64:legacy-virtio-blk", "x86_64", "vm", "generic")
    legacy.update(label="Generic x86 VM · legacy VirtIO block", boot_attachment="virtio_blk_legacy", firmware="BIOS")
    profiles.append(legacy)
    profiles.extend(_profile(f"oci:{architecture}:vm", architecture, "vm", "oci")
                    for architecture in ("aarch64", "x86_64"))
    by_shape = {profile["shape"]: profile for profile in profiles if profile["shape"]}
    def settings(profile):
        return {key: value for key, value in profile.items() if key not in {"id", "label", "shape", "shapes"}}

    groups = dict(VM_PROFILE_GROUPS)
    remaining = [p for p in by_shape.values() if p["target"] == "bare_metal"]
    while remaining:
        first = remaining[0]
        common = settings(first)
        members = [p for p in remaining if settings(p) == common]
        remaining = [p for p in remaining if settings(p) != common]
        if len(members) > 1:
            groups["oci:bare-metal:" + first["shape"]] = [p["shape"] for p in members]

    for group_id, shapes in groups.items():
        members = [by_shape[name] for name in shapes if name in by_shape]
        if len(members) != len(shapes):
            continue
        first = members[0]
        common = settings(first)
        if any(settings(member) != common for member in members[1:]):
            continue
        group = {**common, "id": group_id, "label": ", ".join(shapes), "shape": None, "shapes": list(shapes)}
        profiles.insert(profiles.index(first), group)
        for member in members:
            member["group_id"] = group_id
    # Share a picker row across providers when all hardware overrides agree.
    # Each variant still resolves its own provider settings and exact shape list.
    def hardware(profile):
        return {key: value for key, value in settings(profile).items()
                if key not in {"provider", "sources", "group_id", "variants"}}

    for generic in (p for p in profiles if p["provider"] == "generic"):
        candidates = [p for p in profiles if p["provider"] == "oci" and "group_id" not in p
                      and hardware(p) == hardware(generic)]
        if not candidates:
            continue
        primary = max(candidates, key=lambda p: len(p["shapes"]))
        variants = [generic, *(p for p in candidates if p is not primary and not p["shapes"])]
        primary["variants"] = [primary["id"], *(p["id"] for p in variants)]
        for variant in variants:
            variant["group_id"] = primary["id"]
    return {"version": 1, "checked_on": CHECKED_ON, "profiles": deepcopy(profiles),
            "nic_drivers": list(NIC_DRIVERS), "sources": list(SOURCES)}


def resolve_destination(inspection, selection):
    selection = selection.model_dump(exclude_unset=True) if hasattr(selection, "model_dump") else dict(selection or {})
    result = {"version": 1, "ready": False, "profile": None, "platform_migration": None, "boot_migration": None,
              "oci_defaults": None, "blockers": [], "warnings": [], "boot_tested": False, "required_packages": []}
    profile = next((item for item in destination_catalog()["profiles"] if item["id"] == selection.get("profile_id")), None)
    if profile is None:
        result["blockers"].append("Select a documented destination profile; unknown shapes require explicit manual settings.")
        return result
    result["profile"] = profile
    target_shapes = set(selection.get("target_shapes") or [])
    if selection.get("target_shape"):
        target_shapes.add(selection["target_shape"])
    for shape in sorted(target_shapes.difference(profile["shapes"])):
        result["blockers"].append(f"{shape} is outside the selected destination profile.")
    if result["blockers"]:
        return result
    arch = normalize_arch(inspection.get("os", {}).get("arch"))
    if arch != profile["architecture"]:
        result["blockers"].append(f"This destination requires {profile['architecture']}, but the image is {arch}. CPU architecture conversion is not supported.")
    source, strategy = selection.get("source", "unknown"), selection.get("strategy", "auto")
    if source not in {"unknown", "vm", "bare_metal"}:
        result["blockers"].append("Source must be unknown, VM or bare metal; prior hardware is not inferred from the image.")
    if strategy not in {"auto", "preserve", "reconfigure"}:
        result["blockers"].append("Select Automatic, Preserve & validate, or Reconfigure.")
    kernel_profile = profile.get("kernel_profile")
    nic = selection.get("nic_driver", profile["nic_driver"])
    native = kernel_profile == "el5_uek6_bm"
    conditional_nic = profile.get("confirm_nic_driver", False)
    if native and profile["network_attachment"] == "vfio" and not conditional_nic:
        if nic not in {None, "auto", "mlx5_core"}:
            result["blockers"].append("This destination requires the mlx5_core physical NIC driver.")
        nic = profile["nic_driver"]
    if nic is not None and nic not in NIC_DRIVERS:
        result["blockers"].append("Select a supported physical NIC driver.")
    if conditional_nic and nic not in HARDWARE_NIC_DRIVERS:
        result["blockers"].append("Select the physical NIC driver identified on " + profile["shapes"][0] + ".")
    elif profile["requires_nic_driver"] and nic not in NIC_DRIVERS:
        result["blockers"].append("Select the destination's physical NIC driver; the shape catalog does not identify it.")
    result["nic_drivers"] = []
    if native:
        from .native_el5 import available_nics, native_shapes
        if profile["requires_nic_driver"]:
            result["nic_drivers"] = sorted(set(available_nics(inspection, project=True)) & HARDWARE_NIC_DRIVERS)
    elif profile["requires_nic_driver"] and nic == "auto":
        kernels = inspection.get("platform", {}).get("kernels", {})
        result["nic_drivers"] = verified_nic_bundle(kernels)
        if not result["nic_drivers"]:
            result["blockers"].append("No supported physical NIC driver is verified across every kernel. Refresh inspection or select the target driver explicitly.")
        result["warnings"].append("Automatic NIC bundle: " + (", ".join(result["nic_drivers"]) or "unverified") + ". The destination NIC remains unverified.")
    if not profile["requires_nic_driver"]:
        nic = None
    concrete = "preserve" if strategy == "preserve" else "reconfigure"
    result["platform_migration"] = {"enabled": True, "strategy": concrete, "source": source, "target": profile["target"],
                                    "boot_attachment": profile["boot_attachment"], "network_attachment": profile["network_attachment"],
                                    "nic_driver": nic, "install_packages": False,
                                    "configure_network": concrete == "reconfigure", "configure_serial_console": concrete == "reconfigure"}
    if kernel_profile:
        result["platform_migration"]["kernel_profile"] = kernel_profile
        if kernel_profile == "el5_uek6_bm":
            if conditional_nic:
                result["platform_migration"]["native_nic_shape"] = profile["shapes"][0]
                result["warnings"].append("The selected driver must match the boot NIC's PCI device on " + profile["shapes"][0] + ".")
            result["warnings"].append("Prepare a UEFI bootloader and an Oracle UEK6 initramfs for firmware iSCSI.")
        else:
            result["warnings"].append("Oracle UEK6 becomes the default boot entry. The existing CentOS kernel remains available from GRUB.")
    if profile["boot_attachment"] == "virtio_blk_legacy":
        from .platform import plan_platform
        platform = result["platform_migration"]
        platform["configure_serial_console"] = False
        result["warnings"].append("The destination VM must present a transitional VirtIO block disk and VirtIO network adapter.")
        plan = plan_platform(inspection, platform, target_provider="generic")
        result["blockers"].extend(plan["blockers"])
    firmware = _destination_firmware(inspection, profile, strategy, result)
    migration = result["boot_migration"]
    if profile["experimental"]:
        result["warnings"].append("Bare-metal preparation requires destination firmware iSCSI discovery. Verify boot and networking on the selected hardware.")
        if profile["provider"] == "oci":
            result["warnings"].append("OCI does not support external BYOI imports to bare metal; offline preparation does not establish provider import eligibility.")
    if source == "unknown":
        result["warnings"].append("The source machine type remains unknown; preparation follows the selected destination without inventing source history.")
    if profile["provider"] == "oci":
        network = {"paravirtualized": "PARAVIRTUALIZED", "accelerated": "ACCELERATEDPV", "vfio": "VFIO",
                   "e1000": "E1000"}[profile["network_attachment"]]
        launch = platform_launch_mode(profile["target"], profile["boot_attachment"], profile["network_attachment"])
        emulated = profile["boot_attachment"] == "ide"
        storage = {"iscsi": "ISCSI", "ide": "IDE", "paravirtualized": "PARAVIRTUALIZED"}[profile["boot_attachment"]]
        values = {"Compute.LaunchMode": launch, "Network.AttachmentType": network,
                  "Storage.BootVolumeType": storage, "Storage.LocalDataVolumeType": "SCSI" if emulated else storage,
                  "Storage.RemoteDataVolumeType": "SCSI" if emulated else storage}
        if firmware:
            values["Compute.Firmware"] = firmware
        capabilities = {key: {"default_value": value, "values": [value]} for key, value in values.items()}
        capabilities[PV_ATTACHMENT_VERSION] = attachment_version_defaults(profile["shapes"]).model_dump()
        optional = {"Storage.ConsistentVolumeNaming": bool(inspection.get("oci_evidence", {}).get("consistent_naming_rules")),
                    "Compute.SecureBoot": False, "Compute.AMD_SecureEncryptedVirtualization": False,
                    "Storage.Iscsi.MultipathDeviceSupported": False, "Network.IPv6Only": False}
        if emulated or kernel_profile:
            optional.update({"Storage.ConsistentVolumeNaming": False, "Storage.ParaVirtualization.EncryptionInTransit": False})
        capabilities.update({key: {"default_value": value, "values": None} for key, value in optional.items()})
        selected_shapes = profile["shapes"]
        if conditional_nic:
            selected_shapes = native_shapes(result["platform_migration"]) if nic in result["nic_drivers"] else []
        import_options = {"launch_mode": launch, "shape_compatibility": [{"shape": name} for name in selected_shapes],
                          **_operating_system(inspection)}
        if len(profile["shapes"]) > 1 or emulated or kernel_profile:
            # The chosen row lists exact targets. Honor later edits to that list.
            import_options["shape_compatibility_mode"] = "manual"
        result["oci_defaults"] = {"capabilities": capabilities, "import_options": import_options}
        if profile["target"] == "bare_metal" and len(profile["shapes"]) > 1 and not native:
            # Filter a catalog group before selecting Preserve/Reconfigure.
            match = resolve_shape_compatibility(inspection, result["oci_defaults"], result["platform_migration"],
                                                planned_uefi=bool(migration))
            if match["effective_shapes"] and match["excluded_explicit"]:
                import_options["shape_compatibility"] = match["effective_shapes"]
                # A route can cover more shapes than the chosen row if some
                # of its members also offer another boot configuration.
                outside_row = target_shapes.isdisjoint(row["shape"] for row in match["effective_shapes"])
                for row in match["excluded_explicit"]:
                    issues = result["blockers"] if outside_row and row["shape"] in target_shapes else result["warnings"]
                    issues.append(row["reason"])
        if emulated or kernel_profile:
            from .platform import plan_platform
            hardware = result["platform_migration"]
            if emulated and strategy == "auto" and inspection.get("platform", {}).get("emulated_ide", {}).get("network_ready"):
                hardware.update(strategy="preserve", configure_network=False)
            hardware["configure_serial_console"] = bool(kernel_profile)
            result["oci_defaults"]["guest"] = {"prepare": False, "install_packages": False, "configure_network": False,
                                               "configure_cloud_init": False, "configure_serial_console": False}
            check = plan_platform(inspection, hardware, oci_config=result["oci_defaults"], target_provider="oci")
            result["blockers"].extend(check["blockers"])
            result["warnings"].append("This profile uses the guest's existing login configuration. Configure an SSH key in Access if needed.")
    result["ready"] = not result["blockers"]
    if result["ready"] and profile["boot_attachment"] != "ide" and not kernel_profile:
        _select_preparation(inspection, result["platform_migration"], result["oci_defaults"], strategy, migration)
        if profile["boot_attachment"] != "virtio_blk_legacy":
            result["required_packages"] = _required_packages(inspection, result["platform_migration"], profile["provider"],
                                                            result["oci_defaults"], migration)
    if result["oci_defaults"]:
        resolution = resolve_shape_compatibility(inspection, result["oci_defaults"], result["platform_migration"],
                                                 planned_uefi=bool(migration))
        result["shape_compatibility_resolution"] = resolution
        if resolution["excluded_explicit"]:
            result["blockers"].extend(dict.fromkeys(item["reason"] for item in resolution["excluded_explicit"]))
            result["ready"] = False
    return result
