"""OCI image capabilities, validation, and offline deployment configuration.

The reference schema combines the documented global schema with current launch
API values. It is not a tenancy schema or proof an image boots on a given shape.
"""
from __future__ import annotations

from copy import deepcopy
import io
import json
from pathlib import Path
import re
from typing import Any, Literal
from urllib.parse import urlsplit
import zipfile

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, StrictStr, field_validator, model_validator
from uuid import UUID

from .architecture import normalize_arch
from .oci_shapes import (AMD_STANDARD_PV, ARM_STANDARD_PV, BM_MLX5_SHAPES, EMULATED_STANDARD2_SIZES, EMULATED_VM_SHAPES,
                         emulation_os_error, resolve_shape_compatibility)


SOURCES = [
    {"title": "OCI global image capability schema", "url": "https://docs.oracle.com/en-us/iaas/Content/Compute/Tasks/configuringimagecapabilities.htm"},
    {"title": "OCI image import", "url": "https://docs.oracle.com/en-us/iaas/tools/oci-cli/latest/oci_cli_docs/cmdref/compute/image/import/from-object.html"},
    {"title": "OCI image capability schema creation", "url": "https://docs.oracle.com/en-us/iaas/tools/oci-cli/latest/oci_cli_docs/cmdref/compute/image-capability-schema/create.html"},
    {"title": "OCI networking types and supported shapes", "url": "https://docs.oracle.com/en-us/iaas/Content/Compute/Tasks/edit-launch-options.htm"},
    {"title": "OCI Acceleron compute families", "url": "https://blogs.oracle.com/cloud-infrastructure/OCI-Acceleron-ComputeShapes"},
    {"title": "OCI launch option API values", "url": "https://docs.oracle.com/en-us/iaas/tools/python/latest/api/core/models/oci.core.models.LaunchOptions.html"},
    {"title": "OCI shape CPU architectures", "url": "https://docs.oracle.com/en-us/iaas/Content/Compute/References/computeshapes.htm"},
    {"title": "OCI image shape compatibility add", "url": "https://docs.oracle.com/en-us/iaas/tools/oci-cli/latest/oci_cli_docs/cmdref/compute/image-shape-compatibility-entry/add.html"},
    {"title": "OCI image shape compatibility list", "url": "https://docs.oracle.com/en-us/iaas/tools/oci-cli/latest/oci_cli_docs/cmdref/compute/image-shape-compatibility-entry/list.html"},
]
CHECKED_ON = "2026-11-23"
STORAGE_TYPES = ["ISCSI", "SCSI", "IDE", "PARAVIRTUALIZED"]
ACCELERATED_VM_SHAPES = {"VM.Standard.E6.Ax.Flex", "VM.DenseIO.E6.Ax.Flex",
                         "VM.Standard4.Ax.Flex", "VM.Standard.A4.Ax.Flex"}
# Guest-facing defaults for each supported bare-metal profile. A new shape
# needs an explicit NIC profile before the wizard can offer it.
BARE_METAL_NETWORK = {
    "BM.Standard.A1.160": "vfio",
    "BM.Standard.A4.48": "vfio",
    "BM.Standard.A4.Ax.48": "paravirtualized",
    "BM.Standard.E4.128": "vfio",
    "BM.Standard.E5.192": "vfio",
    "BM.Standard.E6.256": "vfio",
    "BM.Standard.E6.Ax.192": "paravirtualized",
    "BM.Standard3.64": "vfio",
    "BM.Standard4.Ax.120": "paravirtualized",
}
CNIC_BARE_METAL_SHAPES = frozenset(shape for shape, network in BARE_METAL_NETWORK.items()
                                   if network == "paravirtualized")
# Exact documented shapes only: similar names do not establish attachment support.
SHAPE_NETWORK_TYPES = {
    **{shape: frozenset({"PARAVIRTUALIZED", "ACCELERATEDPV"}) for shape in ACCELERATED_VM_SHAPES},
    **{shape: frozenset({"PARAVIRTUALIZED", "VFIO"}) for shape in (
        *AMD_STANDARD_PV, *ARM_STANDARD_PV, "VM.Standard3.Flex", "VM.DenseIO.E4.Flex",
        "VM.DenseIO.E5.Flex", "VM.Optimized3.Flex")},
    **{shape: frozenset({"PARAVIRTUALIZED"}) for shape in CNIC_BARE_METAL_SHAPES},
    **{shape: frozenset({"PARAVIRTUALIZED", "E1000"}) for shape in EMULATED_STANDARD2_SIZES},
    "VM.Standard3.Flex": frozenset({"PARAVIRTUALIZED", "VFIO", "E1000"}),
}
ARM_SHAPES = {*ARM_STANDARD_PV, "VM.Standard.A4.Ax.Flex",
              "BM.Standard.A1.160", "BM.Standard.A4.48", "BM.Standard.A4.Ax.48"}
ARM_BARE_METAL_SHAPES = frozenset(ARM_SHAPES.intersection(BARE_METAL_NETWORK))
PV_ATTACHMENT_VERSION = "Storage.ParaVirtualization.AttachmentVersion"
X86_SHAPES = {*AMD_STANDARD_PV, *EMULATED_VM_SHAPES, "VM.Standard4.Ax.Flex",
              "VM.Standard.E6.Ax.Flex", "VM.DenseIO.E4.Flex", "VM.DenseIO.E5.Flex",
              "VM.DenseIO.E6.Ax.Flex", "VM.Optimized3.Flex", "BM.Standard3.64", "BM.Standard4.Ax.120",
              "BM.Standard.E4.128", "BM.Standard.E5.192", "BM.Standard.E6.256", "BM.Standard.E6.Ax.192"}


def shape_architecture(name):
    if name in ARM_SHAPES:
        return "aarch64"
    if name in X86_SHAPES:
        return "x86_64"
    return None


def cnic_network_error(names, network, boot, *launch_modes):
    """Check the image defaults that OCI resolves when registering a bare-metal CNIC shape."""
    names = set(names)
    cnic = names & CNIC_BARE_METAL_SHAPES
    if not cnic:
        return None
    targets = ", ".join(sorted(cnic))
    physical = sorted(name for name in names if BARE_METAL_NETWORK.get(name) == "vfio")
    if physical:
        return (f"{targets} requires PARAVIRTUALIZED networking. The Forge profile for {', '.join(physical)} "
                "uses VFIO. Export these bare-metal profiles separately.")
    if network != "PARAVIRTUALIZED":
        return (f"{targets} requires PARAVIRTUALIZED as the image network default for bare-metal CNIC. "
                "Select its destination profile and create a new export.")
    modes = ("CUSTOM", "PARAVIRTUALIZED") if boot == "PARAVIRTUALIZED" else ("CUSTOM",)
    if any(mode not in modes for mode in launch_modes):
        return (f"{targets} requires a launch mode that resolves to PARAVIRTUALIZED networking. "
                "Use CUSTOM for both the image capability and import launch mode with iSCSI boot.")
    return None


def attachment_version_error(names, allowed, global_schema=None):
    targets = ARM_BARE_METAL_SHAPES.intersection(names)
    if targets and not any(type(v) is int and v == 1 for v in allowed):
        reason = f"The ARM bare-metal profile for {', '.join(sorted(targets))} must allow version 1 in {PV_ATTACHMENT_VERSION}."
        if global_schema is not None and 1 not in normalize_schema(global_schema).get(PV_ATTACHMENT_VERSION, {}).get("values", []):
            return reason + " The supplied regional schema does not offer version 1. Choose a compatible destination or region."
        return reason + " Include version 1 and create a new export."
    return None


def saved_attachment_error(names, settings):
    """Validate the image descriptor independently of the native launch preference."""
    version = settings.get(PV_ATTACHMENT_VERSION, {}) if isinstance(settings, dict) else {}
    if isinstance(version, dict):
        allowed = version.get("values")
        default = version.get("defaultValue")
        if (version.get("descriptorType") == "enuminteger" and isinstance(allowed, list)
                and all(type(v) is int for v in allowed) and type(default) is int and default in allowed):
            return attachment_version_error(names, allowed)
    return f"The saved {PV_ATTACHMENT_VERSION} descriptor is missing or invalid. Create a new export."


def shape_config_error(names, config):
    names = set(names)
    defaults = {key: value.default_value for key, value in config.capabilities.items()}
    modes = {defaults.get("Compute.LaunchMode"), config.import_options.launch_mode}
    if names and ("EMULATED" in modes or defaults.get("Network.AttachmentType") == "E1000"
                  or defaults.get("Storage.BootVolumeType") in {"IDE", "SCSI"}):
        incompatible = sorted(names.difference(EMULATED_VM_SHAPES))
        if incompatible:
            return f"Forge has no emulated BIOS/IDE/E1000 VM profile for {', '.join(incompatible)}."
        if (modes != {"EMULATED"} or defaults.get("Compute.Firmware") != "BIOS"
                or defaults.get("Storage.BootVolumeType") != "IDE" or defaults.get("Network.AttachmentType") != "E1000"):
            return "Select EMULATED for the import and preferred launch mode, BIOS firmware, IDE boot and E1000 networking."
        os_error = emulation_os_error(config.import_options.operating_system)
        if os_error:
            return os_error
    network_error = cnic_network_error(names, defaults.get("Network.AttachmentType"), defaults.get("Storage.BootVolumeType"),
                                       defaults.get("Compute.LaunchMode"), config.import_options.launch_mode)
    version = config.capabilities.get(PV_ATTACHMENT_VERSION)
    return network_error or attachment_version_error(names, version.values if version else [], config.global_schema)


def descriptor(kind, default, values=None):
    result = {"descriptorType": kind, "defaultValue": default, "source": "IMAGE"}
    if values is not None:
        result["values"] = values
    return result


GLOBAL_SCHEMA = {
    "Compute.AMD_SecureEncryptedVirtualization": descriptor("boolean", False),
    "Compute.Firmware": descriptor("enumstring", "UEFI_64", ["BIOS", "UEFI_64"]),
    "Compute.SecureBoot": descriptor("boolean", False),
    "Compute.LaunchMode": descriptor("enumstring", "PARAVIRTUALIZED", ["NATIVE", "EMULATED", "PARAVIRTUALIZED", "CUSTOM", "ACCELERATEDPV"]),
    "Network.AttachmentType": descriptor("enumstring", "PARAVIRTUALIZED", ["E1000", "VFIO", "PARAVIRTUALIZED", "ACCELERATEDPV"]),
    "Network.IPv6Only": descriptor("boolean", False),
    "Storage.BootVolumeType": descriptor("enumstring", "PARAVIRTUALIZED", STORAGE_TYPES),
    "Storage.LocalDataVolumeType": descriptor("enumstring", "PARAVIRTUALIZED", STORAGE_TYPES),
    "Storage.RemoteDataVolumeType": descriptor("enumstring", "PARAVIRTUALIZED", STORAGE_TYPES),
    "Storage.ConsistentVolumeNaming": descriptor("boolean", True),
    "Storage.ParaVirtualization.EncryptionInTransit": descriptor("boolean", True),
    PV_ATTACHMENT_VERSION: descriptor("enuminteger", 2, [1, 2]),
    "Storage.Iscsi.MultipathDeviceSupported": descriptor("boolean", False),
}

# Labels and effects are separate from the API keys; no display label becomes an API key.
DETAILS = {
    "Compute.AMD_SecureEncryptedVirtualization": ("AMD confidential computing (SEV)", "Validate guest kernel SEV support. Requires a compatible AMD shape and OCI platform configuration."),
    "Compute.Firmware": ("Firmware", "Verify BIOS/UEFI boot support for every advertised firmware. Optional BIOS-to-UEFI migration must pass its prerequisites and final inspection; metadata alone cannot install a bootloader."),
    "Compute.SecureBoot": ("Secure Boot", "OCI does not support Secure Boot for custom images; this must remain disabled."),
    "Compute.LaunchMode": ("Launch mode", "Match the device model to the guest drivers. Use CUSTOM for mixed settings; import mode is a separate OCI operation."),
    "Network.AttachmentType": ("Primary network attachment", "Validate or prepare emulated, hardware-assisted, PV, or Accelerated PV networking. The reviewed E5 and E6 Ax VMs share VirtIO guest drivers; PV and Accelerated PV remain distinct OCI attachment values supported by different shapes. The image capabilities and destination region must allow the selected value."),
    "Network.IPv6Only": ("IPv6-only networking", "Configure IPv6-capable networking. OCI requires prior IPv6-only validation; VCN/subnet configuration remains external."),
    "Storage.BootVolumeType": ("Boot volume attachment", "Prepare boot storage drivers and initramfs, including early networking for iSCSI boot."),
    "Storage.LocalDataVolumeType": ("Local data volume attachment", "Include drivers for the selected local data volume attachment types."),
    "Storage.RemoteDataVolumeType": ("Remote data volume attachment", "Include drivers and initiator tools for the selected remote volume attachment types."),
    "Storage.ConsistentVolumeNaming": ("Consistent volume naming", "Require OCI device-naming support in the guest; an image capability does not install naming rules."),
    "Storage.ParaVirtualization.EncryptionInTransit": ("Paravirtualized encryption in transit", "OCI enables encryption for paravirtualized boot attachments. This does not encrypt the disk file and needs compatible platform/shape support."),
    PV_ATTACHMENT_VERSION: ("Paravirtualized attachment version", "Forge allows the versions in the regional schema. ARM bare-metal profiles use version 1 at launch."),
    "Storage.Iscsi.MultipathDeviceSupported": ("iSCSI multipath", "Prepare multipath tools/configuration for iSCSI attachments. OCI attachment settings and a cloud test are still needed."),
}


def normalize_schema(value: dict | None) -> dict:
    if value is None:
        return deepcopy(GLOBAL_SCHEMA)
    data = value.get("data", value)
    if not isinstance(data, dict):
        raise ValueError("OCI schema must be a JSON object")
    data = data.get("schemaData", data.get("schema-data", data))
    if not isinstance(data, dict) or not 1 <= len(data) <= 128:
        raise ValueError("OCI schema must contain 1–128 capability descriptors")
    result = {}
    for key, item in data.items():
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.]{0,159}", key) or not isinstance(item, dict):
            raise ValueError("Invalid OCI capability key or descriptor")
        kind = item.get("descriptorType", item.get("descriptor-type"))
        default = item.get("defaultValue", item.get("default-value"))
        choices = item.get("values")
        if kind == "boolean":
            if default in ("true", "false"):
                default = default == "true"
            if type(default) is not bool:
                raise ValueError(f"{key}: a boolean descriptor needs a boolean default")
            choices = None
        elif kind in {"enumstring", "enuminteger"}:
            expected = str if kind == "enumstring" else int
            if (not isinstance(choices, list) or not 1 <= len(choices) <= 64
                    or any(type(v) is not expected for v in choices) or type(default) is not expected
                    or default not in choices or len(set(choices)) != len(choices)):
                raise ValueError(f"{key}: enum values/default are invalid")
            if expected is str and any(len(v) > 256 for v in choices):
                raise ValueError(f"{key}: enum values are too long")
        else:
            raise ValueError(f"{key}: unsupported descriptor type {kind!r}")
        # A new version may add values, but cannot silently change a known key's type.
        if key in GLOBAL_SCHEMA and kind != GLOBAL_SCHEMA[key]["descriptorType"]:
            raise ValueError(f"{key}: unexpected descriptor type for a known capability")
        result[key] = descriptor(kind, default, choices)
    return result


def catalog(schema: dict | None = None) -> dict:
    rows = []
    for key, item in normalize_schema(schema).items():
        label, explanation = DETAILS.get(key, (key, "Additional tenancy capability. No automatic guest adaptation is implemented for this key; verify guest and platform requirements separately."))
        row = {"key": key, "label": label, "group": key.split(".")[0],
               "descriptor_type": item["descriptorType"], "default_value": item["defaultValue"],
               "values": item.get("values"), "description": explanation, "guest_action": explanation,
               "custom_image_supported": key != "Compute.SecureBoot", "guest_adapter_known": key in DETAILS}
        if key == PV_ATTACHMENT_VERSION:
            row["automatic_settings"] = {
                "default": attachment_version_defaults([], item).model_dump(),
                "arm_bare_metal": attachment_version_defaults(ARM_BARE_METAL_SHAPES, item).model_dump(),
                "arm_bare_metal_shapes": sorted(ARM_BARE_METAL_SHAPES),
            }
        rows.append(row)
    return {"capabilities": rows, "sources": SOURCES, "checked_on": CHECKED_ON,
            "schema_origin": "supplied" if schema is not None else "reference_snapshot"}


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)


Scalar = StrictBool | StrictInt | StrictStr


class CapabilitySetting(StrictModel):
    default_value: Scalar
    values: list[Scalar] | None = Field(default=None, max_length=64)


def attachment_version_defaults(names, regional=None):
    desc = GLOBAL_SCHEMA[PV_ATTACHMENT_VERSION] if regional is None else regional
    allowed = desc["values"]
    preferred = desc["defaultValue"]
    if not ARM_BARE_METAL_SHAPES.isdisjoint(names) and 1 in allowed:
        preferred = 1
    return CapabilitySetting(default_value=preferred, values=allowed)


class GuestPreparation(StrictModel):
    prepare: bool = True
    install_packages: bool = False
    configure_network: bool = True
    configure_cloud_init: bool = True
    configure_serial_console: bool = True
    acknowledge_ipv6_validation: bool = False


class ShapeLimits(StrictModel):
    min_ocpus: int | None = Field(default=None, ge=1)
    max_ocpus: int | None = Field(default=None, ge=1)
    min_memory_gbs: int | None = Field(default=None, ge=1)
    max_memory_gbs: int | None = Field(default=None, ge=1)

    @model_validator(mode="after")
    def bounds(self):
        for lower, upper in ((self.min_ocpus, self.max_ocpus), (self.min_memory_gbs, self.max_memory_gbs)):
            if lower is not None and upper is not None and lower > upper:
                raise ValueError("Minimum shape constraints cannot exceed maximum constraints")
        return self


class ShapeCompatibility(ShapeLimits):
    shape: str = Field(min_length=1, max_length=200, pattern=r"^[A-Za-z0-9_.-]+$")


class ImportOptions(StrictModel):
    compartment_id: str | None = Field(default=None, max_length=256)
    namespace: str | None = Field(default=None, max_length=256)
    bucket: str | None = Field(default=None, max_length=256)
    object_name: str | None = Field(default=None, max_length=1024)
    object_uri: str | None = Field(default=None, max_length=8192)
    display_name: str | None = Field(default=None, max_length=255)
    operating_system: str | None = Field(default=None, max_length=255)
    operating_system_version: str | None = Field(default=None, max_length=255)
    launch_mode: Literal["NATIVE", "EMULATED", "PARAVIRTUALIZED", "CUSTOM", "ACCELERATEDPV"] = "PARAVIRTUALIZED"
    freeform_tags: dict[str, str] = Field(default_factory=dict, max_length=100)
    defined_tags: dict[str, dict[str, Any]] = Field(default_factory=dict, max_length=100)
    shape_compatibility: list[ShapeCompatibility] = Field(default_factory=list, max_length=100)
    shape_compatibility_mode: Literal["auto", "manual"] = "auto"

    @model_validator(mode="after")
    def valid_location(self):
        try:
            json.dumps(self.defined_tags, allow_nan=False)
        except (ValueError, TypeError) as exc:
            raise ValueError("Defined tags must contain valid JSON values without NaN or infinity") from exc
        if self.object_uri:
            parsed = urlsplit(self.object_uri)
            if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
                raise ValueError("OCI import object URI must be HTTPS, without user info or fragment")
            if self.namespace or self.bucket or self.object_name:
                raise ValueError("Select either an object URI or namespace/bucket/object, not both")
        if len({s.shape for s in self.shape_compatibility}) != len(self.shape_compatibility):
            raise ValueError("Each compatible shape can be specified once")
        return self


class OciConfig(StrictModel):
    capabilities: dict[str, CapabilitySetting] = Field(default_factory=dict, max_length=128)
    guest: GuestPreparation = Field(default_factory=GuestPreparation)
    import_options: ImportOptions = Field(default_factory=ImportOptions)
    global_schema_version: str | None = Field(default=None, max_length=256)
    global_schema: dict | None = None
    image_caps_format_version: str | None = Field(default=None, max_length=36)

    @field_validator("image_caps_format_version")
    @classmethod
    def metadata_format_uuid(cls, value):
        if value is None:
            return None
        if not isinstance(value, str) or str(UUID(value)) != value.lower():
            raise ValueError("OCI metadata format must be a canonical UUID from an image_metadata.json reference")
        return value.lower()

    @model_validator(mode="after")
    def validate_capabilities(self):
        schema = normalize_schema(self.global_schema)
        unknown = self.capabilities.keys() - schema.keys()
        if unknown:
            raise ValueError("Unknown OCI capabilities (keys are case sensitive): " + ", ".join(sorted(unknown)))
        for key, desc in schema.items():
            kind = desc["descriptorType"]
            if key not in self.capabilities:
                default = desc["defaultValue"]
                if key == PV_ATTACHMENT_VERSION:
                    names = (row.shape for row in self.import_options.shape_compatibility)
                    self.capabilities[key] = attachment_version_defaults(names, desc)
                else:
                    self.capabilities[key] = CapabilitySetting(default_value=default, values=None if kind == "boolean" else [default])
            item = self.capabilities[key]
            expected = {"boolean": bool, "enumstring": str, "enuminteger": int}[kind]
            if type(item.default_value) is not expected:
                raise ValueError(f"{key}: wrong value type")
            if kind == "boolean":
                if item.values is not None:
                    raise ValueError(f"{key}: boolean capabilities do not have an allowed-values list")
            else:
                if item.values is None:
                    item.values = [item.default_value]
                if (not item.values or any(type(v) is not expected or v not in desc["values"] for v in item.values)
                        or item.default_value not in item.values or len(set(item.values)) != len(item.values)):
                    raise ValueError(f"{key}: preferred value must belong to the allowed subset of the global schema")
        if self.capabilities.get("Compute.SecureBoot", CapabilitySetting(default_value=False)).default_value:
            raise ValueError("OCI custom images do not support Secure Boot")
        return self


def capability_schema(config: OciConfig) -> dict:
    schema = normalize_schema(config.global_schema)
    return {key: descriptor(schema[key]["descriptorType"], setting.default_value, setting.values)
            for key, setting in config.capabilities.items()}


def launch_configuration_errors(config):
    values = {key: setting.default_value for key, setting in config.capabilities.items()}
    allowed = {key: setting.values or [setting.default_value] for key, setting in config.capabilities.items()}
    boot = values.get("Storage.BootVolumeType")
    network = values.get("Network.AttachmentType")
    mode = values.get("Compute.LaunchMode")
    errors = []
    if mode == "NATIVE" and (boot != "ISCSI" or network != "VFIO"):
        errors.append("NATIVE launch mode requires iSCSI boot and VFIO networking; select CUSTOM for a mixed configuration.")
    if mode == "PARAVIRTUALIZED" and (boot != "PARAVIRTUALIZED" or network != "PARAVIRTUALIZED"):
        errors.append("PARAVIRTUALIZED launch mode requires paravirtualized boot and networking; use CUSTOM for mixed attachments.")
    if mode == "EMULATED" and (boot not in {"SCSI", "IDE"} or network != "E1000"):
        errors.append("EMULATED launch mode requires emulated storage (SCSI/IDE) and E1000 networking; use CUSTOM for mixed attachments.")
    if mode == "ACCELERATEDPV" and network != "ACCELERATEDPV":
        errors.append("ACCELERATEDPV launch mode requires ACCELERATEDPV networking.")
    for advertised in allowed.get("Compute.LaunchMode", []):
        required = {"NATIVE": ({"ISCSI"}, "VFIO"), "PARAVIRTUALIZED": ({"PARAVIRTUALIZED"}, "PARAVIRTUALIZED"),
                    "EMULATED": ({"SCSI", "IDE"}, "E1000")}.get(advertised)
        if required and (not required[0].intersection(allowed.get("Storage.BootVolumeType", []))
                         or required[1] not in allowed.get("Network.AttachmentType", [])):
            errors.append(f"Allowed launch mode {advertised} needs matching allowed boot and network attachment types, not just a preferred value.")
        if advertised == "ACCELERATEDPV" and "ACCELERATEDPV" not in allowed.get("Network.AttachmentType", []):
            errors.append("Allowed launch mode ACCELERATEDPV needs ACCELERATEDPV in the allowed network attachment types.")
    if values.get("Network.IPv6Only") and any("ISCSI" in allowed.get(key, []) for key in
                                              ("Storage.BootVolumeType", "Storage.RemoteDataVolumeType")):
        errors.append("OCI IPv6-only launches do not support iSCSI boot or remote data-volume attachments.")
    if values.get("Storage.Iscsi.MultipathDeviceSupported") and not any("ISCSI" in allowed.get(key, []) for key in
            ("Storage.BootVolumeType", "Storage.LocalDataVolumeType", "Storage.RemoteDataVolumeType")):
        errors.append("iSCSI multipath support requires at least one allowed iSCSI volume attachment.")
    return errors


def compatibility_plan(inspection: dict, config: OciConfig, allow_network=False, boot_migration: dict | None = None,
                       platform_migration: dict | None = None, *, project_platform=True, mount_policy="auto") -> dict:
    from .oci_guest import plan_guest

    migration_plan = None
    platform_plan = None
    platform_nic_driver = None
    evidence = inspection
    preserve_platform = bool(platform_migration and platform_migration.get("enabled")
                             and platform_migration.get("strategy", "reconfigure") == "preserve")
    mlx5_shape = any(shape.shape in BM_MLX5_SHAPES for shape in config.import_options.shape_compatibility)
    installing_kernel = bool(platform_migration and platform_migration.get("enabled") and platform_migration.get("kernel_profile"))
    if platform_migration and platform_migration.get("enabled"):
        from copy import deepcopy
        from .platform import plan_platform
        platform_plan = plan_platform(inspection, platform_migration, allow_network, config.model_dump(),
                                      target_provider="oci", boot_migration=boot_migration, mount_policy=mount_policy)
        if platform_migration.get("network_attachment") == "vfio":
            platform_nic_driver = platform_migration.get("nic_driver")
        if platform_plan["ready"] and not preserve_platform and not installing_kernel:
            # This is explicitly planned evidence. The engine applies migration
            # first, then repeats OCI preparation against the actual working disk.
            evidence = deepcopy(inspection)
            planned_guest = evidence.setdefault("oci_evidence", {})
            if project_platform and platform_migration.get("boot_attachment") == "iscsi":
                planned_guest["iscsi_boot_configured"] = True
                if platform_plan.get("dracut_network_module") == "network-manager":
                    planned_platform = evidence.setdefault("platform", {})
                    planned_platform.setdefault("tools", {})["NetworkManager"] = True
                    planned_platform["nm_initrd_generator"] = True  # Planned installation; final inspection supplies its actual path.
                    for kernel in planned_platform.get("kernels", {}).values():
                        kernel["initrd_iscsi_userspace"] = True
                        kernel.setdefault("portability", {})["firmware_network"] = {
                            "version": 1, "ready": True, "backend": "network-manager", "projected": True, "errors": []}
                    if platform_migration.get("configure_network", True):
                        planned_guest["iscsi_network_handover"] = True
                        planned_platform["iscsi_network_handover"] = True
            if project_platform and platform_migration.get("configure_network", True):
                planned_guest["network_ready"] = True
                if platform_migration.get("boot_attachment") == "ide" and evidence.get("platform", {}).get("emulated_ide"):
                    evidence["platform"]["emulated_ide"]["network_ready"] = True
            if project_platform and platform_migration.get("configure_serial_console", True):
                planned_guest["serial_console_ready"] = True
            if platform_migration.get("network_attachment") == "vfio":
                platform_nic_driver = platform_migration.get("nic_driver")
            for version, kernel in (planned_guest.get("kernels", {}).items() if project_platform else ()):
                physical = inspection.get("platform", {}).get("kernels", {}).get(version, {})
                for key in ("modules", "builtin"):
                    kernel[key] = sorted(set(kernel.get(key, [])) | set(physical.get(key, [])))
                kernel["initrd_modules"] = sorted(set(kernel.get("initrd_modules") or []) | set(platform_plan.get("required_modules", [])))
                if (platform_migration.get("boot_attachment") == "iscsi"
                        and platform_plan.get("dracut_network_module") == "network-manager"):
                    kernel.setdefault("portability", {})["firmware_network"] = {
                        "version": 1, "ready": True, "backend": "network-manager", "projected": True, "errors": []}
    # A known hardware target must not pass based on an unrelated installed VF
    # driver. The reviewed E4 and E5 hardware uses ConnectX physical functions.
    if mlx5_shape:
        platform_nic_driver = "mlx5_core"
    pending = ()
    if boot_migration and boot_migration.get("enabled"):
        from .uefi import plan_migration
        migration_plan = plan_migration(inspection, boot_migration, allow_network)
        if migration_plan["ready_to_migrate"] and migration_plan.get("layout", {}).get("action") != "already_uefi":
            pending = ("UEFI_64",)
    if installing_kernel and platform_migration["kernel_profile"] == "el5_uek6_bm":
        from .native_el5 import native_guest_plan
        plan = native_guest_plan(inspection, config.model_dump(), platform_migration,
                                 project=project_platform and platform_plan["ready"])
    elif installing_kernel:
        from .kernel_profile import oci_guest_plan
        plan = oci_guest_plan(inspection, config.model_dump(), platform_migration,
                              project=project_platform and platform_plan["ready"])
    else:
        plan = plan_guest(evidence, config.model_dump(), allow_network=allow_network, planned_firmware=pending,
                          platform_nic_driver=platform_nic_driver)
    for field in ("changes", "blockers", "warnings"):
        plan.setdefault(field, [])
        if migration_plan:
            plan[field] = list(migration_plan.get(field, [])) + plan[field]
        if platform_plan:
            plan[field] = list(platform_plan.get("actions" if field == "changes" else field, [])) + plan[field]
    if platform_plan:
        plan["platform_migration"] = platform_plan
        if preserve_platform:
            plan["warnings"].append("Hardware preservation uses existing inspected evidence; no missing drivers, networking or firmware are projected as prepared. Explicit edits elsewhere are checked again before export.")
            if config.guest.prepare:
                plan["blockers"].append("Preserve and validate requires OCI guest preparation disabled; use Validate only or select Reconfigure.")
        else:
            plan["warnings"].append("Machine migration changes are planned. OCI preparation is checked again after those changes are applied to the working disk.")
    if migration_plan:
        plan["boot_migration"] = migration_plan
        if pending:
            plan["warnings"].append("UEFI support is planned, not yet present. The build must install and verify it before OCI preparation and export.")
    values = {k: v.default_value for k, v in config.capabilities.items()}
    allowed = {k: v.values or [v.default_value] for k, v in config.capabilities.items()}
    boot = values.get("Storage.BootVolumeType")
    network = values.get("Network.AttachmentType")
    mode = values.get("Compute.LaunchMode")
    plan["blockers"].extend(launch_configuration_errors(config))
    accelerated = "ACCELERATEDPV" in allowed.get("Network.AttachmentType", []) or "ACCELERATEDPV" in allowed.get("Compute.LaunchMode", [])
    if accelerated:
        if config.global_schema is None:
            plan["warnings"].append("ACCELERATEDPV is a current OCI launch API value. Load the destination region's global schema to verify it is accepted before applying image capabilities; a schema version name alone does not verify its values.")
        plan["warnings"].append("AcceleratedPV requires a compatible image and Acceleron shape. The reviewed E6 Ax guest uses virtio_net and virtio_pci; offline driver checks do not prove SmartNIC offload or a successful OCI launch.")
    if values.get("Network.IPv6Only") and not config.guest.acknowledge_ipv6_validation:
        plan["blockers"].append("IPv6-only capability requires confirmation that this guest has been validated for an OCI IPv6-only launch.")
    if values.get("Storage.ParaVirtualization.EncryptionInTransit") and boot != "PARAVIRTUALIZED":
        plan["warnings"].append("Encryption-in-transit capability applies only when the boot volume uses paravirtualized attachment.")
    if not config.global_schema_version:
        plan["warnings"].append("Select the target tenancy's global capability schema version before applying the exported OCI configuration.")
    if config.import_options.launch_mode != mode:
        plan["warnings"].append("Import launch mode differs from the preferred image capability. Apply the capability schema after import and verify OCI's resulting launch settings.")
    shape_resolution = resolve_shape_compatibility(inspection, config, platform_migration, planned_uefi=bool(pending),
                                                   project_platform=project_platform)
    plan["shape_compatibility_resolution"] = shape_resolution
    plan["warnings"].extend(shape_resolution["warnings"])
    plan["blockers"].extend(reason for reason in dict.fromkeys(item["reason"] for item in shape_resolution["excluded_explicit"])
                            if reason not in plan["blockers"])
    shape_error = shape_config_error((row.shape for row in config.import_options.shape_compatibility), config)
    if shape_error and shape_error not in plan["blockers"]:
        plan["blockers"].append(shape_error)
    if shape_resolution["effective_shapes"]:
        plan["warnings"].append("Shape compatibility entries only advertise support. Verify the selected shapes' architecture, boot modes, memory/OCPU limits and confidential-computing support in the destination region.")
    for key in config.capabilities.keys() - GLOBAL_SCHEMA.keys():
        plan["warnings"].append(f"{key}: supplied tenancy capability will be exported, but no guest adaptation or readiness check exists for this additional key.")
    plan["warnings"].append("Hardware, shape support, subnet setup and successful cloud boot are verified in OCI, not by offline image inspection.")
    plan["coverage"] = [{"key": key, "selected": setting.model_dump(),
                         "effect": DETAILS.get(key, (key, "Metadata only; requires manual guest validation"))[1]}
                        for key, setting in config.capabilities.items()]
    plan["schema_data"] = capability_schema(config)
    plan["sources"] = SOURCES
    plan["ready_to_build"] = not plan["blockers"]
    return plan


ARCHIVE_IMPORT_HELP = (
    "For a .oci archive, set the uploaded archive's object name or URI in image-import.json and run:\n"
    "   python3 apply-oci.py --import-archive\n"
    "This imports the archive, applies the selected public shapes, and verifies their registration.\n"
)


EXACT_SHAPES_HELP = (
    "To keep only the selected shapes on the imported image, run:\n"
    "   python3 apply-oci.py --image-id IMAGE_OCID --exact-shapes\n"
    "This verifies the selected entries, removes other OCI shape associations and reads back the final list.\n"
)


def _shape_manifest(entries, architecture):
    return {"version": 1, "entries": entries, "architecture": normalize_arch(architecture),
            "shapeArchitectures": {entry["shapeName"]: shape_architecture(entry["shapeName"]) for entry in entries}}


def bundle_shape_blocker(artifact, *, verify_file=False):
    """Check saved exports before offering their original CLI import settings."""
    raw = (artifact.get("recipe") or {}).get("oci") or {}
    resolution = artifact.get("shape_compatibility_resolution") or {}
    rows = resolution.get("effective_shapes") or raw.get("import_options", {}).get("shape_compatibility", [])
    names = [row.get("shape") for row in rows if isinstance(row, dict) and isinstance(row.get("shape"), str)]
    if CNIC_BARE_METAL_SHAPES.isdisjoint(names) and ARM_BARE_METAL_SHAPES.isdisjoint(names):
        return None
    try:
        error = shape_config_error(names, OciConfig.model_validate(raw))
        if error or ARM_BARE_METAL_SHAPES.isdisjoint(names):
            return error
        # Old recipes may omit this key even though the immutable ZIP used the
        # old [2] default. Check its stored CLI inputs before advertising it.
        if verify_file or PV_ATTACHMENT_VERSION not in raw.get("capabilities", {}):
            with zipfile.ZipFile(artifact["oci_bundle_path"]) as saved:
                for filename in ("schema-data.json", "image-capability-schema.json"):
                    entry = saved.getinfo(filename)
                    if entry.file_size > 1024 * 1024:
                        raise ValueError("Oversized OCI capability schema")
                    settings = json.loads(saved.read(entry))
                    if filename == "image-capability-schema.json":
                        settings = settings["schemaData"]
                    if error := saved_attachment_error(names, settings):
                        return error
    except (OSError, ValueError, TypeError, KeyError, zipfile.BadZipFile, RecursionError):
        return "The saved bare-metal launch settings could not be verified. Create a new export."
    return None


def bundle_files(config: OciConfig, artifact: dict) -> dict[str, str]:
    """Generate CLI inputs without executing an OCI command or modifying the disk."""
    options = config.import_options
    comp = options.compartment_id or "REPLACE_COMPARTMENT_OCID"
    version = config.global_schema_version or "REPLACE_GLOBAL_SCHEMA_VERSION"
    image_id = "REPLACE_IMPORTED_IMAGE_OCID"
    imports = {"compartmentId": comp, "launchMode": options.launch_mode,
               "displayName": options.display_name or "Cloud Image Forge image",
               "freeformTags": options.freeform_tags, "definedTags": options.defined_tags}
    # The public CLI/SDK only accept QCOW2/VMDK here. For an OCI archive,
    # sourceImageType is omitted so the service reads its packaged metadata.
    if artifact.get("format") != "oci":
        imports["sourceImageType"] = "QCOW2"
    if options.operating_system:
        imports["operatingSystem"] = options.operating_system
    if options.operating_system_version:
        imports["operatingSystemVersion"] = options.operating_system_version
    method = "from-object-uri" if options.object_uri else "from-object"
    if options.object_uri:
        imports["uri"] = options.object_uri
    else:
        imports.update(namespace=options.namespace or "REPLACE_NAMESPACE", bucketName=options.bucket or "REPLACE_BUCKET",
                       name=options.object_name or artifact.get("name", "image.oci" if artifact.get("format") == "oci" else "image.qcow2"))
    schema = {"compartmentId": comp, "imageId": image_id, "globalImageCapabilitySchemaVersionName": version,
              "schemaData": capability_schema(config), "displayName": ((options.display_name or "Cloud Image Forge") + " capabilities")[:255],
              "definedTags": options.defined_tags, "freeformTags": options.freeform_tags}
    values = {key: value.default_value for key, value in config.capabilities.items()}
    launch_map = {"Compute.Firmware": "firmware", "Storage.BootVolumeType": "bootVolumeType",
                  "Network.AttachmentType": "networkType", "Storage.RemoteDataVolumeType": "remoteDataVolumeType",
                  "Storage.ConsistentVolumeNaming": "isConsistentVolumeNamingEnabled",
                  "Storage.ParaVirtualization.EncryptionInTransit": "isEncryptionInTransitEnabled"}
    launch = {api: values[key] for key, api in launch_map.items() if key in values}
    instance_fragment = {"launchOptions": launch}
    if "Storage.ParaVirtualization.EncryptionInTransit" in values:
        instance_fragment["isPvEncryptionInTransitEnabled"] = values["Storage.ParaVirtualization.EncryptionInTransit"]
    files = {"image-import.json": imports, "image-capability-schema.json": schema,
             "schema-data.json": capability_schema(config), "instance-launch-options.json": launch,
             "instance-launch-fragment.json": instance_fragment,
             "forge-oci-profile.json": config.model_dump(),
             "artifact.json": {k: artifact[k] for k in ("name", "sha256", "virtual_size", "format", "architecture") if k in artifact}}
    from .oci_archive import shape_entries
    entries = shape_entries(config, artifact.get("shape_compatibility_resolution"))
    shape_error = shape_config_error((entry["shapeName"] for entry in entries), config)
    if shape_error:
        raise ValueError(shape_error)
    files["shape-compatibility.json"] = _shape_manifest(entries, artifact.get("architecture"))
    if artifact.get("shape_compatibility_resolution"):
        files["shape-resolution.json"] = artifact["shape_compatibility_resolution"]
    shape_commands = []
    for i, shape in enumerate(entries, 1):
        entry = {"imageId": image_id, **{key: value for key, value in shape.items() if value is not None}}
        name = f"shape-{i:03}.json"
        files[name] = entry
        shape_commands.append(f"oci compute image-shape-compatibility-entry add --from-json file://{name}")
    rendered = {name: json.dumps(value, indent=2, ensure_ascii=False, allow_nan=False) + "\n" for name, value in files.items()}
    rendered["apply-oci.py"] = Path(__file__).with_name("oci_apply.py").read_text(encoding="utf-8")
    rendered["README.txt"] = (
        "OCI configuration for a Cloud Image Forge artifact\n\n"
        "This ZIP contains configuration only. It is NOT an OCI .oci image archive.\n"
        f"Upload the {'OCI image archive (.oci)' if artifact.get('format') == 'oci' else 'standalone QCOW2 disk'} to OCI Object Storage. This configuration ZIP is separate; generic S3 upload does not register an OCI image.\n"
        "No cloud command has been run. Review every file and replace all REPLACE_* values before using it.\n"
        "Presigned object URIs, if supplied, are included in image-import.json and the profile; keep this ZIP private.\n\n"
        "Import and apply every compatible shape in one command (Python 3 + configured OCI CLI on Linux/macOS):\n"
        "   python3 apply-oci.py --import-image\n"
        "For an image already imported, including through the Console:\n"
        "   python3 apply-oci.py --image-id IMAGE_OCID\n"
        "Optional --profile NAME and --region REGION select the destination OCI context.\n"
        "Use an OCI CLI version that supports the selected launch mode; older releases may reject ACCELERATEDPV.\n"
        "The command waits for AVAILABLE, applies all shape-compatibility.json names/limits, and verifies the complete requested list.\n"
        "By default, other shapes and existing unspecified bounds are preserved.\n"
        + ARCHIVE_IMPORT_HELP + EXACT_SHAPES_HELP +
        "Rerun the same command after a partial failure: saved state prevents a second import and matching shapes are skipped.\n"
        "If an import response was lost, find the created image in OCI and resume with --image-id; no blind import retry occurs.\n"
        "Keep .forge-oci-apply-state.json with this extracted bundle. Use a separate extraction for another import/profile.\n"
        "The script applies shape entries only; review/apply any additional capability schema below.\n\n"
        "OCI archives omit sourceImageType in the import request; the public CLI accepts only QCOW2/VMDK values for standalone images.\n\n"
        "1. Obtain the target region/tenancy schema (do not guess its version):\n"
        "   oci compute global-image-capability-schema list --all\n"
        "   oci compute global-image-capability-schema-version get --global-image-capability-schema-id SCHEMA_OCID --global-image-capability-schema-version-name VERSION\n"
        "   Compare schema-data.json with the returned schema. The reference catalog combines documentation and API values, not a region's live schema.\n"
        "   ACCELERATEDPV must be accepted by that schema and supported by both the image and the destination Acceleron shape.\n"
        "2. Check the artifact SHA-256, upload it, then import:\n"
        f"   oci compute image import {method} --from-json file://image-import.json\n"
        "   Or use apply-oci.py above to import and apply all shapes automatically.\n"
        "   Wait for image lifecycle state AVAILABLE; substitute its OCID in schema/shape JSON files when using manual commands.\n"
        "3. Create the image capability schema (do not create a second one if one already exists):\n"
        "   oci compute image-capability-schema create --from-json file://image-capability-schema.json\n"
        "   For an existing schema, use its ID and update --schema-data file://schema-data.json.\n"
        "4. Add any selected shape compatibility entries:\n   " + "\n   ".join(shape_commands or ["No shape entries selected."]) + "\n"
        "5. Inspect the imported image and capability schema before launching:\n"
        "   oci compute image get --image-id IMAGE_OCID\n"
        "   instance-launch-options.json is an optional --launch-options fragment for instance launch, not an image-update payload.\n"
        "   It contains the preferred defaults. For an image spanning shapes with different networking support,\n"
        "   override networkType with a destination-supported value allowed by the image and verify its launch capabilities.\n"
        "   PV and Accelerated PV may share VirtIO guest drivers; selecting a different OCI network value does not imply a driver swap.\n"
        "   instance-launch-fragment.json also includes top-level isPvEncryptionInTransitEnabled; merge it\n"
        "   into a complete instance launch request to configure boot/block encryption. It is not a complete launch request.\n"
        "   Launch mode comes from the image import/capability configuration; it is not a LaunchInstanceDetails field.\n"
        "   Local-volume type, attachment version, IPv6-only, multipath and SEV are carried in schema-data.json.\n"
        "   Configure the VCN/subnet, compatible shape, and confidential-computing platform options separately.\n"
        "   AMD SEV requires a supported platformConfig type with isMemoryEncryptionEnabled=true at instance launch.\n"
        "   Custom images do not support Secure Boot. Test a launch and all advertised attachment/firmware combinations.\n\n"
        "The CLI capability-schema key is globalImageCapabilitySchemaVersionName. For the REST API the key is\n"
        "computeGlobalImageCapabilitySchemaVersionName. Do not use this CLI input unchanged as a REST request.\n\n"
        "References:\n" + "\n".join(source["url"] for source in SOURCES) + "\n"
    )
    return rendered


def write_bundle(path: Path, config: OciConfig, artifact: dict):
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, content in bundle_files(config, artifact).items():
            archive.writestr(name, content)


def download_bundle(path: Path, filename: str | None = None, *, architecture=None) -> bytes:
    """Preserve the build-time configuration, updating the helper and any renamed disk."""
    output = io.BytesIO()
    with zipfile.ZipFile(path) as original, zipfile.ZipFile(output, "w") as updated:
        options = json.loads(original.read("forge-oci-profile.json")).get("import_options", {}) if filename else {}
        rename_import = filename and not (options.get("object_name") or options.get("object_uri"))
        has_manifest = "shape-compatibility.json" in original.namelist()
        for entry in original.infolist():
            data = original.read(entry)
            if (filename and entry.filename == "artifact.json") or (rename_import and entry.filename == "image-import.json"):
                metadata = json.loads(data)
                metadata["name"] = filename
                data = (json.dumps(metadata, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
            elif entry.filename == "shape-compatibility.json":
                manifest = json.loads(data)
                if manifest.get("version") == 1:
                    manifest.update(_shape_manifest(manifest["entries"], architecture or manifest.get("architecture")))
                    data = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode()
            elif has_manifest and entry.filename == "apply-oci.py":
                data = Path(__file__).with_name("oci_apply.py").read_bytes()
            elif has_manifest and entry.filename == "README.txt":
                if b"--import-archive" not in data:
                    data += b"\n" + ARCHIVE_IMPORT_HELP.encode()
                if b"--exact-shapes" not in data:
                    data += b"\n" + EXACT_SHAPES_HELP.encode()
            updated.writestr(entry, data)
    return output.getvalue()
