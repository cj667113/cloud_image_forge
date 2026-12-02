from copy import deepcopy
import json

import pytest

from forge.destinations import destination_catalog, resolve_destination


def image(arch="aarch64"):
    return {"os": {"arch": arch}, "boot": {"recommended_firmware": "UEFI_64", "supported_firmware": ["UEFI_64"]}}


def test_catalog_has_exact_architecture_shapes_without_invented_nics():
    profiles = {item["id"]: item for item in destination_catalog()["profiles"]}
    assert all(p["label"] == ", ".join(p["shapes"]) for p in profiles.values() if p["shapes"])
    assert profiles["oci:BM.Standard.A1.160"]["architecture"] == "aarch64"
    assert not profiles["oci:BM.Standard.A4.Ax.48"]["requires_nic_driver"]
    assert profiles["oci:VM.Standard.E6.Ax.Flex"]["architecture"] == "x86_64"
    native_el5 = profiles["oci:el5-uek6-bm-e5"]
    assert native_el5["nic_driver"] == "mlx5_core" and native_el5["kernel_profile"] == "el5_uek6_bm"
    assert all(item["nic_driver"] in {None, "auto"} for item in profiles.values() if item is not native_el5)
    profiles["oci:VM.Standard.A1.Flex"]["sources"].clear()
    assert destination_catalog()["sources"]


@pytest.mark.parametrize("group_id,arch,shapes", [
    ("oci:arm-standard-pv", "aarch64", ["VM.Standard.A1.Flex", "VM.Standard.A2.Flex", "VM.Standard.A4.Flex"]),
    ("oci:amd-standard-pv", "x86_64", ["VM.Standard.E4.Flex", "VM.Standard.E5.Flex", "VM.Standard.E6.Flex"]),
])
def test_group_shares_preparation_and_exports_each_named_shape(group_id, arch, shapes):
    from forge.oci import OciConfig, bundle_files

    profiles = {item["id"]: item for item in destination_catalog()["profiles"]}
    group = profiles[group_id]
    assert group["shapes"] == shapes
    assert group["label"] == ", ".join(shapes)
    listed = [p for p in profiles.values() if p["architecture"] == arch and "group_id" not in p and not p.get("kernel_profile")]
    assert [p["id"] for p in listed if set(shapes).intersection(p["shapes"])] == [group_id]
    assert all(p in listed for p in profiles.values() if p["architecture"] == arch and
               (p["network_attachment"] == "accelerated" or (not p["shapes"] and not p.get("group_id"))))

    source = image(arch)
    grouped = resolve_destination(source, {"profile_id": group_id, "target_shape": shapes[1]})
    assert grouped["ready"]
    for name in shapes:
        exact = resolve_destination(source, {"profile_id": "oci:" + name})
        assert exact["profile"]["group_id"] == group_id
        assert exact["oci_defaults"]["import_options"]["shape_compatibility"] == [{"shape": name}]
        assert grouped["platform_migration"] == exact["platform_migration"]
        assert grouped["oci_defaults"]["capabilities"] == exact["oci_defaults"]["capabilities"]
        assert grouped["oci_defaults"]["guest"] == exact["oci_defaults"]["guest"]
        assert grouped["required_packages"] == exact["required_packages"]
    config = OciConfig.model_validate(grouped["oci_defaults"])
    assert config.import_options.shape_compatibility_mode == "manual"
    resolution = grouped["shape_compatibility_resolution"]
    assert resolution["effective_shapes"] == [{"shape": name} for name in shapes]
    files = bundle_files(config, {"format": "oci", "shape_compatibility_resolution": resolution})
    assert [r["shapeName"] for r in json.loads(files["shape-compatibility.json"])["entries"]] == shapes

    wrong_arch = "aarch64" if arch == "x86_64" else "x86_64"
    assert not resolve_destination(image(wrong_arch), {"profile_id": group_id})["ready"]


@pytest.mark.parametrize("arch,network,count", [
    ("aarch64", "vfio", 2), ("aarch64", "paravirtualized", 1),
    ("x86_64", "vfio", 4), ("x86_64", "paravirtualized", 2),
])
def test_bare_metal_picker_groups_equal_overrides_and_keeps_saved_single_shape(arch, network, count):
    profiles = destination_catalog()["profiles"]
    members = [p for p in profiles if p["architecture"] == arch and p["target"] == "bare_metal" and p["shape"]
               and p["network_attachment"] == network]
    assert len(members) == count
    group, = [p for p in profiles if p["id"] == members[0].get("group_id", members[0]["id"])]
    source = image(arch)
    grouped = resolve_destination(source, {"profile_id": group["id"], "nic_driver": "mlx5_core"})
    assert grouped["ready"] and group["shapes"] == [p["shape"] for p in members]
    if count > 1:
        assert grouped["oci_defaults"]["import_options"]["shape_compatibility_mode"] == "manual"
    assert grouped["shape_compatibility_resolution"]["effective_shapes"] == [{"shape": name} for name in group["shapes"]]
    for p in members:
        assert p.get("group_id", p["id"]) == group["id"]
        saved = resolve_destination(source, {"profile_id": p["id"], "nic_driver": "mlx5_core"})
        assert saved["oci_defaults"]["capabilities"] == grouped["oci_defaults"]["capabilities"]
        assert saved["platform_migration"] == grouped["platform_migration"]
        assert saved["shape_compatibility_resolution"]["effective_shapes"] == [{"shape": p["shape"]}]


@pytest.mark.parametrize("arch,shape", [("aarch64", "BM.Standard.A4.Ax.48"), ("x86_64", "BM.Standard.E6.Ax.192"),
                                       ("x86_64", "BM.Standard4.Ax.120")])
def test_cnic_profile_needs_no_physical_driver_and_exports_custom_pv_networking(arch, shape):
    from forge.oci import OciConfig, bundle_files

    result = resolve_destination(image(arch), {"profile_id": "oci:" + shape})
    assert result["ready"] and result["platform_migration"]["nic_driver"] is None
    assert result["platform_migration"]["network_attachment"] == "paravirtualized"
    config = OciConfig.model_validate(result["oci_defaults"])
    files = bundle_files(config, {"format": "oci"})
    assert json.loads(files["image-import.json"])["launchMode"] == "CUSTOM"
    launch = json.loads(files["instance-launch-options.json"])
    assert (launch["firmware"], launch["bootVolumeType"], launch["networkType"]) == ("UEFI_64", "ISCSI", "PARAVIRTUALIZED")
    assert json.loads(files["schema-data.json"])["Network.AttachmentType"]["values"] == ["PARAVIRTUALIZED"]
    assert [row["shapeName"] for row in json.loads(files["shape-compatibility.json"])["entries"]] == [shape]


@pytest.mark.parametrize("arch", ["aarch64", "x86_64"])
@pytest.mark.parametrize("target", ["vm", "bare_metal"])
def test_generic_alias_shares_hardware_but_preserves_its_export_semantics(arch, target):
    profiles = {p["id"]: p for p in destination_catalog()["profiles"]}
    generic = profiles[f"generic:{arch}:{target}"]
    row = profiles[generic["group_id"]]
    assert row["shapes"] and row["architecture"] == arch and row["target"] == target
    variants = [row["id"], generic["id"]]
    if target == "vm":
        general = profiles[f"oci:{arch}:vm"]
        assert general["group_id"] == row["id"]
        variants.append(general["id"])
    assert row["variants"] == variants
    options = {"nic_driver": "mlx5_core"} if target == "bare_metal" else {}
    plans = [resolve_destination(image(arch), {"profile_id": key, "strategy": "reconfigure", **options}) for key in variants]
    assert all(p["platform_migration"] == plans[0]["platform_migration"] for p in plans)
    assert plans[1]["oci_defaults"] is None
    assert plans[0]["oci_defaults"]["import_options"]["shape_compatibility"] == [{"shape": name} for name in row["shapes"]]
    if target == "vm":
        assert plans[2]["oci_defaults"]["import_options"]["shape_compatibility"] == []


def test_group_splits_when_a_member_requires_different_network_preparation(monkeypatch):
    from forge import destinations

    monkeypatch.setattr(destinations, "ACCELERATED_VM_SHAPES", destinations.ACCELERATED_VM_SHAPES | {"VM.Standard.A2.Flex"})
    profiles = {p["id"]: p for p in destination_catalog()["profiles"]}
    assert "oci:arm-standard-pv" not in profiles
    for generation in ("A1", "A2", "A4"):
        assert "group_id" not in profiles[f"oci:VM.Standard.{generation}.Flex"]
    assert profiles["oci:VM.Standard.A2.Flex"]["network_attachment"] == "accelerated"


@pytest.mark.parametrize("shape,network,launch", [
    ("VM.Standard.A1.Flex", "paravirtualized", "PARAVIRTUALIZED"),
    ("VM.Standard.A4.Ax.Flex", "accelerated", "ACCELERATEDPV"),
])
def test_vm_defaults_are_derived_without_source_inference_or_input_mutation(shape, network, launch):
    source = image()
    original = deepcopy(source)
    result = resolve_destination(source, {"profile_id": "oci:" + shape})
    assert result["ready"] and result["platform_migration"]["source"] == "unknown"
    assert result["platform_migration"]["network_attachment"] == network
    assert result["oci_defaults"]["capabilities"]["Compute.LaunchMode"]["default_value"] == launch
    assert result["oci_defaults"]["import_options"]["shape_compatibility"] == [{"shape": shape}]
    assert not result["boot_tested"] and source == original


def test_bare_metal_missing_nic_keeps_intended_controls_with_blocker():
    result = resolve_destination(image(), {"profile_id": "oci:BM.Standard.A1.160", "nic_driver": None})
    assert not result["ready"]
    assert result["platform_migration"]["target"] == "bare_metal"
    assert result["platform_migration"]["nic_driver"] is None
    assert any("NIC" in error for error in result["blockers"])
    assert any("BYOI" in warning for warning in result["warnings"])
    result = resolve_destination(image(), {"profile_id": "oci:BM.Standard.A1.160", "nic_driver": "mlx5_core"})
    assert result["ready"] and result["profile"]["provider_supported"] is False
    assert result["oci_defaults"]["capabilities"]["Storage.BootVolumeType"]["values"] == ["ISCSI"]


def test_bare_metal_defaults_to_all_common_verified_nic_drivers():
    source = image()
    source["platform"] = {"kernels": {"first": {"modules": ["ixgbe", "mlx5_core", "bnxt_en"]},
                                      "second": {"modules": ["ixgbe"], "builtin": ["mlx5_core"]}}}
    result = resolve_destination(source, {"profile_id": "oci:BM.Standard.A1.160"})
    assert result["ready"]
    assert result["platform_migration"]["nic_driver"] == "auto"
    assert result["nic_drivers"] == ["ixgbe", "mlx5_core"]
    assert any("destination NIC remains unverified" in item for item in result["warnings"])
    from forge.models import DestinationSelection
    request = DestinationSelection(profile_id="oci:BM.Standard.A1.160")
    assert resolve_destination(source, request)["platform_migration"]["nic_driver"] == "auto"
    assert not resolve_destination(source, request.model_copy(update={"nic_driver": None}))["ready"]
    source["platform"]["kernels"]["second"] = {"modules": []}
    assert not resolve_destination(source, {"profile_id": "oci:BM.Standard.A1.160"})["ready"]


def test_architecture_mismatch_and_unknown_shape_fail_without_guesses():
    result = resolve_destination(image(), {"profile_id": "oci:VM.Standard.E6.Ax.Flex"})
    assert not result["ready"] and any("architecture conversion" in item for item in result["blockers"])
    result = resolve_destination(image(), {"profile_id": "oci:BM.Standard.A99.48"})
    assert not result["ready"] and result["platform_migration"] is None


def test_preserve_mode_never_schedules_writes_or_packages():
    result = resolve_destination(image(), {"profile_id": "oci:VM.Standard.A1.Flex", "strategy": "preserve", "source": "vm"})
    assert result["ready"]
    options = result["platform_migration"]
    assert options["source"] == options["target"] == "vm"
    assert not any(options[key] for key in ("install_packages", "configure_network", "configure_serial_console"))


@pytest.mark.parametrize("cloud_ready,oci_prepare", [(True, False), (False, True)])
def test_automatic_does_only_the_preparation_needed_for_the_destination(cloud_ready, oci_prepare):
    from test_platform import image as hardware_image, KERNEL
    from test_oci_guest import inspected
    source = hardware_image()
    guest = inspected()["oci_evidence"]
    kernel = next(iter(guest["kernels"].values()))
    kernel.update(initrd=source["platform"]["kernels"][KERNEL]["initrd"], initrd_modules=[])
    guest.update(kernels={KERNEL: kernel}, cloud_init_ready=cloud_ready)
    source["oci_evidence"] = guest
    before = deepcopy(source)
    result = resolve_destination(source, {"profile_id": "oci:VM.Standard.E5.Flex"})
    assert result["platform_migration"]["strategy"] == "reconfigure"
    assert result["oci_defaults"]["guest"]["prepare"] is oci_prepare
    explicit = resolve_destination(source, {"profile_id": "oci:VM.Standard.E5.Flex", "strategy": "reconfigure"})
    assert explicit["oci_defaults"]["guest"]["prepare"]
    assert source == before


def test_automatic_preserves_a_guest_with_existing_platform_and_provider_evidence():
    from test_portability import image as portable_image, KERNEL
    from test_oci_guest import inspected
    source = portable_image()
    guest = inspected()["oci_evidence"]
    kernel = next(iter(guest["kernels"].values()))
    kernel["initrd"] = source["platform"]["kernels"][KERNEL]["initrd"]
    guest["kernels"] = {KERNEL: kernel}
    source["oci_evidence"] = guest
    for profile in ("oci:VM.Standard.E5.Flex", "generic:x86_64:vm"):
        result = resolve_destination(source, {"profile_id": profile, "strategy": "auto"})
        assert result["platform_migration"]["strategy"] == "preserve"
        assert result["required_packages"] == []
        if result["oci_defaults"]:
            assert not result["oci_defaults"]["guest"]["prepare"]


def test_generic_resolution_does_not_generate_oci_metadata_and_x86_keeps_bios():
    source = image("amd64")
    source["boot"] = {"recommended_firmware": "BIOS", "supported_firmware": ["BIOS"]}
    generic = resolve_destination(source, {"profile_id": "generic:x86_64:vm"})
    assert generic["ready"] and generic["oci_defaults"] is None
    assert generic["firmware_action"] == {"action": "keep", "firmware": "BIOS", "packages": []}
    assert generic["boot_migration"] is None
    oci = resolve_destination(source, {"profile_id": "oci:VM.Standard.E5.Flex"})
    assert oci["ready"] and oci["oci_defaults"]["capabilities"]["Compute.Firmware"]["default_value"] == "BIOS"


@pytest.mark.parametrize("selection", [{"source": "invented"}, {"strategy": "unsafe"}, {"nic_driver": "vfio-pci"}])
def test_invalid_explicit_overrides_fail(selection):
    assert not resolve_destination(image(), {"profile_id": "oci:BM.Standard.A1.160", **selection})["ready"]


def test_oci_profile_uses_actual_ubuntu_release_and_conservative_optional_features():
    from forge.oci import OciConfig
    source = image()
    source["os"].update(distro="ubuntu", name="Ubuntu 26.04.1 LTS")
    source["oci_evidence"] = {"os_version": {"major": 26, "minor": 4}, "consistent_naming_rules": []}
    defaults = resolve_destination(source, {"profile_id": "oci:VM.Standard.A1.Flex"})["oci_defaults"]
    assert defaults["import_options"]["operating_system"] == "Ubuntu"
    assert defaults["import_options"]["operating_system_version"] == "26.04.1"
    for key in ("Storage.ConsistentVolumeNaming", "Compute.SecureBoot", "Compute.AMD_SecureEncryptedVirtualization",
                "Storage.Iscsi.MultipathDeviceSupported", "Network.IPv6Only"):
        assert defaults["capabilities"][key] == {"default_value": False, "values": None}
    assert OciConfig.model_validate(defaults).import_options.operating_system_version == "26.04.1"
    source["oci_evidence"]["consistent_naming_rules"] = ["/etc/udev/rules.d/99-oracle.rules"]
    assert resolve_destination(source, {"profile_id": "oci:VM.Standard.A1.Flex"})["oci_defaults"]["capabilities"]["Storage.ConsistentVolumeNaming"]["default_value"] is True


def test_oci_profile_does_not_invent_release_metadata_without_inspection():
    defaults = resolve_destination(image(), {"profile_id": "oci:VM.Standard.A1.Flex"})["oci_defaults"]
    assert "operating_system" not in defaults["import_options"]
    assert "operating_system_version" not in defaults["import_options"]


@pytest.mark.parametrize("architecture", ["aarch64", "x86_64"])
def test_general_oci_vm_profile_prepares_provider_without_inventing_shape(architecture):
    from forge.oci import OciConfig
    source = image(architecture)
    source["os"].update(distro="ubuntu", name="Ubuntu 26.04.1 LTS")
    result = resolve_destination(source, {"profile_id": f"oci:{architecture}:vm"})
    assert result["ready"] and result["profile"]["provider"] == "oci"
    assert result["profile"]["shape"] is None
    assert result["platform_migration"]["boot_attachment"] == "paravirtualized"
    assert result["platform_migration"]["network_attachment"] == "paravirtualized"
    assert result["oci_defaults"]["import_options"]["shape_compatibility"] == []
    config = OciConfig.model_validate(result["oci_defaults"])
    assert config.import_options.operating_system == "Ubuntu"
    assert config.import_options.operating_system_version == "26.04.1"
    assert config.import_options.launch_mode == "PARAVIRTUALIZED"
    assert config.guest.prepare and config.guest.configure_cloud_init
    assert config.capabilities["Storage.ConsistentVolumeNaming"].default_value is False


def test_required_download_preview_does_not_grant_network_or_package_consent():
    source = image()
    source["os"]["distro"] = "ubuntu"
    tools = {name: True for name in ("dracut", "lsinitrd", "update-grub", "systemctl", "apt-get", "cloud-init",
                                    "iscsiadm", "iscsistart", "iscsid", "iscsi-iname")}
    kernel = {"modules": ["mlx5_core"], "builtin": [], "config": {}}
    source["platform"] = {"kernels": {"test": kernel}, "tools": tools, "dracut_modules": [],
                          "network_backend": "netplan", "fstab": {"root_uuid": "root-uuid", "entries": []}}
    source["oci_evidence"] = {"version": 1, "kernels": {"test": kernel}, "tools": tools,
                              "firmware": {"UEFI_64": True}, "network_backend": "netplan"}
    before = deepcopy(source)
    bare = resolve_destination(source, {"profile_id": "oci:BM.Standard.A1.160"})
    assert bare["required_packages"] == ["dracut-network", "network-manager"]
    assert bare["platform_migration"]["install_packages"] is False
    assert "allow_network" not in bare and source == before
    vm = resolve_destination(source, {"profile_id": "oci:aarch64:vm"})
    assert vm["required_packages"] == []
    preserved = resolve_destination(source, {"profile_id": "oci:BM.Standard.A1.160", "strategy": "preserve"})
    assert preserved["required_packages"] == []


def test_emulated_centos_destination_selects_bootable_intel_vm_and_matching_oci_defaults(monkeypatch):
    from test_emulated_ide import EmulatedGuest

    monkeypatch.setattr("forge.storage.plan_mounts", lambda *args, **kwargs: {"errors": []})
    source = EmulatedGuest().inspect()
    source["boot"].update(recommended_firmware="BIOS", supported_firmware=["BIOS"])
    result = resolve_destination(source, {"profile_id": "oci:intel-emulated"})
    assert result["ready"], result["blockers"]
    hardware = result["platform_migration"]
    assert hardware["boot_attachment"] == "ide" and hardware["network_attachment"] == "e1000"
    assert hardware["configure_network"] and not hardware["configure_serial_console"]
    assert result["oci_defaults"]["guest"]["prepare"] is False
    assert result["oci_defaults"]["import_options"]["launch_mode"] == "EMULATED"
    assert result["shape_compatibility_resolution"]["effective_shapes"] == [{"shape": "VM.Standard3.Flex"}]
    defaults = {key: value["default_value"] for key, value in result["oci_defaults"]["capabilities"].items()}
    assert [defaults[key] for key in ("Compute.Firmware", "Compute.LaunchMode", "Storage.BootVolumeType",
            "Network.AttachmentType", "Storage.RemoteDataVolumeType")] == ["BIOS", "EMULATED", "IDE", "E1000", "SCSI"]


def test_el5_kernel_destination_is_explicit_and_selects_bios_and_standard_amd_pv(monkeypatch):
    from test_kernel_profile import inspected
    from forge.kernel_kit_uek6 import VERSION
    from forge.models import Recipe
    monkeypatch.setattr("forge.storage.plan_mounts", lambda *args, **kw: {"errors": []})
    source = inspected()
    source["platform"]["modern_kernel_uek6"] = {**source["platform"]["modern_kernel"], "candidate_kernel": VERSION}
    result = resolve_destination(source, {"profile_id": "oci:el5-modern-pv"})
    assert result["ready"], result["blockers"]
    assert result["profile"]["kernel_profile"] == "el5_uek6"
    defaults = result["oci_defaults"]
    recipe = Recipe(target="oci", platform_migration=result["platform_migration"], oci=defaults)
    assert recipe.platform_migration.kernel_profile == "el5_uek6"
    assert recipe.platform_migration.configure_serial_console and not recipe.oci.guest.configure_serial_console
    assert not recipe.allow_network and not recipe.oci.guest.prepare
    assert recipe.oci.capabilities["Compute.Firmware"].default_value == "BIOS"
    assert result["firmware_action"]["action"] == "keep" and result["boot_migration"] is None
    assert [row["shape"] for row in result["shape_compatibility_resolution"]["effective_shapes"]] == [
        "VM.Standard.E4.Flex", "VM.Standard.E5.Flex", "VM.Standard.E6.Flex"]
    assert not resolve_destination(source, {"profile_id": "oci:el5-modern-pv", "strategy":"preserve"})["ready"]
    assert not resolve_destination(image("x86_64"), {"profile_id": "oci:el5-modern-pv"})["ready"]
    assert not resolve_destination(source, {"profile_id":"oci:x86_64:vm"})["platform_migration"].get("kernel_profile")


def test_native_el5_destination_keeps_e5_hardware_and_excludes_unpreparable_disks():
    shape = "BM.Standard.E5.192"
    selection = {"profile_id": "oci:el5-uek6-bm-e5", "nic_driver": "auto"}
    result = resolve_destination(image("x86_64"), selection)
    assert not result["ready"] and result["blockers"]
    assert result["profile"]["shapes"] == [shape]
    hardware = result["platform_migration"]
    assert (hardware["kernel_profile"], hardware["target"], hardware["nic_driver"]) == (
        "el5_uek6_bm", "bare_metal", "mlx5_core")
    assert (hardware["boot_attachment"], hardware["network_attachment"]) == ("iscsi", "vfio")
    defaults = result["oci_defaults"]
    assert defaults["import_options"]["shape_compatibility_mode"] == "manual"
    assert defaults["import_options"]["shape_compatibility"] == [{"shape": shape}]
    assert defaults["import_options"]["launch_mode"] == "NATIVE"
    assert all(defaults["capabilities"][key]["values"] == [value] for key, value in {
        "Compute.Firmware": "UEFI_64", "Compute.LaunchMode": "NATIVE", "Storage.BootVolumeType": "ISCSI",
        "Storage.RemoteDataVolumeType": "ISCSI", "Storage.LocalDataVolumeType": "ISCSI", "Network.AttachmentType": "VFIO",
    }.items())
    assert result["shape_compatibility_resolution"]["effective_shapes"] == []
    wrong = resolve_destination(image("x86_64"), {**selection, "nic_driver": "ixgbe"})
    assert any("mlx5_core" in reason for reason in wrong["blockers"])


def test_eligible_el5_bios_source_gets_a_single_native_bm_export_target(monkeypatch):
    from forge.kernel_kit_uek6 import VERSION
    from forge.models import Recipe
    from test_kernel_profile import inspected

    monkeypatch.setattr("forge.storage.plan_mounts", lambda *args, **kw: {"errors": []})
    source = inspected()
    source["platform"]["modern_kernel_uek6"] = {**source["platform"]["modern_kernel"], "candidate_kernel": VERSION}
    source["platform"]["modern_kernel_uek6_bm"] = {"version": 1, "errors": [], "prepared": False}
    result = resolve_destination(source, {"profile_id": "oci:el5-uek6-bm-e5"})
    assert result["ready"], result["blockers"]
    assert result["firmware_action"] == {"action": "prepare", "firmware": "UEFI_64", "packages": []}
    assert result["boot_migration"] is None
    recipe = Recipe(target="oci", output_format="oci", platform_migration=result["platform_migration"], oci=result["oci_defaults"])
    assert recipe.platform_migration.kernel_profile == "el5_uek6_bm"
    assert recipe.platform_migration.configure_serial_console and not recipe.oci.guest.prepare
    assert result["shape_compatibility_resolution"]["effective_shapes"] == [{"shape": "BM.Standard.E5.192"}]


@pytest.fixture
def native_source(monkeypatch):
    from test_kernel_profile import inspected

    monkeypatch.setattr("forge.storage.plan_mounts", lambda *args, **kw: {"errors": []})
    source = inspected()
    source["platform"]["modern_kernel_uek6_bm"] = {
        "version": 1, "errors": [], "prepared": False, "nic_drivers": ["mlx5_core", "virtio_net", "i40e"]}
    return source


@pytest.mark.parametrize("profile,shapes,launch,network", [
    ("oci:el5-uek6-bm", ["BM.Standard.E4.128", "BM.Standard.E5.192"], "NATIVE", "VFIO"),
    ("oci:el5-uek6-bm-cnic", ["BM.Standard.E6.Ax.192", "BM.Standard4.Ax.120"], "CUSTOM", "PARAVIRTUALIZED"),
])
def test_native_groups_export_only_matching_shapes_and_allow_narrowing(native_source, profile, shapes, launch, network):
    from forge.models import Recipe
    from forge.oci import compatibility_plan
    from forge.oci_archive import shape_metadata

    result = resolve_destination(native_source, {"profile_id": profile})
    assert result["ready"], result["blockers"]
    config = result["oci_defaults"]
    rows = [{"shape": name} for name in shapes]
    assert result["profile"]["shapes"] == shapes
    assert config["import_options"]["shape_compatibility"] == rows
    assert config["import_options"]["launch_mode"] == launch
    assert config["capabilities"]["Network.AttachmentType"]["values"] == [network]
    assert result["shape_compatibility_resolution"]["effective_shapes"] == rows
    recipe = Recipe(target="oci", output_format="oci", oci=config, platform_migration=result["platform_migration"])
    for names in (shapes, shapes[1:]):
        recipe.oci.import_options.shape_compatibility = [row for row in recipe.oci.import_options.shape_compatibility if row.shape in names]
        plan = compatibility_plan(native_source, recipe.oci, platform_migration=recipe.platform_migration.model_dump())
        assert plan["ready_to_build"], plan["blockers"]
        assert shape_metadata(recipe.oci, plan["shape_compatibility_resolution"], "x86_64")["embedded_shapes"] == names
    final = compatibility_plan(native_source, recipe.oci, platform_migration=recipe.platform_migration.model_dump(), project_platform=False)
    assert not final["ready_to_build"] and not final["shape_compatibility_resolution"]["effective_shapes"]


@pytest.mark.parametrize("profile,shape", [("oci:el5-uek6-bm-e6", "BM.Standard.E6.256"),
                                           ("oci:el5-uek6-bm-standard3", "BM.Standard3.64")])
def test_conditional_physical_nic_is_scoped_to_the_selected_hardware(native_source, profile, shape):
    from forge.models import PlatformMigration
    from forge.oci import OciConfig
    from forge.oci_shapes import shape_eligibility

    for nic in (None, "auto", "ixgbe"):
        blocked = resolve_destination(native_source, {"profile_id": profile, "nic_driver": nic})
        assert not blocked["ready"] and "i40e" in blocked["nic_drivers"]
        assert blocked["oci_defaults"]["import_options"]["shape_compatibility"] == []
    result = resolve_destination(native_source, {"profile_id": profile, "nic_driver": "i40e"})
    assert result["ready"], result["blockers"]
    hardware = PlatformMigration.model_validate(result["platform_migration"]).model_dump()
    assert hardware["native_nic_shape"] == shape and hardware["nic_driver"] == "i40e"
    config = OciConfig.model_validate(result["oci_defaults"])
    issues = shape_eligibility(native_source, config, hardware)
    assert [name for name, issue in issues.items() if not issue] == [shape]
    del hardware["native_nic_shape"]
    assert all(shape_eligibility(native_source, config, hardware).values())


@pytest.mark.parametrize("profile,shape,unconfirmed", [
    ("oci:el5-uek6-bm-e6", "BM.Standard.E6.256", "BM.Standard3.64"),
    ("oci:el5-uek6-bm-standard3", "BM.Standard3.64", "BM.Standard.E6.256"),
])
def test_confirmed_mlx5_combines_only_known_siblings_and_honors_manual_narrowing(native_source, profile, shape, unconfirmed):
    from forge.oci import OciConfig, compatibility_plan
    from forge.oci_archive import shape_metadata

    selection = {"profile_id": profile, "nic_driver": "mlx5_core"}
    result = resolve_destination(native_source, selection)
    assert result["ready"], result["blockers"]
    defaults, hardware = result["oci_defaults"], result["platform_migration"]
    known = ["BM.Standard.E4.128", "BM.Standard.E5.192"]
    all_shapes = [shape, *known]
    assert defaults["import_options"]["shape_compatibility"] == [{"shape": name} for name in all_shapes]
    assert defaults["import_options"]["shape_compatibility_mode"] == "manual"
    assert hardware["native_nic_shape"] == shape
    for names in (all_shapes, [shape], known, [known[1]], [shape, unconfirmed]):
        defaults["import_options"]["shape_compatibility"] = [{"shape": name} for name in names]
        config = OciConfig.model_validate(defaults)
        plan = compatibility_plan(native_source, config, platform_migration=hardware)
        resolution = plan["shape_compatibility_resolution"]
        if unconfirmed in names:
            assert not plan["ready_to_build"]
            assert [row["shape"] for row in resolution["excluded_explicit"]] == [unconfirmed]
        else:
            assert plan["ready_to_build"], plan["blockers"]
            assert shape_metadata(config, resolution, "x86_64")["embedded_shapes"] == names
    native_source["platform"]["modern_kernel_uek6_bm"]["nic_drivers"].remove("mlx5_core")
    blocked = resolve_destination(native_source, selection)
    assert not blocked["ready"] and blocked["shape_compatibility_resolution"]["effective_shapes"] == []


def test_native_picker_and_recipe_reject_mixed_network_classes(native_source):
    from forge.oci import OciConfig, compatibility_plan

    result = resolve_destination(native_source, {"profile_id": "oci:el5-uek6-bm"})
    config = result["oci_defaults"]
    config["import_options"]["shape_compatibility"].append({"shape": "BM.Standard.E6.Ax.192"})
    plan = compatibility_plan(native_source, OciConfig.model_validate(config), platform_migration=result["platform_migration"])
    assert not plan["ready_to_build"]
    assert "BM.Standard.E6.Ax.192" in [row["shape"] for row in plan["shape_compatibility_resolution"]["excluded_explicit"]]
    native_source["platform"]["modern_kernel_uek6_bm"]["nic_drivers"] = ["virtio_net"]
    assert not resolve_destination(native_source, {"profile_id": "oci:el5-uek6-bm"})["ready"]
    assert resolve_destination(native_source, {"profile_id": "oci:el5-uek6-bm-cnic"})["ready"]


def test_grouped_bare_metal_defaults_only_keep_matching_physical_nics():
    source = image("x86_64")
    source["platform"] = {"version": 1, "kernels": {"kernel": {"modules": ["iscsi_tcp", "sd_mod", "i40e"]}}}
    result = resolve_destination(source, {"profile_id": "oci:bare-metal:BM.Standard.E4.128", "nic_driver": "i40e"})
    assert result["ready"], result["blockers"]
    shapes = [{"shape": "BM.Standard.E6.256"}, {"shape": "BM.Standard3.64"}]
    assert result["oci_defaults"]["import_options"]["shape_compatibility"] == shapes
    assert result["shape_compatibility_resolution"]["effective_shapes"] == shapes
    from forge.models import DestinationSelection
    selection = DestinationSelection(profile_id=result["profile"]["id"], nic_driver="i40e", target_shape="BM.Standard.E6.256")
    assert resolve_destination(source, selection)["ready"]
    failed = resolve_destination(source, selection.model_copy(update={"target_shape": "BM.Standard.E4.128"}))
    assert not failed["ready"] and any("mlx5_core" in error for error in failed["blockers"])
    wrong_group = resolve_destination(source, selection.model_copy(update={"target_shape": "VM.Standard.E5.Flex"}))
    assert not wrong_group["ready"] and "outside the selected destination" in wrong_group["blockers"][0]
    exact = resolve_destination(source, {"profile_id": "oci:BM.Standard.E4.128", "nic_driver": "i40e"})
    assert not exact["ready"]


def test_grouped_target_must_retain_a_selected_shape_after_nic_filtering():
    from forge.models import DestinationSelection

    source = image("x86_64")
    source["platform"] = {"version": 1, "kernels": {"kernel": {"modules": ["iscsi_tcp", "sd_mod", "i40e"]}}}
    e4, e5, e6, intel = "BM.Standard.E4.128", "BM.Standard.E5.192", "BM.Standard.E6.256", "BM.Standard3.64"
    selection = DestinationSelection(profile_id="oci:bare-metal:" + e4, nic_driver="i40e", target_shapes=[e4, e6])

    result = resolve_destination(source, selection)
    assert result["ready"], result["blockers"]
    # E6 satisfies the selected row. The Intel sibling can also use this export.
    assert result["oci_defaults"]["import_options"]["shape_compatibility"] == [{"shape": e6}, {"shape": intel}]
    only_excluded = resolve_destination(source, selection.model_copy(update={"target_shapes": [e4, e5]}))
    assert not only_excluded["ready"] and only_excluded["blockers"]
    outside_group = resolve_destination(source, selection.model_copy(update={"target_shapes": [e6, "VM.Standard.E5.Flex"]}))
    assert not outside_group["ready"] and outside_group["blockers"]


@pytest.mark.parametrize("distro,packages", [
    ("debian", []), ("rhel", ["grub2-efi-x64", "grub2-common", "grub2-tools"]),
])
def test_named_uefi_destination_plans_bios_conversion_and_its_downloads(distro, packages, monkeypatch):
    from test_uefi import inspected
    from forge.uefi import plan_migration

    monkeypatch.setattr("forge.architecture.worker_arch", lambda: "x86_64")
    source = inspected(distro=distro)
    shape = "BM.Standard.E6.Ax.192"
    result = resolve_destination(source, {"profile_id": "oci:" + shape})
    assert result["ready"], result["blockers"]
    assert result["firmware_action"] == {"action": "prepare", "firmware": "UEFI_64", "packages": packages}
    assert result["boot_migration"] == {"enabled": True, "esp_size_mib": 512, "install_packages": bool(packages)}
    assert plan_migration(source, result["boot_migration"], allow_network=bool(packages))["ready_to_migrate"]
    assert result["platform_migration"]["strategy"] == "reconfigure"
    assert result["shape_compatibility_resolution"]["effective_shapes"] == [{"shape": shape}]
    assert set(packages).isdisjoint(result["required_packages"])


def test_named_firmware_requires_eligible_evidence_and_honors_preservation(monkeypatch):
    from test_uefi import inspected

    shape = {"profile_id": "oci:BM.Standard.E6.Ax.192"}
    source = inspected()
    monkeypatch.setattr("forge.architecture.worker_arch", lambda: "aarch64")
    wrong_worker = resolve_destination(source, shape)
    assert not wrong_worker["ready"] and any("worker cannot run" in issue for issue in wrong_worker["blockers"])
    assert wrong_worker["boot_migration"] is None and wrong_worker["firmware_action"]["action"] == "required"
    monkeypatch.setattr("forge.architecture.worker_arch", lambda: "x86_64")
    preserved = resolve_destination(source, {**shape, "strategy": "preserve"})
    assert not preserved["ready"] and preserved["boot_migration"] is None
    assert any("Preserving" in issue for issue in preserved["blockers"])
    del source["uefi_migration"]
    stale = resolve_destination(source, shape)
    assert not stale["ready"] and stale["boot_migration"] is None
    assert any("refresh inspection" in issue for issue in stale["blockers"])
    source["boot"] = {"mode": "unknown", "supported_firmware": []}
    unknown = resolve_destination(source, {"profile_id": "generic:x86_64:vm"})
    assert not unknown["ready"] and unknown["boot_migration"] is None
    assert unknown["firmware_action"] == {"action": "unknown", "firmware": None, "packages": []}
    source["boot"] = {"mode": "dual", "recommended_firmware": "BIOS", "supported_firmware": ["BIOS", "UEFI_64"]}
    existing = resolve_destination(source, shape)
    assert existing["firmware_action"] == {"action": "keep", "firmware": "UEFI_64", "packages": []}
    assert existing["boot_migration"] is None
