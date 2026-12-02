from copy import deepcopy

from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest

from forge.config import Settings
from forge.destinations import resolve_destination
from forge.main import create_app
from forge.oci import OciConfig, ShapeCompatibility, compatibility_plan
from forge.oci_shapes import AMD_STANDARD_PV, resolve_shape_compatibility, shape_compatibility_catalog


def image(arch="x86_64"):
    return {"os": {"arch": arch}, "boot": {"recommended_firmware": "UEFI_64", "supported_firmware": ["UEFI_64"]}}


def test_emulated_shapes_follow_shape_hardware_guest_drivers_and_fixed_sizes(tmp_path):
    from forge.oci_shapes import EMULATED_VM_SHAPES

    source = image()
    source["os"]["distro"] = "centos"
    source["boot"].update(mode="bios", recommended_firmware="BIOS", supported_firmware=["BIOS"], grub_legacy={"device": "/dev/sda1"})
    source["oci_evidence"] = {"os_version": {"major": 5}}
    evidence = {"version": 1, "selected_kernel": "el5", "boot_drivers": ["piix", "ide_disk"],
                "scsi_data": True, "network_ready": False, "errors": [],
                **dict.fromkeys(("kernel_sha256", "initrd_sha256", "menu_sha256", "nic_sha256"), "a" * 64)}
    source["platform"] = {"emulated_ide": evidence}
    settings = {key: {"default_value": value} for key, value in {
        "Compute.LaunchMode": "EMULATED", "Compute.Firmware": "BIOS", "Storage.BootVolumeType": "IDE",
        "Network.AttachmentType": "E1000", "Storage.RemoteDataVolumeType": "SCSI", "Storage.LocalDataVolumeType": "IDE",
        "Storage.ParaVirtualization.EncryptionInTransit": False, "Storage.ConsistentVolumeNaming": False}.items()}
    body = {"oci": {"capabilities": settings, "import_options": {"launch_mode": "EMULATED"}},
            "platform_migration": {"enabled": True, "target": "vm", "strategy": "reconfigure",
                                   "boot_attachment": "ide", "network_attachment": "e1000"},
            "row_limits": [{"min_ocpus": 24, "max_ocpus": 24, "min_memory_gbs": 320, "max_memory_gbs": 320},
                           {"max_ocpus": 1, "max_memory_gbs": 12}]}
    app = create_app(Settings(data_dir=tmp_path))
    with TestClient(app) as client:
        record = app.state.store.create("image", status="ready", inspection=source, name="centos.qcow2")
        url = f"/api/images/{record['id']}/oci/shapes"
        def choices():
            response = client.post(url, json=body)
            assert response.status_code == 200, response.text
            return response.json()

        result = choices()
        assert set(result["shapes"]) == set(EMULATED_VM_SHAPES)
        assert set(result["row_shapes"][0]) == {"VM.Standard3.Flex", "VM.Standard2.24"}
        assert result["row_shapes"][1] == ["VM.Standard3.Flex"]
        evidence["scsi_data"] = False
        app.state.store.update("image", record["id"], inspection=source)
        assert choices()["shapes"] == []
        evidence["scsi_data"] = True
        for driver in ("e1000", "sym53c8xx"):
            source["platform"]["blacklisted_modules"] = [driver]
            app.state.store.update("image", record["id"], inspection=source)
            assert choices()["shapes"] == []
        source["platform"]["blacklisted_modules"] = []
        app.state.store.update("image", record["id"], inspection=source)
        body["platform_migration"]["strategy"] = "preserve"
        assert choices()["shapes"] == []
        evidence["network_ready"] = True
        app.state.store.update("image", record["id"], inspection=source)
        assert "VM.Standard3.Flex" in choices()["shapes"]
        selected = OciConfig.model_validate(body["oci"])
        selected.import_options.shape_compatibility = [ShapeCompatibility(shape="VM.Standard2.1")]
        result = resolve_shape_compatibility(source, selected, body["platform_migration"])
        assert result["effective_shapes"] == [{"shape": "VM.Standard2.1"}]
        assert any("February 28, 2022" in warning for warning in result["warnings"])
        settings["Storage.BootVolumeType"]["default_value"] = "PARAVIRTUALIZED"
        assert choices()["shapes"] == []
        settings["Storage.BootVolumeType"]["default_value"] = "IDE"
        source["os"]["distro"] = "rhel"
        app.state.store.update("image", record["id"], inspection=source)
        assert choices()["shapes"] == []
        source["os"]["distro"] = "centos"
        source["platform"].pop("emulated_ide")
        app.state.store.update("image", record["id"], inspection=source)
        assert choices()["shapes"] == []


def config(rows=None, mode="auto", **kwargs):
    return OciConfig(import_options={"shape_compatibility": rows or [], "shape_compatibility_mode": mode}, **kwargs)


def test_e5_adds_e4_e6_with_same_limits_without_mutating_explicit_choice():
    rows = [{"shape": "VM.Standard.E5.Flex", "min_ocpus": 2, "max_ocpus": 8,
             "min_memory_gbs": 16, "max_memory_gbs": 128}]
    settings, source = config(rows), image()
    before = deepcopy((settings.model_dump(), source))
    result = resolve_shape_compatibility(source, settings)
    assert result["explicit_shapes"] == ["VM.Standard.E5.Flex"]
    assert result["effective_shapes"][0] == rows[0]
    assert {row["shape"] for row in result["added_shapes"]} == {"VM.Standard.E4.Flex", "VM.Standard.E6.Flex"}
    for row in result["effective_shapes"][1:]:
        assert {key: value for key, value in row.items() if key != "shape"} == {key: value for key, value in rows[0].items() if key != "shape"}
    assert not result["boot_tested"] and result["warnings"]
    assert before == (settings.model_dump(), source)


def test_explicit_extended_limits_are_unchanged_but_added_shapes_use_standard_caps():
    rows = [{"shape": "VM.Standard.E5.Flex", "max_ocpus": 200, "max_memory_gbs": 4000}]
    result = resolve_shape_compatibility(image(), config(rows))
    assert result["effective_shapes"][0] == rows[0]
    added = {row["shape"]: row for row in result["effective_shapes"][1:]}
    assert added["VM.Standard.E4.Flex"]["max_ocpus"] == 64
    assert added["VM.Standard.E6.Flex"]["max_memory_gbs"] == 1454


def test_multiple_explicit_limits_intersect_only_for_new_entries():
    rows = [{"shape": "VM.Standard.E4.Flex", "min_ocpus": 2, "max_ocpus": 12},
            {"shape": "VM.Standard.E5.Flex", "min_ocpus": 4, "max_ocpus": 8, "min_memory_gbs": 16}]
    result = resolve_shape_compatibility(image(), config(rows))
    assert result["effective_shapes"][:2] == rows
    assert result["effective_shapes"][2] == {"shape": "VM.Standard.E6.Flex", "min_ocpus": 4,
                                            "max_ocpus": 8, "min_memory_gbs": 16, "max_memory_gbs": 1454}


@pytest.mark.parametrize("rows", [
    [{"shape": "VM.Standard.E5.Flex", "min_ocpus": 127}],
    [{"shape": "VM.Standard.E5.Flex", "max_ocpus": 1, "min_memory_gbs": 65}],
    [{"shape": "VM.Standard.E4.Flex", "max_ocpus": 2}, {"shape": "VM.Standard.E5.Flex", "min_ocpus": 4}],
])
def test_empty_resource_intersection_never_invents_or_widens_a_sibling(rows):
    result = resolve_shape_compatibility(image(), config(rows))
    rejected = result["excluded_explicit"] if len(rows) == 1 else result["skipped_shapes"]
    assert result["effective_shapes"] == ([] if len(rows) == 1 else rows)
    assert rejected and not result["added_shapes"]
    assert all("constraints" in row["reason"] for row in rejected)


@pytest.mark.parametrize("shape", ["BM.Standard.E5.192", "VM.DenseIO.E5.Flex", "VM.Standard.E6.Ax.Flex",
                                   "VM.Standard.A1.Flex", "VM.Standard.E7.Flex"])
def test_other_hardware_classes_and_unknown_names_are_never_guessed(shape):
    result = resolve_shape_compatibility(image(), config([{"shape": shape}]))
    fits = shape in {"VM.DenseIO.E5.Flex", "VM.Standard.E6.Ax.Flex"}
    assert result["effective_shapes"] == ([{"shape": shape}] if fits else [])
    assert bool(result["excluded_explicit"]) != fits
    assert not result["added_shapes"]


@pytest.mark.parametrize("arch", ["aarch64", "unknown", "s390x"])
def test_no_automatic_cross_isa_or_unknown_architecture(arch):
    result = resolve_shape_compatibility(image(arch), config())
    assert result["effective_shapes"] == [] and not result["added_shapes"]


def test_manual_and_old_config_default_preserve_explicit_intent():
    rows = [{"shape": "VM.Standard.E5.Flex", "max_ocpus": 4}]
    result = resolve_shape_compatibility(image(), config(rows, "manual"))
    assert result["effective_shapes"] == rows and not result["added_shapes"]
    assert resolve_shape_compatibility(image(), config([], "manual"))["effective_shapes"] == []
    assert OciConfig(import_options={"shape_compatibility": rows}).import_options.shape_compatibility_mode == "auto"
    with pytest.raises(ValidationError):
        config(mode="all")


@pytest.mark.parametrize("capabilities", [
    {"Network.AttachmentType": {"default_value": "VFIO"}},
    {"Storage.BootVolumeType": {"default_value": "ISCSI"}},
    {"Compute.LaunchMode": {"default_value": "ACCELERATEDPV"}},
    {"Compute.AMD_SecureEncryptedVirtualization": {"default_value": True}},
])
def test_non_pv_or_special_hardware_features_require_explicit_selection(capabilities):
    row = {"shape": "VM.Standard.E5.Flex"}
    result = resolve_shape_compatibility(image(), config([row], capabilities=capabilities))
    assert not result["effective_shapes"] and result["excluded_explicit"]


def test_bare_metal_recipe_does_not_gain_vm_shapes_even_with_pv_capabilities():
    assert not resolve_shape_compatibility(image(), config(), {"enabled": True, "target": "bare_metal"})["effective_shapes"]
    result = resolve_shape_compatibility(image(), config([{"shape": "VM.Standard.E5.Flex"}, {"shape": "BM.Standard.E5.192"}]))
    assert not result["added_shapes"]


@pytest.mark.parametrize("use_platform", [False, True])
def test_bare_metal_vfio_shapes_require_a_common_physical_nic(use_platform):
    from forge.oci_shapes import shape_eligibility

    source = image()
    kernels = {"first": {"modules": ["iscsi_tcp", "sd_mod", "ixgbevf"]},
               "second": {"modules": ["iscsi_tcp", "sd_mod", "iavf"]}}
    source["platform"] = {"version": 1, "kernels": kernels}
    result = resolve_destination(source, {"profile_id": "oci:bare-metal:BM.Standard.E4.128"})
    config = OciConfig.model_validate(result["oci_defaults"])
    platform = result["platform_migration"] if use_platform else None
    shapes = result["profile"]["shapes"]
    issues = shape_eligibility(source, config, platform)
    assert all("physical NIC driver" in issues[name] for name in shapes)

    kernels["first"]["builtin"] = ["mlx5_core"]
    kernels["second"]["modules"].append("mlx5_core")
    issues = shape_eligibility(source, config, platform)
    assert all(issues[name] is None for name in shapes)


def test_unknown_entries_are_excluded_without_expanding_remaining_rows():
    rows = [{"shape": "VM.Standard.E5.Flex"}] + [{"shape": f"VM.Future{number}.Flex"} for number in range(99)]
    result = resolve_shape_compatibility(image(), config(rows))
    assert result["effective_shapes"] == rows[:1]
    assert len(result["excluded_explicit"]) == 99 and not result["added_shapes"]


def test_general_profile_does_not_invent_shapes_and_catalog_is_independent():
    result = resolve_destination(image(), {"profile_id": "oci:x86_64:vm", "strategy": "reconfigure"})
    assert result["oci_defaults"]["import_options"]["shape_compatibility"] == []
    assert result["shape_compatibility_resolution"]["effective_shapes"] == []
    assert resolve_shape_compatibility(image(), config())["effective_shapes"] == []
    assert result["shape_compatibility_resolution"] == resolve_shape_compatibility(
        image(), result["oci_defaults"], result["platform_migration"])
    catalog = shape_compatibility_catalog()
    catalog["groups"][0]["shapes"].clear()
    assert len(shape_compatibility_catalog()["groups"][0]["shapes"]) == 3


@pytest.mark.parametrize("key,preferred", [("Network.AttachmentType", "VFIO"),
                                          ("Network.AttachmentType", "ACCELERATEDPV"),
                                          ("Storage.BootVolumeType", "ISCSI")])
def test_optional_pv_capabilities_do_not_expand_non_pv_preferred_defaults(key, preferred):
    row = {"shape": "VM.Standard.E5.Flex"}
    settings = config([row], capabilities={key: {"default_value": preferred, "values": [preferred, "PARAVIRTUALIZED"]}})
    result = resolve_shape_compatibility(image(), settings)
    assert result["effective_shapes"] == [] and result["excluded_explicit"]


@pytest.mark.parametrize("boot,network", [("iscsi", "paravirtualized"), ("paravirtualized", "vfio"),
                                         ("paravirtualized", "accelerated"), (None, None)])
def test_automatic_siblings_require_shared_pv_hardware_profile_when_enabled(boot, network):
    row = {"shape": "VM.Standard.E5.Flex"}
    result = resolve_shape_compatibility(image(), config([row]),
                                         {"enabled": True, "target": "vm", "boot_attachment": boot, "network_attachment": network})
    assert result["effective_shapes"] == []
    assert "hardware preparation target" in result["excluded_explicit"][0]["reason"]


def test_suggestions_do_not_waive_guest_readiness_and_final_architecture_is_rechecked(monkeypatch):
    monkeypatch.setattr("forge.oci_guest.plan_guest", lambda *a, **k: {"changes": [], "warnings": [], "blockers": ["Missing actual guest driver"]})
    settings = config([{"shape": "VM.Standard.E5.Flex"}])
    plan = compatibility_plan(image(), settings)
    assert len(plan["shape_compatibility_resolution"]["effective_shapes"]) == 3
    assert not plan["ready_to_build"] and "Missing actual guest driver" in plan["blockers"]
    final = compatibility_plan(image("aarch64"), settings, project_platform=False)
    assert not final["shape_compatibility_resolution"]["added_shapes"]
    assert any("requires x86_64" in message for message in final["blockers"])


def test_existing_oci_preview_route_resolves_edits_without_queueing_or_source_changes(tmp_path, monkeypatch):
    monkeypatch.setattr("forge.oci_guest.plan_guest", lambda *a, **k: {"changes": [], "warnings": [], "blockers": []})
    app = create_app(Settings(data_dir=tmp_path))
    with TestClient(app) as client:
        source = app.state.store.create("image", status="ready", inspection=image(), name="fixture")
        before = deepcopy(source)
        url = f"/api/images/{source['id']}/oci/plan"
        body = {"oci": config([{"shape": "VM.Standard.E5.Flex", "max_ocpus": 4}]).model_dump()}
        response = client.post(url, json=body)
        assert response.status_code == 200
        resolved = response.json()["shape_compatibility_resolution"]
        assert len(resolved["effective_shapes"]) == 3
        assert all(row["max_ocpus"] == 4 for row in resolved["effective_shapes"])
        body["oci"]["import_options"]["shape_compatibility_mode"] = "manual"
        assert len(client.post(url, json=body).json()["shape_compatibility_resolution"]["effective_shapes"]) == 1
        assert app.state.store.get("image", source["id"]) == before and app.state.store.list("job") == []
        app.state.store.update("image", source["id"], inspection_status="running")
        assert client.post(url, json=body).status_code == 409


def test_shape_picker_matches_cpu_network_resources_and_verified_firmware(tmp_path):
    app = create_app(Settings(data_dir=tmp_path))
    with TestClient(app) as client:
        source = app.state.store.create("image", status="ready", inspection=image(), name="x86.qcow2")
        url = f"/api/images/{source['id']}/oci/shapes"
        body = {"oci": {}, "row_limits": [{"min_ocpus": 41}, {"min_ocpus": 8, "max_ocpus": 8, "max_memory_gbs": 95}]}
        response = client.post(url, json=body)
        assert response.status_code == 200
        shapes = response.json()
        for name in ("VM.Standard.E5.Flex", "VM.Standard.E6.Ax.Flex", "VM.Standard4.Ax.Flex"):
            assert name in shapes["shapes"]
        assert all(name.startswith("VM.") and ".A4." not in name for name in shapes["shapes"])
        assert "VM.Standard4.Ax.Flex" not in shapes["row_shapes"][0]
        assert "VM.DenseIO.E6.Ax.Flex" not in shapes["row_shapes"][1]
        body["oci"] = {"capabilities": {"Compute.LaunchMode": {"default_value": "ACCELERATEDPV"},
                                        "Network.AttachmentType": {"default_value": "ACCELERATEDPV", "values": ["ACCELERATEDPV", "PARAVIRTUALIZED"]}},
                       "import_options": {"launch_mode": "ACCELERATEDPV"}}
        accelerated = client.post(url, json=body).json()["shapes"]
        assert "VM.Standard.E6.Ax.Flex" in accelerated and "VM.Standard.E5.Flex" not in accelerated
        legacy_source = image()
        legacy_source["boot"].update(mode="bios", supported_firmware=["BIOS"], bios_evidence=["GRUB Legacy 0.97"])
        app.state.store.update("image", source["id"], inspection=legacy_source)
        body["boot_migration"] = {"enabled": True}
        assert client.post(url, json=body).json()["shapes"] == []
        app.state.store.update("image", source["id"], inspection=image("aarch64"))
        arm = client.post(url, json={"oci": {}}).json()["shapes"]
        assert "VM.Standard.A4.Flex" in arm and "VM.Standard.E6.Ax.Flex" not in arm
        app.state.store.update("image", source["id"], inspection_status="running")
        assert client.post(url, json={"oci": {}}).status_code == 409


def test_grub_legacy_shape_filter_uses_kernel_drivers_and_missing_inventories():
    from forge.oci_shapes import shape_eligibility

    source = image()
    modes = {"enabled": True, "target": "vm", "boot_attachment": "virtio_blk_legacy", "network_attachment": "paravirtualized"}
    assert "VirtIO block" in shape_eligibility(source, config(), modes)["VM.Standard.E5.Flex"]
    source["boot"]["grub_legacy"] = {"device": "/dev/sda1"}
    source["platform"] = {"legacy_virtio": {"selected_kernel": "example"},
                          "kernels": {"example": {"modules": ["virtio_net"], "builtin": ["sd_mod", "virtio_pci"]}}}
    assert "lacks the virtio_scsi driver" in shape_eligibility(source, config())["VM.Standard.E5.Flex"]
    source["platform"]["kernels"]["example"]["modules"].append("virtio_scsi")
    for name in ("VM.Standard.E4.Flex", "VM.Standard.E5.Flex"):
        assert shape_eligibility(source, config())[name] is None
    source["platform"]["legacy_virtio"]["selected_kernel"] = "absent"
    assert "inventory is missing" in shape_eligibility(source, config())["VM.Standard.E5.Flex"]
    source["platform"].pop("legacy_virtio")
    assert shape_eligibility(source, config())["VM.Standard.E5.Flex"] is None
    source["oci_evidence"] = {"version": 1, "kernels": source["platform"].pop("kernels")}
    assert shape_eligibility(source, config())["VM.Standard.E5.Flex"] is None
    source["oci_evidence"]["kernels"].clear()
    assert "inventory is missing" in shape_eligibility(source, config())["VM.Standard.E5.Flex"]


def test_oci_picker_explains_block_only_kernel_and_lists_e4_e5_with_scsi(tmp_path):
    source = image()
    source["boot"].update(recommended_firmware="BIOS", supported_firmware=["BIOS"], grub_legacy={"device": "/dev/sda1"})
    kernel = {"modules": ["virtio_blk", "virtio_net"], "builtin": ["virtio_pci", "sd_mod"]}
    source["platform"] = {"version": 1, "kernels": {"test": kernel}}
    app = create_app(Settings(data_dir=tmp_path))
    with TestClient(app) as client:
        record = app.state.store.create("image", status="ready", inspection=source, name="bios.qcow2")
        url = f"/api/images/{record['id']}/oci/shapes"
        body = {"oci": {"capabilities": {"Compute.Firmware": {"default_value": "BIOS", "values": ["BIOS"]}}},
                "platform_migration": {"enabled": True, "target": "vm", "boot_attachment": "paravirtualized",
                                       "network_attachment": "paravirtualized"}}
        result = client.post(url, json=body).json()
        assert result["shapes"] == [] and "virtio_scsi" in result["reason"]
        kernel["modules"] = ["virtio_scsi", "virtio_net"]
        app.state.store.update("image", record["id"], inspection=source)
        result = client.post(url, json=body).json()
        assert {"VM.Standard.E4.Flex", "VM.Standard.E5.Flex"} <= set(result["shapes"])
