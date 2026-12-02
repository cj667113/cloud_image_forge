from copy import deepcopy
import hashlib
import json
import tarfile
from unittest.mock import patch

import pytest

from forge.architecture import recipe_execution_blocker
from forge import kernel_kit_uek6
from forge.kernel_profile import KERNEL_VERSION, PROFILE, UEK6_PROFILE, hardware_errors, plan_installation
from forge.oci import OciConfig, compatibility_plan
from forge.oci_archive import shape_metadata
from forge.oci_shapes import resolve_shape_compatibility, shape_eligibility


FALLBACK = "2.6.18-398.el5"
E4 = "VM.Standard.E4.Flex"
E5 = "VM.Standard.E5.Flex"
OPTIONS = {"enabled": True, "source": "vm", "target": "vm", "strategy": "reconfigure", "kernel_profile": PROFILE,
           "boot_attachment": "paravirtualized", "network_attachment": "paravirtualized",
           "configure_network": True, "configure_serial_console": False}


def profile():
    settings = {"Compute.Firmware": "BIOS", "Storage.LocalDataVolumeType": "PARAVIRTUALIZED",
                "Storage.RemoteDataVolumeType": "PARAVIRTUALIZED", "Storage.ConsistentVolumeNaming": False,
                "Storage.ParaVirtualization.EncryptionInTransit": False}
    return OciConfig(capabilities={key: {"default_value": val} for key, val in settings.items()},
                     import_options={"shape_compatibility": [{"shape": E4}]},
                     guest={"prepare": False, "configure_serial_console": False, "configure_cloud_init": False})


def inspected(prepared=False):
    kernels = {FALLBACK: {"modules": ["virtio_blk", "virtio_net"]}}
    evidence = {"version": 1, "errors": [], "network_ready": prepared, "prepared": prepared,
                "text_menu_ready": prepared, "serial_console_ready": prepared, "module_index_ready": prepared,
                "pv_spinlock_init_skipped": prepared, "single_vcpu": prepared,
                "selected_kernel": KERNEL_VERSION if prepared else FALLBACK, "candidate_kernel": KERNEL_VERSION,
                "fallback_kernel": FALLBACK, **{key: "a" * 64 for key in (
                    "fallback_kernel_sha256", "fallback_menu_sha256", "fallback_initrd_sha256", "initrd_sha256", "modules_sha256")}}
    uek6 = {**evidence, "candidate_kernel": kernel_kit_uek6.VERSION,
            "selected_kernel": kernel_kit_uek6.VERSION if prepared else FALLBACK, "uek6_boot_args_ready": prepared}
    return {"boot": {"mode": "bios", "grub_legacy": {"device": "/dev/sda1"}, "supported_firmware": ["BIOS"]},
            "os": {"distro": "centos", "arch": "x86_64"}, "oci_evidence": {"version": 1, "os_version": {"major": 5}},
            "platform": {"kernels": kernels, "modern_kernel": evidence, "modern_kernel_uek6": uek6}}


def test_plans_preview_installation_without_modifying_fallback_and_require_selected_kernel_for_export():
    config, source = profile(), inspected()
    original = deepcopy(source)
    with patch("forge.storage.plan_mounts", return_value={"errors": []}):
        plan = compatibility_plan(source, config, platform_migration=OPTIONS)
        assert plan["ready_to_build"], plan["blockers"]
        assert set(row["shape"] for row in plan["shape_compatibility_resolution"]["effective_shapes"]) == {
            E4, "VM.Standard.E6.Flex"}
        assert not compatibility_plan(source, config, platform_migration=OPTIONS, project_platform=False)["ready_to_build"]
        after = inspected(prepared=True)
        checked = compatibility_plan(after, config, platform_migration=OPTIONS, project_platform=False)
        assert checked["ready_to_build"], checked["blockers"]
        # Later archive download validates the saved expansion without guest access.
        metadata = shape_metadata(config, checked["shape_compatibility_resolution"], "x86_64", platform_migration=OPTIONS)
        assert set(metadata["embedded_shapes"]) == {E4, "VM.Standard.E6.Flex"}
    assert source == original
    assert "lacks the virtio_scsi" in shape_eligibility(source, config)[E4]
    assert not resolve_shape_compatibility(source, config, OPTIONS, project_platform=False)["effective_shapes"]


@pytest.mark.parametrize("key,value", [
    ("prepared", None), ("errors", ["kernel digest mismatch"]), ("fallback_kernel", "another kernel"),
    ("selected_kernel", FALLBACK), ("candidate_kernel", FALLBACK), ("network_ready", False),
    ("text_menu_ready", False), ("module_index_ready", False), ("pv_spinlock_init_skipped", False), ("single_vcpu", False),
    ("modules_sha256", None), ("fallback_initrd_sha256", "invalid"),
])
def test_broken_installed_evidence_excludes_shapes(key, value):
    source = inspected(prepared=True)
    source["platform"]["modern_kernel"][key] = value
    assert all(shape_eligibility(source, profile(), OPTIONS, project_platform=False).values())


def test_export_requires_requested_sysv_console_and_legacy_recipes_can_leave_it_off():
    from forge.models import PlatformMigration

    config = profile()
    options = {**OPTIONS, "configure_serial_console": True}
    assert PlatformMigration.model_validate({k: v for k, v in OPTIONS.items() if k != "configure_serial_console"}).configure_serial_console
    assert not PlatformMigration.model_validate(OPTIONS).configure_serial_console
    source = inspected(prepared=True)
    source["platform"]["modern_kernel"]["serial_console_ready"] = False
    assert shape_eligibility(source, config, options, project_platform=False)[E4]
    assert shape_eligibility(source, config, OPTIONS, project_platform=False)[E4] is None
    assert shape_eligibility(source, config, options, project_platform=True)[E4] is None
    source["platform"]["modern_kernel"]["serial_console_error"] = "Missing /sbin/agetty"
    assert "agetty" in shape_eligibility(source, config, options, project_platform=True)[E4]


def test_pv_attachment_and_worker_guards():
    source, config = inspected(), profile()
    choices = shape_eligibility(source, config, OPTIONS)
    assert choices[E5] and choices[E4] is None and choices["VM.Standard.E6.Ax.Flex"] is None
    assert choices["BM.Standard.E5.192"] and choices["VM.Standard.A1.Flex"]
    config.capabilities["Network.AttachmentType"].values = ["PARAVIRTUALIZED", "ACCELERATEDPV"]
    assert all(shape_eligibility(source, config, OPTIONS).values())
    config = profile()
    assert all(shape_eligibility(source, config, dict(OPTIONS, strategy="preserve")).values())
    assert all(shape_eligibility(source, config, dict(OPTIONS, configure_network=False)).values())
    assert all(shape_eligibility(source, config, dict(OPTIONS, boot_attachment="ide")).values())
    with patch("forge.architecture.worker_arch", return_value="aarch64"):
        recipe = {"platform_migration": OPTIONS, "oci": config.model_dump()}
        assert not recipe_execution_blocker(source, recipe)
        assert recipe_execution_blocker(source, {**recipe, "packages_install": ["vim"]})
    source["os"]["arch"] = "aarch64"
    assert all(shape_eligibility(source, config, OPTIONS).values())


def test_import_archives_embed_bios_and_pv_capabilities_and_shape_limits(tmp_path):
    from forge.oci_archive import NATIVE_CAPABILITY_FORMAT, archive_download, write_archive
    from test_oci_archive import qcow

    source, config = inspected(prepared=True), profile()
    source["os"]["name"] = "CentOS 5.11"
    config.import_options.shape_compatibility[0].max_ocpus = 4
    resolution = resolve_shape_compatibility(source, config, OPTIONS, project_platform=False)
    disk = qcow(tmp_path / "image.qcow2")
    direct = tmp_path / "direct.oci"
    write_archive(direct, disk, config, source, lambda _: None, shape_resolution=resolution)
    artifact = {"path": str(disk), "size": disk.stat().st_size, "sha256": hashlib.sha256(disk.read_bytes()).hexdigest(),
                "architecture": "x86_64", "oci_archive_os": {"operating_system": "CentOS", "operating_system_version": "5.11"},
                "recipe": {"oci": config.model_dump(), "platform_migration": OPTIONS}, "shape_compatibility_resolution": resolution}
    download = archive_download(tmp_path / "cache", artifact, lambda _: pytest.fail("using recorded OS metadata"))
    for path in (direct, download):
        with tarfile.open(path) as archive:
            assert archive.extractfile("output.QCOW2").read() == disk.read_bytes()
            metadata = json.load(archive.extractfile("image_metadata.json"))
        assert metadata["operatingSystemVersion"] == "5.11"
        assert metadata["imageCapsFormatVersion"] == NATIVE_CAPABILITY_FORMAT
        assert metadata["externalLaunchOptions"]["launchOptionsSource"] == "PARAVIRTUALIZED"
        capabilities = json.loads(metadata["imageCapabilityData"])["capabilities"]
        for key, value in (("Compute.Firmware", "BIOS"), ("Compute.LaunchMode", "PARAVIRTUALIZED"),
                           ("Storage.BootVolumeType", "PARAVIRTUALIZED"), ("Network.AttachmentType", "PARAVIRTUALIZED")):
            assert capabilities[key]["values"] == [value] and capabilities[key]["defaultValue"] == value
        rows = metadata["additionalMetadata"]["shapeCompatibilities"]
        assert {row["internalShapeName"] for row in rows} == {E4, "VM.Standard.E6.Flex"}
        assert all(row["ocpuConstraints"]["max"] == 4 for row in rows)


def test_shape_picker_checks_legacy_kernel_profile_against_selected_parameters(tmp_path):
    from fastapi.testclient import TestClient
    from forge.config import Settings
    from forge.main import create_app

    app = create_app(Settings(data_dir=tmp_path))
    with TestClient(app) as client:
        record = app.state.store.create("image", name="centos5.qcow2", status="ready", inspection=inspected())
        url = f"/api/images/{record['id']}/oci/shapes"
        body = {"oci": profile().model_dump(), "platform_migration": OPTIONS, "row_limits": [{"min_ocpus": 127}]}
        matched = client.post(url, json=body)
        assert matched.status_code == 200
        assert E5 not in matched.json()["shapes"]
        assert E4 in matched.json()["shapes"] and E4 not in matched.json()["row_shapes"][0]
        both = client.post(url, json={**body, "boot_migration": {"enabled": True}}).json()
        assert not both["shapes"] and both["row_shapes"] == [[]] and "BIOS" in both["reason"]
        body["oci"]["capabilities"]["Storage.ParaVirtualization.EncryptionInTransit"]["default_value"] = True
        assert not client.post(url, json=body).json()["shapes"]

def test_uek6_preserves_legacy_workload_and_multicore_checks():
    source = inspected(prepared=True)
    options = {**OPTIONS, "kernel_profile": UEK6_PROFILE}
    config = profile().model_dump()
    assert not hardware_errors(source, options, config, require_prepared=True)
    e = source["platform"]["modern_kernel_uek6"]
    e["uek6_boot_args_ready"] = False
    assert any("vsyscall" in err for err in hardware_errors(source, options, config, require_prepared=True))
    source = inspected()
    # A validated UEK4 menu can be upgraded directly to UEK6.
    source["platform"]["modern_kernel_uek6"]["selected_kernel"] = KERNEL_VERSION
    with patch("forge.storage.plan_mounts", return_value={"errors": []}):
        plan = plan_installation(source, options, {"mount_policy":"auto", "blockers":[], "actions":[], "warnings":[]},
                                 "oci", config, None)
    assert plan["ready"] and plan["kernel_profile"] == UEK6_PROFILE and plan["initramfs_backend"] == "forge-uek6"
    assert not any("one vCPU" in warning for warning in plan["warnings"])
    assert "ext4" in plan["required_modules"]
