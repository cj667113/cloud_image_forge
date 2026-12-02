from contextlib import nullcontext
from hashlib import sha256
import json
from pathlib import Path
from unittest.mock import Mock

import pytest

from forge import native_el5
from forge.uefi import GIB, MIB, _fstab_with_esp


def test_appended_native_esp_preserves_source_space_and_aligns_oci_capacity():
    for size in (20 * GIB, 20 * GIB + 512):
        layout = native_el5._append_layout({
            "partition_table": "msdos", "sector_size": 512, "free_slot": 3, "disk_size": size,
        })
        assert layout["esp_device"] == "/dev/sda3"
        assert layout["start_sector"] * 512 >= size
        assert layout["start_sector"] * 512 % MIB == 0
        assert (layout["end_sector"] - layout["start_sector"] + 1) * 512 == 512 * MIB
        assert layout["disk_size_after"] == 21 * GIB


@pytest.mark.parametrize("change", [
    {"partition_table": "gpt"}, {"free_slot": None}, {"sector_size": 4096}, {"disk_size": 2048 * GIB},
])
def test_unsupported_native_esp_layout(change):
    layout = {"partition_table": "msdos", "sector_size": 512, "free_slot": 3, "disk_size": 20 * GIB}
    with pytest.raises(ValueError):
        native_el5._append_layout({**layout, **change})


def test_native_efi_entry_binds_filesystem_and_root_to_imported_disk():
    entry = native_el5._efi_config("AB01-0123", "/dev/VolGroup00/LogVol00").decode()
    assert "--fs-uuid --set=root AB01-0123" in entry
    assert "root=/dev/VolGroup00/LogVol00" in entry
    assert "forge_ibft=1" in entry and "vsyscall=emulate" in entry
    assert native_el5.kit.NATIVE_INITRD in entry
    assert "nr_cpus=" not in entry
    for fat, root in [("bad", "/dev/vg/root"), ("AB01-0123", "/dev/vg/root\nboot")]:
        with pytest.raises(ValueError):
            native_el5._efi_config(fat, root)


def test_native_esp_skips_el5_fat_fsck_but_retains_other_mounts():
    original = "UUID=old / ext3 defaults 1 1\n"
    result = _fstab_with_esp(original, "AB01-0123", fsck=False)
    assert result == original + "UUID=AB01-0123 /boot/efi vfat umask=0077 0 0\n"
    assert _fstab_with_esp(result, "AB01-0123", fsck=False) == result
    assert _fstab_with_esp(original, "AB01-0123").endswith("umask=0077 0 2\n")


def test_existing_native_esp_accepts_verified_uuid_or_forge_label():
    line = " /boot/efi vfat umask=0077 0 0"
    for value in ("UUID=ab01-0123", "LABEL=FORGE_EFI"):
        assert native_el5._valid_esp_mount(value + line, "AB01-0123", "FORGE_EFI")
    assert not native_el5._valid_esp_mount("LABEL=FORGE_EFI" + line, "AB01-0123", "different")
    assert not native_el5._valid_esp_mount("UUID=0000-0001" + line, "AB01-0123", "FORGE_EFI")
    assert not native_el5._valid_esp_mount(("UUID=AB01-0123" + line + "\n") * 2, "AB01-0123", "FORGE_EFI")


@pytest.mark.parametrize("hardware,expected", [
    ({"blacklisted_modules": ["libiscsi_tcp"]}, "libiscsi_tcp"),
    ({"modern_kernel_uek6": {"serial_console_error": "Conflicting ttyS0 getty."}}, "Conflicting ttyS0"),
])
def test_native_eligibility_checks_boot_dependencies_and_serial(hardware, expected, monkeypatch):
    monkeypatch.setattr(native_el5, "evidence_errors", lambda *args, **kwargs: [])
    result = native_el5.inspect_native(None, {"platform": hardware}, {"errors": []})
    assert expected in result["errors"][0]


@pytest.fixture(params=sorted(native_el5.PREVIOUS_NATIVE_INITRDS))
def installed_esp(tmp_path, monkeypatch, request):
    from forge import el5_bm_handover, engine

    kit = native_el5.kit
    esp = native_el5.ESP
    uuid = "AB01-0123"
    root = "/dev/vg/root"
    blobs = {kit.EFI_LOADER: b"signed loader", kit.KERNEL: b"kernel", kit.NATIVE_INITRD: b"new initrd"}
    for name, data in blobs.items():
        (tmp_path / name).write_bytes(data)
    manifest = {"boot": {kit.KERNEL: sha256(blobs[kit.KERNEL]).hexdigest()},
                "bare_metal": {name: sha256(blobs[name]).hexdigest() for name in (kit.EFI_LOADER, kit.NATIVE_INITRD)}}
    (tmp_path / "manifest.json").write_text(json.dumps(manifest))
    monkeypatch.setattr(native_el5, "KIT", tmp_path)
    monkeypatch.setattr(native_el5, "evidence_errors", lambda *args, **kwargs: [])
    monkeypatch.setattr(native_el5, "_pe_application", lambda *args: {"architecture": "x86_64"})
    monkeypatch.setattr(el5_bm_handover, "inspect_handover", lambda g: {"ready": True, "prepared": True, "errors": []})

    layout = {"partition_table": "msdos", "partitions": [{"number": 3, "type": 0xef, "device": "/dev/sda3",
                                                         "uuid": uuid, "fat32": True}], "errors": []}
    inspection = {"platform": {"modern_kernel_uek6": {"serial_console_ready": True}},
                  "os": {"root": root}, "boot": {"supported_firmware": ["BIOS", "UEFI_64"]},
                  "uefi_migration": {"layout": layout}}
    files = {esp + path: blobs[name] for path, (name, _) in native_el5._assets().items()}
    files.update({esp + path: native_el5._efi_config(uuid, root) for path in native_el5.EFI_CONFIGS})
    files["/etc/fstab"] = f"UUID={uuid} /boot/efi vfat umask=0077 0 0\n".encode()
    files[esp + native_el5.NATIVE_INITRD_PATH] = b"previous initrd"
    g = Mock()
    g.mountpoints.return_value = {"/dev/sda3": esp}
    g.vfs_label.return_value = "FORGE_EFI"
    g.is_symlink.return_value = False
    g.is_file.side_effect = files.__contains__
    g.filesize.side_effect = lambda path: len(files[path])
    g.pread.side_effect = lambda path, size, off: files[path][off:off + size]
    g.read_file.side_effect = files.__getitem__
    g.checksum.side_effect = lambda algo, path: (request.param if files[path] == b"previous initrd"
                                                 else sha256(files[path]).hexdigest())
    g.mktemp.return_value = esp + "/EFI/forge/initrd-ABCDEF"
    g.upload.side_effect = lambda src, dst: files.update({dst: Path(src).read_bytes()})
    g.rename.side_effect = lambda src, dst: files.update({dst: files.pop(src)})
    g.rm_f.side_effect = lambda path: files.pop(path, None)
    monkeypatch.setattr(engine, "_guest", lambda *args, **kwargs: nullcontext(g))
    monkeypatch.setattr(engine, "_mount", lambda guest, root, readonly: None)
    monkeypatch.setattr(engine, "_roots", lambda guest: root)
    monkeypatch.setattr(native_el5, "inspect_layout", lambda guest: layout)
    def inspect(*args, **kwargs):
        return {**inspection, "platform": {**inspection["platform"],
                native_el5.KEY: native_el5.inspect_native(g, inspection, layout)}}
    monkeypatch.setattr(engine.ImageEngine, "inspect", inspect)
    return g, files, inspect


def test_only_prior_forge_initrd_is_updated_on_existing_esp(installed_esp):
    g, files, inspect = installed_esp
    inspection = inspect()
    native = inspection["platform"][native_el5.KEY]
    assert native["update_initrd"] and not native["prepared"] and not native["errors"]
    options = {"kernel_profile": native_el5.PROFILE, "target": "bare_metal", "boot_attachment": "iscsi",
               "network_attachment": "vfio", "nic_driver": "mlx5_core"}
    before = files.copy()
    plan = {"blockers": []}
    result = native_el5.prepare_native("working.qcow2", inspection, options, plan, lambda message: None)
    assert result["verified"] and result[native_el5.KEY]["prepared"] and "added_esp" not in result
    assert files == {**before, native_el5.ESP + native_el5.NATIVE_INITRD_PATH: b"new initrd"}
    g.remount.assert_called_once_with(native_el5.ESP, rw=True)
    retry = native_el5.prepare_native("working.qcow2", inspect(), options, plan, lambda message: None)
    assert retry["verified"] and g.upload.call_count == 2
    assert files == {**before, native_el5.ESP + native_el5.NATIVE_INITRD_PATH: b"new initrd"}


def test_existing_native_esp_upgrades_recognized_network_handover(installed_esp, monkeypatch):
    from forge import el5_bm_handover

    g, files, inspect = installed_esp
    files[native_el5.ESP + native_el5.NATIVE_INITRD_PATH] = b"new initrd"
    previous = {"ready": True, "prepared": False, "errors": [], "upgrade_available": True}
    current = {"ready": True, "prepared": True, "errors": []}
    state = [previous]
    monkeypatch.setattr(el5_bm_handover, "inspect_handover", lambda guest: state[0])
    def upgrade(guest, expected):
        assert guest is g and expected == previous
        state[0] = current
    monkeypatch.setattr(el5_bm_handover, "install_handover", upgrade)
    snapshot = inspect()
    assert snapshot["platform"][native_el5.KEY]["update_handover"]
    options = {"kernel_profile": native_el5.PROFILE, "target": "bare_metal", "boot_attachment": "iscsi",
               "network_attachment": "vfio", "nic_driver": "mlx5_core"}
    result = native_el5.prepare_native("working.qcow2", snapshot, options, {"blockers": []}, lambda message: None)
    assert result["verified"] and result[native_el5.KEY]["handover"] == current
    g.upload.assert_called_once()
    state[0] = {"ready": True, "prepared": False, "errors": []}
    assert inspect()["platform"][native_el5.KEY]["errors"]


def test_old_e5_menu_is_upgraded_and_partial_banner_updates_are_retryable(installed_esp):
    g, files, inspect = installed_esp
    options = {"kernel_profile": native_el5.PROFILE, "target": "bare_metal", "boot_attachment": "iscsi",
               "network_attachment": "paravirtualized", "nic_driver": None}
    old = native_el5._efi_config("AB01-0123", "/dev/vg/root", legacy_banner=True)
    current = native_el5._efi_config("AB01-0123", "/dev/vg/root")
    paths = [native_el5.ESP + path for path in native_el5.EFI_CONFIGS]
    files.update(dict.fromkeys(paths, old))
    g.write.side_effect = lambda path, data: files.update({path: data})
    snapshot = inspect()
    assert snapshot["platform"][native_el5.KEY]["update_efi_config"]
    files[paths[0]] = current  # Simulate interruption between the two atomic renames.
    assert inspect()["platform"][native_el5.KEY]["update_efi_config"]
    result = native_el5.prepare_native("working.qcow2", inspect(), options, {"blockers": []}, lambda message: None)
    assert result["verified"] and result[native_el5.KEY]["prepared"]
    assert all(files[path] == current for path in paths)


def test_old_inspection_projects_only_the_available_worker_nic_drivers(tmp_path, monkeypatch):
    monkeypatch.setattr(native_el5, "KIT", tmp_path)
    kit = native_el5.kit
    (tmp_path / kit.NATIVE_INITRD).write_bytes(b"mock kit")
    (tmp_path / "manifest.json").write_text(json.dumps({
        "bare_metal": {kit.NATIVE_INITRD: sha256(b"mock kit").hexdigest()},
        "bare_metal_nic_drivers": ["mlx5_core", "virtio_net", "i40e", "ixgbe"]}))
    inspection = {"platform": {native_el5.KEY: {"version": 1, "errors": [], "prepared": False},
                               "blacklisted_modules": ["mdio", "mlxfw"]}}
    assert native_el5.available_nics(inspection, project=True) == ["i40e", "virtio_net"]
    assert native_el5.available_nics(inspection, project=False) == ["virtio_net"]
    assert native_el5._required_modules({"network_attachment": "vfio", "nic_driver": "i40e"})[0] == "i40e"
    assert "mlx5_core" not in native_el5._required_modules({"network_attachment": "paravirtualized"})


@pytest.mark.parametrize("changed", [native_el5.NATIVE_INITRD_PATH, "/EFI/BOOT/BOOTX64.EFI",
                                     "/EFI/forge/" + native_el5.kit.KERNEL, *native_el5.EFI_CONFIGS])
def test_changed_efi_assets_block_update_before_writing(installed_esp, changed):
    g, files, inspect = installed_esp
    inspection = inspect()
    files[native_el5.ESP + changed] = b"custom contents"
    assert inspect()["platform"][native_el5.KEY]["errors"]
    with pytest.raises(ValueError, match="boot chain changed"):
        native_el5.prepare_native("working.qcow2", inspection, {}, {}, lambda message: None)
    g.remount.assert_not_called()
    g.upload.assert_not_called()


def test_damaged_staged_initrd_keeps_prior_one(installed_esp):
    g, files, inspect = installed_esp
    before = files.copy()
    g.upload.side_effect = lambda src, dst: files.update({dst: b"partial upload"})
    with pytest.raises(ValueError, match="failed verification"):
        native_el5.prepare_native("working.qcow2", inspect(), {}, {}, lambda message: None)
    assert files == before
    g.rename.assert_not_called()
