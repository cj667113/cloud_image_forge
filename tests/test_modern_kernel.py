import contextlib
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import tarfile
from unittest.mock import patch

import pytest

from forge import engine, kernel, kernel_kit as kit, kernel_kit_uek6 as kit6, modern_kernel as modern
from test_emulated_ide import EmulatedGuest
from test_legacy_virtio import BOOT, GRUB, INITRD, MENU, PARTITIONS, ROOT, VERSION


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Guest(EmulatedGuest):
    def read_file(self, path):
        return self.files[path]

    def selinux_relabel(self, contexts, path, force):
        assert self.is_file(contexts) and force
        self.relabeled_paths.append(path)

    def statns(self, path):
        info = super().statns(path)
        if path == modern.AGETTY:
            info["st_mode"] = 0o100755
        return info

    def inspect_get_distro(self, root):
        return "centos"

    def vfs_type(self, root):
        return "ext3"

    def pvs_full(self):
        return [{"pv_name": "/dev/sda2"}]

    def vgs_full(self):
        return [{"vg_name": "VolGroup00", "vg_fmt": "lvm2", "vg_sysid": ""}]

    def lvs_full(self):
        return [{"lv_name": "LogVol00", "lv_attr": "-wi-a-----", "origin": "", "mirror_log": "", "move_pv": ""}]

    def statvfs(self, path):
        return {"bavail": 1024*1024, "frsize": 4096}

    def checksums_out(self, algo, path, destination):
        hashes = [f"{sha(data)}  ./{name[len(path)+1:]}" for name, data in self.files.items()
                  if name.startswith(path + "/")]
        Path(destination).write_text("\n".join(hashes) + "\n")

    def mkdir(self, path):
        assert not self.exists(path)

    def tar_in(self, archive, destination, compress):
        with tarfile.open(archive) as tar:
            for entry in tar:
                self.files[destination + "/" + entry.name] = tar.extractfile(entry).read()

    def inspect(self):
        result = super().inspect()
        result["platform"]["modern_kernel"] = modern.inspect_modern_kernel(self, ROOT, PARTITIONS, BOOT)
        result["platform"]["modern_kernel_uek6"] = modern.inspect_modern_kernel(self, ROOT, PARTITIONS, BOOT, modern.UEK6_PROFILE)
        return result


def fake_kit(tmp_path, module, absolute=False):
    boot = {name: name.encode() for name in (module.KERNEL, module.CONFIG, module.SYSTEM_MAP, module.INITRD)}
    modules = {"modules.dep": b"kernel/virtio.ko:\nkernel/virtio_scsi.ko: kernel/virtio.ko\n",
               "kernel/virtio_scsi.ko": b"scsi", "kernel/virtio.ko": b"virtio"}
    if absolute:
        prefix = ("/lib/modules/" + module.VERSION + "/").encode()
        modules["modules.dep"] = modules["modules.dep"].replace(b"kernel/", prefix + b"kernel/")
    manifest = {"boot": {name: sha(data) for name, data in boot.items()},
                "modules": {name: sha(data) for name, data in modules.items()}}
    (tmp_path / "manifest.json").write_text(json.dumps(manifest))
    for name, data in boot.items():
        (tmp_path / name).write_bytes(data)
    with tarfile.open(tmp_path / "modules.tar.gz", "w:gz") as tar:
        for name, data in modules.items():
            path = tmp_path / name
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(data)
            tar.add(path, name)


@pytest.fixture
def guest(tmp_path, monkeypatch):
    g = Guest()
    g.relabeled_paths = []
    g.files[modern.AGETTY] = b"agetty"
    monkeypatch.setattr(modern, "KIT", tmp_path)
    fake_kit(tmp_path, kit)
    uek6 = tmp_path / "uek6"
    uek6.mkdir()
    fake_kit(uek6, kit6, absolute=True)
    monkeypatch.setattr(modern, "UEK6_KIT", uek6)
    monkeypatch.setattr(engine, "_guest", lambda *a, **kw: contextlib.nullcontext(g))
    monkeypatch.setattr(engine, "_roots", lambda guest: ROOT)
    monkeypatch.setattr(engine, "_mount", lambda *a: None)
    monkeypatch.setattr(engine.ImageEngine, "inspect", lambda *a, **kw: g.inspect())
    return g


def install(source, *, serial=False, profile=modern.PROFILE):
    return modern.prepare_modern_kernel("working.qcow2", source,
                                        {"strategy": "reconfigure", "kernel_profile": profile, "configure_network": True,
                                         "configure_serial_console": serial},
                                        {"actions": [], "blockers": []}, lambda msg: None)


def test_parallel_install_verifies_output_and_original_fallback(guest):
    source = guest.inspect()
    original = deepcopy(guest.files)
    receipt = install(source)
    info = receipt["modern_kernel"]
    assert receipt["verified"] and info["prepared"] and info["network_ready"]
    assert kernel.find_initrd(guest, kit.VERSION) == "/boot/" + kit.INITRD
    assert info["selected_kernel"] == kit.VERSION and info["fallback_kernel"] == VERSION
    assert guest.files[GRUB].startswith(original[GRUB].replace(b"default=0", b"default=1")
                                        .replace(b"hiddenmenu", modern.DISABLED_GRAPHICS.encode() + b"hiddenmenu"))
    assert guest.files[INITRD] == original[INITRD] and guest.files["/boot/vmlinuz-" + VERSION] == original["/boot/vmlinuz-" + VERSION]
    assert install(guest.inspect())["modern_kernel"] == info
    before = deepcopy(guest.files)
    with patch("forge.engine._run") as run, patch.object(guest, "upload", wraps=guest.upload) as upload:
        engine.ImageEngine()._customize(Path("work"), guest.inspect(), {}, lambda _: None)
        run.assert_not_called()
        assert [call.args[1] for call in upload.call_args_list] == ["/boot/" + kit.INITRD]
        assert guest.files == before
    guest.files[modern.MODULES + "/kernel/virtio_scsi.ko"] = b"wrong"
    after = guest.inspect()
    assert any("modules" in err for err in after["platform"]["modern_kernel"]["errors"])
    assert not modern.verify_modern_kernel(after, {}, {"blockers": []}, receipt)["verified"]


def test_repairs_only_an_intact_old_module_index(guest):
    install(guest.inspect())
    path = modern.MODULES + "/modules.dep"
    prefix = (modern.MODULES + "/").encode()
    installed = guest.files[path]
    assert installed.splitlines() == [prefix + b"kernel/virtio.ko:",
                                     prefix + b"kernel/virtio_scsi.ko: " + prefix + b"kernel/virtio.ko"]
    guest.files[path] = installed.replace(prefix, b"")
    before = deepcopy(guest.files)
    old = guest.inspect()
    assert not old["platform"]["modern_kernel"]["module_index_ready"]
    assert not modern.verify_modern_kernel(old, {}, {"blockers": []})["verified"]
    assert install(old)["modern_kernel"]["module_index_ready"]
    assert guest.files == {**before, path: installed}
    guest.files[path] = installed.replace(prefix, b"", 1)
    assert guest.inspect()["platform"]["modern_kernel"]["errors"]
    guest.files[path] = installed.replace(b"virtio_scsi.ko", b"foreign.ko")
    assert guest.inspect()["platform"]["modern_kernel"]["errors"]


@pytest.mark.parametrize("mutation", ["collision", "blacklist", "symlink", "space", "rootfs", "thin", "arguments", "fallback"])
def test_source_checks_fail_closed(guest, monkeypatch, mutation):
    if mutation == "collision":
        guest.files["/boot/" + kit.KERNEL] = b"unrelated"
    elif mutation == "blacklist":
        guest.files[modern.MODPROBE] += b"blacklist virtio-scsi\n"
    elif mutation == "symlink":
        guest.symlinks.add("/lib/modules")
    elif mutation == "space":
        monkeypatch.setattr(guest, "statvfs", lambda path: {"bavail": 1, "frsize": 4096})
    elif mutation == "rootfs":
        monkeypatch.setattr(guest, "vfs_type", lambda root: "ext4")
    elif mutation == "thin":
        monkeypatch.setattr(guest, "pvs_full", lambda: [{"pv_name": "/dev/mapper/cryptvol"}])
    elif mutation == "arguments":
        guest.files[GRUB] = guest.files[GRUB].replace(b" ro root=", b" ro init=/bin/sh root=")
    else:
        del guest.files[INITRD]
    assert guest.inspect()["platform"]["modern_kernel"]["errors"]


def test_revalidate_before_any_write(guest):
    source = guest.inspect()
    guest.files[modern.IFCFG] = guest.files[modern.IFCFG].replace(b"00:11:22", b"01:11:22")
    original = deepcopy(guest.files)
    with pytest.raises(engine.EngineError, match="after planning"):
        install(source)
    assert guest.files == original


def test_refuses_modified_selected_grub_stanza():
    _, _, _, menu = modern._boot_menu(MENU, 1, "/boot", ROOT)
    _, prepared, _, checked = modern._boot_menu(menu, 1, "/boot", ROOT)
    assert prepared and checked == menu
    assert menu.count("udevtimeout=30") == 1
    with pytest.raises(ValueError):
        modern._boot_menu(menu.replace("/" + kit.INITRD, "/old.img"), 1, "/boot", ROOT)


@pytest.mark.parametrize("serial", [False, True])
@pytest.mark.parametrize("blacklist_present", [False, True])
def test_rebuild_adds_e5_workaround_only_to_managed_kernel(guest, serial, blacklist_present):
    expected = install(guest.inspect(), serial=serial)["modern_kernel"]
    menu = guest.files[GRUB]
    arguments = modern.KVM_BOOT_ARGS.encode()
    assert menu.count(arguments) == 1
    assert arguments in next(line for line in menu.splitlines() if kit.KERNEL.encode() in line)
    assert not any(arg.encode() in menu.split(b"title Forge UEK4", 1)[0]
                   for arg in (modern.KVM_SPINLOCK_ARG, modern.SINGLE_VCPU_ARG))
    old_arguments = b" " + modern.KVM_SPINLOCK_ARG.encode() if blacklist_present else b""
    guest.files[GRUB] = menu.replace(b" " + arguments, old_arguments)
    old = guest.inspect()
    assert old["platform"]["modern_kernel"]["pv_spinlock_init_skipped"] is blacklist_present
    assert not old["platform"]["modern_kernel"]["single_vcpu"]
    assert not modern.verify_modern_kernel(old, {}, {"blockers": []})["verified"]
    assert install(old, serial=serial)["modern_kernel"] == expected
    assert guest.files[GRUB] == menu
    guest.files[GRUB] = menu.replace(b"nr_cpus=1", b"nr_cpus=2")
    assert guest.inspect()["platform"]["modern_kernel"]["errors"]


@pytest.mark.parametrize("serial", [False, True])
def test_repairs_headless_boot_on_old_uek4_export(guest, serial):
    guest.files[GRUB] = guest.files[GRUB].replace(b"hiddenmenu", b"splashimage=(hd0,0)/grub/splash.xpm.gz\nhiddenmenu")
    old_fallback = guest.files[GRUB].split(b"\ntitle ", 1)[1]
    guest.files["/etc/securetty"] = b"tty1\n"
    baseline = install(guest.inspect())["modern_kernel"]
    # A saved export has the same kernel and fallback, but active graphical
    # globals, no serial directives and no SysV login on ttyS0.
    guest.files[GRUB] = guest.files[GRUB].replace(modern.DISABLED_GRAPHICS.encode(), b"")
    source = guest.inspect()
    assert not source["platform"]["modern_kernel"]["text_menu_ready"]
    assert not modern.verify_modern_kernel(source, {}, {"blockers": []})["verified"]
    fallback_inittab = guest.files[modern.INITTAB]
    receipt = install(source, serial=serial)
    menu = guest.files[GRUB]
    assert receipt["modern_kernel"]["text_menu_ready"]
    assert receipt["modern_kernel"]["fallback_menu_sha256"] == baseline["fallback_menu_sha256"]
    assert b"\ntitle " + old_fallback in menu and not modern.GRUB_GRAPHICS.search(menu.decode())
    assert guest.files["/etc/securetty"] == b"tty1\n"
    assert receipt["modern_kernel"]["serial_console_ready"] is serial
    assert (modern.GRUB_SERIAL.encode() in menu and modern.KERNEL_SERIAL.encode() in menu) is serial
    if serial:
        assert b"console=ttyS0,115200n8 console=tty1\n" in menu
    assert (modern.SERIAL_GETTY.encode() in guest.files[modern.INITTAB]) is serial
    saved = deepcopy(guest.files)
    install(guest.inspect(), serial=serial)
    assert guest.files == saved
    if serial:
        guest.files[modern.INITTAB] = fallback_inittab
        assert not modern.verify_modern_kernel(guest.inspect(), {"configure_serial_console": True}, {"blockers": []}, receipt)["verified"]


def test_serial_getty_conflicts_do_not_change_guest_policy(guest):
    guest.files[modern.INITTAB] += b"S0:2345:respawn:/sbin/custom-getty ttyS0\n"
    before = deepcopy(guest.files)
    with pytest.raises(engine.EngineError, match="existing ttyS0 login entry"):
        install(guest.inspect(), serial=True)
    assert guest.files == before
    assert install(guest.inspect(), serial=False)["verified"]


def test_reject_unpinned_package_before_extraction(tmp_path):
    (tmp_path / "ol6.rpm").write_bytes(b"other kernel")
    with pytest.raises(ValueError, match="SHA-256"):
        kit.packages(tmp_path, download=False)

@pytest.mark.parametrize("prior_kernel", ["stock", "uek4", "standalone"])
def test_uek6_installs_and_upgrades_boot_menu_preserving_original_kernel(guest, prior_kernel):
    import re

    key = "modern_kernel_uek6"
    profile = modern.UEK6_PROFILE
    guest.files["/etc/selinux/config"] = b"SELINUX=enforcing\nSELINUXTYPE=targeted\n"
    guest.files["/etc/selinux/targeted/contexts/files/file_contexts"] = b"contexts"
    original = deepcopy(guest.files)
    if prior_kernel != "stock":
        install(guest.inspect(), serial=True)
        prior_menu = guest.files[GRUB]
        if prior_kernel == "standalone":
            install(guest.inspect(), profile=profile, serial=True)
            menu = guest.files[GRUB].decode()
            stanza = menu[menu.rindex("title Forge UEK6"):]
            stanza = re.sub(r"^title [^\n]+", "title " + modern.STANDALONE_UEK6, stanza)
            recovery = re.sub(rb"^title Forge UEK4 [^\n]+", ("title " + modern.STANDALONE_RECOVERY).encode(),
                              prior_menu, flags=re.M)
            guest.files[GRUB] = recovery.replace(b"default=1", b"default=2") + stanza.encode()
    source = guest.inspect()
    info = source["platform"][key]
    assert not info["errors"] and info["prepared"] == (prior_kernel == "standalone")
    assert info["selected_kernel"] == {"stock": VERSION, "uek4": kit.VERSION, "standalone": kit6.VERSION}[prior_kernel]
    # Upgrade existing configured serial even if no further change was requested.
    result = install(source, profile=profile, serial=prior_kernel == "stock")
    assert result["verified"] and result[key]["selected_kernel"] == kit6.VERSION and result[key]["uek6_boot_args_ready"]
    menu = guest.files[GRUB]
    assert b"default=1" in menu and b"title Forge UEK6" in menu and b"vsyscall=emulate" in menu
    assert b"nr_cpus=1" not in menu and b"initcall_blacklist" not in menu and b"console=ttyS0" in menu
    for path in (INITRD, "/boot/vmlinuz-" + VERSION, "/etc/selinux/config"):
        assert guest.files[path] == original[path]
    assert "/boot/" + kit6.KERNEL in guest.relabeled_paths
    saved = deepcopy(guest.files)
    install(guest.inspect(), profile=profile, serial=True)
    assert guest.files == saved
    guest.files[GRUB] = menu.replace(b"vsyscall=emulate", b"vsyscall=none")
    assert guest.inspect()["platform"][key]["errors"]
    guest.files[GRUB] = menu
    guest.files["/lib/modules/" + kit6.VERSION + "/modules.dep"] = b"kernel/foreign.ko:\n"
    assert guest.inspect()["platform"][key]["errors"]
