"""Exercise the native build script with the two Debian initramfs providers."""
from pathlib import Path
import subprocess

import pytest


@pytest.mark.parametrize("owner,expected", [("dracut", "dracut"), ("initramfs-tools", "update-initramfs")])
def test_debian_generator_follows_installed_provider(tmp_path, owner, expected):
    boot = tmp_path / "boot"
    boot.mkdir()
    (boot / "vmlinuz-7.0").touch()
    (boot / "vmlinuz-0-rescue-backup").touch()
    debian_version = tmp_path / "debian_version"
    debian_version.touch()
    bins = tmp_path / "bin"
    bins.mkdir()
    commands = {
        "dpkg-query": 'test "$1" = -S && echo "$OWNER: /usr/sbin/update-initramfs"',
        "update-initramfs": 'echo "update-initramfs $*" >> "$RECORD"; echo image > "$BOOT/initrd.img-$3"',
        "dracut": '''if [ "$1" = --help ]; then echo --no-hostonly-cmdline; exit 0; fi
echo "dracut $*" >> "$RECORD"
for arg; do case "$arg" in "$BOOT"/*) echo image > "$arg";; esac; done''',
    }
    for command, body in commands.items():
        path = bins / command
        path.write_text("#!/bin/sh\n" + body + "\n")
        path.chmod(0o755)
    script = (Path(__file__).resolve().parents[1] / "forge/rebuild_initramfs.sh").read_text()
    script = script.replace("/boot/", str(boot) + "/").replace("/etc/debian_version", str(debian_version))
    record = tmp_path / "calls"
    subprocess.run(["/bin/sh", "-s"], input=script, text=True, check=True, env={
        "PATH": f"{bins}:/usr/bin:/bin", "OWNER": owner, "RECORD": str(record), "BOOT": str(boot)})
    assert record.read_text().splitlines() == [
        (f"dracut --force --no-hostonly --no-hostonly-cmdline {boot}/initrd.img-7.0 7.0"
         if expected == "dracut" else "update-initramfs -c -k 7.0")]
