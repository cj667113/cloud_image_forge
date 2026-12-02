import hashlib
import os
from pathlib import Path
import subprocess

import pytest

from forge import el5_bm_handover as bm


class Guest:
    def __init__(self):
        iface = b"#!/bin/bash\nsource_config\necho stock\n"
        service = b'#!/bin/sh\nstart() {\n\tdaemon iscsid\n}\ncase "$1" in\nstop) exit 2 ;;\nesac\n'
        self.files = {bm._NETWORK_FUNCTIONS: ("need_config () {\n" + bm._LOOKUP + "}\n").encode(),
                      bm._NETWORK: ("#!/bin/bash\n" + bm._LOOPBACK).encode(),
                      bm._DHCLIENT_SCRIPT: b'#!/bin/bash\necho stock dhclient\n',
                      bm._IFUP: iface, bm._IFDOWN: iface, bm._ISCSID: service, bm._ISCSI: service,
                      "/etc/inittab": b"id:5:initdefault:\n", "/etc/iscsi/initiatorname.iscsi": b"InitiatorName=local\n"}
        self.writes = []
        self.links = {"/etc/rc.d/rc5.d/S07iscsid": bm._ISCSID}

    def is_file(self, path):
        return path in self.files

    def exists(self, path):
        return path in self.files or path in self.links

    def is_symlink(self, path):
        return path in self.links

    def filesize(self, path):
        return len(self.files[path])

    def pread(self, path, size, offset):
        return self.files[path][offset:offset+size]

    def glob_expand(self, pattern):
        from fnmatch import fnmatch
        return [name for name in self.links if fnmatch(name, pattern)]

    def realpath(self, path):
        return self.links[path]

    def statns(self, path):
        return {"st_mode": 0o100755, "st_nlink": 1}

    def write(self, path, content):
        self.writes.append(path)
        self.files[path] = content


def test_handover_revalidates_all_scripts_and_is_idempotent(monkeypatch):
    g = Guest()
    hashes = {path: hashlib.sha256(g.files[path]).hexdigest() for path in bm._EDITS}
    monkeypatch.setattr(bm, "_ORIGINAL_HASHES", hashes)
    before = bm.inspect_handover(g)
    assert before["ready"] and not before["prepared"] and not g.writes
    g.files[bm._ISCSID] += b"# custom startup\n"
    assert bm.inspect_handover(g)["errors"]
    with pytest.raises(ValueError):
        bm.install_handover(g, before)
    assert not g.writes
    g.files[bm._ISCSID] = g.files[bm._ISCSI]
    after = bm.install_handover(g, before)
    assert after["ready"] and after["prepared"] and set(g.writes) == {*bm._EDITS, bm._DHCLIENT_CONF}
    g.writes.clear()
    assert bm.install_handover(g, after) == after and not g.writes
    assert g.files["/etc/iscsi/initiatorname.iscsi"] == b"InitiatorName=local\n"
    g.files[bm._IFUP] = g.files[bm._IFUP].replace(b"forge_ibft=1", b"forge_ibft=0")
    assert bm.inspect_handover(g)["errors"]


def test_handover_upgrades_an_existing_managed_image_only(monkeypatch):
    g = Guest()
    original = dict(g.files)
    hashes = {path: hashlib.sha256(g.files[path]).hexdigest() for path in bm._EDITS}
    monkeypatch.setattr(bm, "_ORIGINAL_HASHES", hashes)
    for path, replacements in bm._OLD_EDITS.items():
        for old, new in replacements:
            g.files[path] = g.files[path].replace(old.encode(), new.encode(), 1)
    saved = g.files[bm._IFUP]
    g.files[bm._IFUP] = original[bm._IFUP]
    assert not bm.inspect_handover(g).get("upgrade_available")
    g.files[bm._IFUP] = saved
    g.files[bm._DHCLIENT_CONF] = b'request unknown-option;'
    assert bm.inspect_handover(g)["errors"]
    del g.files[bm._DHCLIENT_CONF]
    before = bm.inspect_handover(g)
    assert before["upgrade_available"] and not before["prepared"]
    assert bm.install_handover(g, before)["prepared"]
    assert set(g.writes) == {bm._IFUP, bm._IFDOWN, bm._NETWORK, bm._DHCLIENT_SCRIPT, bm._DHCLIENT_CONF}


def test_first_shared_nic_release_upgrades_only_its_exact_hooks(monkeypatch):
    g = Guest()
    original = dict(g.files)
    monkeypatch.setattr(bm, "_ORIGINAL_HASHES", {p: hashlib.sha256(original[p]).hexdigest() for p in bm._EDITS})
    assert bm.install_handover(g)["prepared"]
    for path in bm._PREVIOUS_INSERTIONS:
        anchor = bm._EDITS[path][0][0].encode()
        previous = b"# earlier shared-VNIC hook\n"
        g.files[path] = original[path].replace(anchor, anchor + previous, 1)
        digest = hashlib.sha256(g.files[path]).hexdigest()
        monkeypatch.setitem(bm._PREVIOUS_INSERTIONS, path, (digest, len(previous)))
    before = bm.inspect_handover(g)
    assert before["upgrade_available"] and not before["prepared"]
    g.files[bm._NETWORK] += b"# custom edit\n"
    assert bm.inspect_handover(g)["errors"]
    g.files[bm._NETWORK] = g.files[bm._NETWORK].removesuffix(b"# custom edit\n")
    g.writes.clear()
    assert bm.install_handover(g, before)["prepared"]
    assert set(g.writes) == {bm._NETWORK, bm._DHCLIENT_SCRIPT}


def isolated(fragment, base):
    for absolute, local in (("/proc/cmdline", "cmdline"), ("/dev/.forge-ibft-mac", "saved-mac"),
                            ("/dev/.forge-ibft-dhcp", "lease"), ("/dev/ttyS0", "ttyS0"),
                            ("/sbin/ip ", "ip "), ("/sbin/dhclient-script", "dhclient-script"),
                            ("/sbin/dhclient ", "dhclient "), ("/etc/resolv.conf", "resolv.conf"),
                            ("/sys/class/net", "net"), ("/var/run", "run"),
                            ("/sys/firmware/ibft/initiator/initiator-name", "fwname"),
                            ("/etc/init.d/iscsid", "iscsid"), ("/sys/fs/selinux/enforce", "enforcing"),
                            ("/selinux/enforce", "enforcing")):
        fragment = fragment.replace(absolute, str(base/local))
    return fragment


@pytest.mark.parametrize("verb", ["ifup", "ifdown"])
def test_firmware_nic_and_management_dhcp_are_separate(tmp_path, verb):
    script = tmp_path / verb
    shell = ('#!/bin/bash\nif [[ "$1" = /* ]]; then . "$1"; else DEVICE="$1"; fi\n'
             'BOOTPROTO=dhcp; REALDEVICE="$DEVICE"\n' + isolated(bm._SHARED_INTERFACE, tmp_path)
             + '\necho "stock $DEVICE"\n')
    script.write_text(shell)
    script.chmod(0o755)
    def run(*args, check=True):
        return subprocess.run([str(script), *args], cwd=tmp_path, text=True, capture_output=True, check=check)

    for name, address in (("eth0", "52:54:00:12:34:56"), ("eth1", "52:54:00:ab:cd:ef")):
        d = tmp_path / "net" / name
        d.mkdir(parents=True)
        (d/"type").write_text("1\n")
        (d/"address").write_text(address + "\n")
        (d/"device").mkdir()
    (tmp_path/"cmdline").write_text("root=/dev/vg/lv forge_ibft=1 console=ttyS0")
    (tmp_path/"saved-mac").write_text("52:54:00:12:34:56\n")
    assert not run("eth0").stdout
    assert run("eth0", "boot").stdout == "stock eth1\n"
    contents = (tmp_path/"run"/"forge-ibft"/"ifcfg-eth1").read_text()
    lookup = 'set -- eth1; ' + isolated(bm._RUNTIME_CONFIG, tmp_path) + '\n'
    assert subprocess.check_output(["bash", "-c", "find_cfg() { " + lookup + "}; find_cfg; echo \"$CONFIG\""], text=True).strip() == str(tmp_path/"run"/"forge-ibft"/"ifcfg-eth1")
    assert "DEVICE=eth1\n" in contents and "NOZEROCONF=yes\n" in contents
    assert run("eth1", "boot").stdout == "stock eth1\n"
    (tmp_path/"lease").write_text("10.0.2.15\n10.0.2.2\n10.0.2.3\n")
    assert not run("eth0", "boot").stdout
    (tmp_path/"lease").unlink()
    (tmp_path/"ifcfg-eth1").write_text("ONBOOT=no\n")
    assert not run("eth0", "boot").stdout
    (tmp_path/"saved-mac").write_text("unknown\n")
    assert run("eth0", "boot", check=False).returncode == 1
    (tmp_path/"cmdline").write_text("root=/dev/vg/lv vsyscall=emulate")
    assert run("eth0", "boot").stdout == "stock eth0\n"


def test_iscsi_session_survives_restart_and_adopts_firmware_initiator(tmp_path):
    (tmp_path/"cmdline").write_text("forge_ibft=1")
    (tmp_path/"fwname").write_text("iqn.2026-12.example:firmware\n")
    (tmp_path/"run").mkdir()
    script = tmp_path/"service"
    script.write_text("#!/bin/bash\nstatus() { return 0; }; daemon() { echo \"$*\"; };\n" +
                      isolated(bm._KEEP_SESSION, tmp_path) + "\nstart() {\n" + isolated(bm._DAEMON, tmp_path) +
                      '\n}; case "$1" in start) start ;; *) echo "stock $1" ;; esac\n')
    for verb in ("stop", "restart", "condrestart"):
        r = subprocess.run(["bash", str(script), verb], text=True, capture_output=True, check=True)
        assert "stock" not in r.stdout and not (tmp_path/"run"/"forge-ibft-initiatorname.iscsi").exists()
    result = subprocess.run(["bash", str(script), "start"], text=True, capture_output=True, check=True)
    assert result.stdout.startswith("iscsid -i ")
    path = Path(result.stdout.rstrip().split()[-1])
    assert path.read_text() == "InitiatorName=iqn.2026-12.example:firmware\n"
    assert path.stat().st_mode & 0o777 == 0o600
    (tmp_path/"cmdline").write_text("vsyscall=emulate")
    assert subprocess.check_output(["bash", str(script), "stop"], text=True) == "stock stop\n"
    assert subprocess.check_output(["bash", str(script), "start"], text=True) == "iscsid\n"


def test_shared_vnic_owns_only_its_default_and_renews_the_boot_lease(tmp_path):
    mac = "52:54:00:12:34:56"
    (tmp_path / "cmdline").write_text("forge_ibft=1\n")
    (tmp_path / "saved-mac").write_text(mac + "\n")
    (tmp_path / "lease").write_text("10.0.2.15\n10.0.2.2\n169.254.169.254\n")
    (tmp_path / "resolv.conf").write_text("search example.org\nnameserver 1.1.1.1\n")
    for name, address in (("eth1", mac), ("eth0", "52:54:00:12:34:57")):
        nic = tmp_path / "net" / name
        nic.mkdir(parents=True)
        (nic / "address").write_text(address + "\n")
    def executable(name, script):
        path = tmp_path / name
        path.write_text("#!/bin/bash\n" + script)
        path.chmod(0o755)
        return path

    executable("dhclient-script", isolated(bm._DHCP_HANDLER, tmp_path) + "\necho stock\n")
    executable("dhclient", 'echo "$*" >> client.log\n')
    executable("ip", '''echo "$*" >> ip.log
case "$*" in
    "-o -4 addr show dev eth1") echo '3: eth1 inet 10.0.2.15/24 scope global eth1' ;;
    "-4 route show default") echo "default via 10.0.2.2 dev ${DEFAULT_DEV:-eth1}" ;;
    "-4 route replace default "*|"-4 route del default "*) ;;
    *) exit 1 ;;
esac
''')
    service = executable("network", isolated(bm._MANAGEMENT, tmp_path).replace('/proc/$pid/', str(tmp_path) + '/proc/$pid/'))
    env = {**os.environ, "PATH": str(tmp_path) + ":" + os.environ["PATH"]}
    subprocess.run([service], cwd=tmp_path, env=env, check=True)
    invocation = (tmp_path / "client.log").read_text()
    assert invocation.endswith("dhclient-forge-ibft.pid eth1\n")
    assert f"-e FORGE_IBFT_MAC={mac}" in invocation and "-e FORGE_IBFT_SOURCE=10.0.2.15" in invocation
    assert "nameserver 169.254.169.254" in (tmp_path / "resolv.conf").read_text()
    assert "search example.org" in (tmp_path / "resolv.conf").read_text()
    hook_env = {**env, "FORGE_IBFT_DHCP": "yes", "FORGE_IBFT_MAC": mac, "FORGE_IBFT_SOURCE": "10.0.2.15",
                "interface": "eth1",
                "new_ip_address": "10.0.2.15", "new_domain_name_servers": "10.0.2.100",
                "new_routers": "10.0.2.44"}
    def hook(reason, check=True, **kwargs):
        return subprocess.run([tmp_path / "dhclient-script"], cwd=tmp_path,
                              env={**hook_env, "reason": reason, **kwargs}, capture_output=True, text=True, check=check)

    hook("RENEW", new_forge_classless="32 169 254 0 2 10 0 2 3 0 10 0 2 99")
    assert "nameserver 10.0.2.100" in (tmp_path / "resolv.conf").read_text()
    assert "-4 route replace default via 10.0.2.99 dev eth1 src 10.0.2.15 metric 1024" in (tmp_path / "ip.log").read_text()
    assert "via 10.0.2.44" not in (tmp_path / "ip.log").read_text()
    # A second network-service start must preserve the renewed lease and daemon.
    pidfile = tmp_path / "run" / "dhclient-forge-ibft.pid"
    pidfile.parent.mkdir()
    pidfile.write_text("456\n")
    proc = tmp_path / "proc" / "456"
    proc.mkdir(parents=True)
    (proc / "exe").symlink_to(tmp_path / "dhclient")
    (proc / "cmdline").write_bytes(b"dhclient\0-pf\0" + os.fsencode(pidfile) + b"\0eth1\0")
    log = (tmp_path / "ip.log").read_text()
    subprocess.run([service], cwd=tmp_path, env=env, check=True)
    assert (tmp_path / "ip.log").read_text() == log
    assert len((tmp_path / "client.log").read_text().splitlines()) == 1
    hook("REBIND", new_forge_ms_classless="32 169 254 0 2 10 0 2 3")
    assert "-4 route del default dev eth1 metric 1024" in (tmp_path / "ip.log").read_text()
    hook("BOUND", DEFAULT_DEV="eth0", new_domain_name_servers="10.0.2.1")
    assert "nameserver 10.0.2.100" in (tmp_path / "resolv.conf").read_text()
    log = (tmp_path / "ip.log").read_text()
    for reason in ["PREINIT", "EXPIRE", "FAIL", "STOP", "RELEASE"]:
        assert "stock" not in hook(reason).stdout
    # Omitting a change must not report an IP conflict and DECLINE the SAN lease.
    assert "retained" in hook("RENEW", new_ip_address="10.0.2.42").stderr
    assert "retained" in hook("RENEW", new_forge_classless="32 10 0").stderr
    assert "retained" in hook("PREINIT", interface="eth0").stderr
    assert hook("TIMEOUT", check=False, new_ip_address="10.0.2.42").returncode
    assert (tmp_path / "ip.log").read_text() == log
    # A confined dhclient-script cannot read initramfs markers under /dev.
    # Its explicit ISC environment carries the authenticated boot identity.
    (tmp_path / "lease").unlink()
    (tmp_path / "saved-mac").unlink()
    assert hook("RENEW").stderr == ""
    assert "retained" in hook("RENEW", FORGE_IBFT_MAC="").stderr
    assert hook("FORGE_BOOT", check=False, FORGE_IBFT_SOURCE="").returncode
    assert hook("PREINIT", FORGE_IBFT_DHCP="", interface="eth0").stdout == "stock\n"
