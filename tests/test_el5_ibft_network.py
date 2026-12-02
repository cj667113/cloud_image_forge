import os
from pathlib import Path
import shutil
import subprocess

import pytest


HELPER = Path(__file__).resolve().parents[1] / "forge" / "el5_ibft.sh"
PORTAL = "169.254.0.2"
NIC = "eth1"
IP = "10.0.0.100"


@pytest.fixture
def initramfs(tmp_path):
    """Run the shipped shell logic against isolated firmware and network commands."""
    busybox = shutil.which(os.environ.get("FORGE_TEST_BUSYBOX") or "busybox")
    if os.environ.get("FORGE_TEST_BUSYBOX") and not busybox:
        pytest.fail("FORGE_TEST_BUSYBOX must point to an executable BusyBox binary")
    script = HELPER.read_text()
    # All simulated links already exist before each run. Exercise one retry
    # and the final diagnostic without polling the same static fixtures 30 times.
    assert '[ "$attempt" -lt 30 ]' in script
    script = script.replace('[ "$attempt" -lt 30 ]', '[ "$attempt" -lt 2 ]')
    for path in ("/bin/busybox", "/sbin/forge-boot-log", "/sbin/forge-ibft", "/sbin/iscsistart",
                 "/sys/", "/tmp/forge-"):
        script = script.replace(path, str(tmp_path) + path)
    for path in ("bin", "sbin", "tmp", "sys/firmware/efi"):
        (tmp_path / path).mkdir(parents=True)

    def write(path, content):
        file = tmp_path / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(content)
        if content.startswith("#!"):
            file.chmod(0o755)

    write("sbin/forge-ibft", script)
    write("sbin/forge-boot-log", '#!/bin/sh\necho "$*" >> "$TEST_ROOT/boot.log"\n')
    write("bin/busybox", '''#!/bin/sh
case "$1" in
ip)
    shift
    echo "$*" >> "$TEST_ROOT/ip.log"
    case "$*" in
        "-4 route replace "*) [ -z "${REJECT_ROUTE:-}" ] || exit 1 ;;
        "-4 route get "*) echo "$4 dev ${ROUTE_NIC:-eth1} src ${ROUTE_SOURCE:-10.0.0.100}" ;;
    esac
    exit 0 ;;
udhcpc)
    echo "$*" >> "$TEST_ROOT/dhcp.log"
    # On an ACK udhcpc ignores the exit code of its event script.
    while [ "$1" != -i ]; do shift; done
    interface=$2
    while [ "$1" != -s ]; do shift; done
    if [ -n "${NO_DHCP:-}" ]; then
        interface="$interface" "$2" leasefail
        exit 1
    fi
    interface="$interface" ip=10.0.0.100 mask=24 router=10.0.0.1 "$2" bound
    exit 0 ;;
sleep) exit 0 ;;
awk) if [ -n "$TEST_BUSYBOX" ]; then exec "$TEST_BUSYBOX" "$@"; fi ;;
esac
exec "$@"
''')
    write("sbin/iscsistart", '''#!/bin/sh
echo "$*" >> "$TEST_ROOT/iscsi.log"
case "$1" in
    -N) [ -z "${BAD_FIRMWARE:-}" ] ;;
    -i|-b) [ -z "${REJECT_LOGIN:-}" ] ;;
    *) exit 1 ;;
esac
''')

    def run(*args, **env):
        return subprocess.run([tmp_path / "sbin/forge-ibft", *args],
                              env={**os.environ, "TEST_ROOT": str(tmp_path),
                                   "TEST_BUSYBOX": os.path.abspath(busybox) if busybox else "", **env}, cwd=tmp_path,
                              text=True, capture_output=True, timeout=30)

    return write, run


@pytest.mark.parametrize(("action", "options", "nexthop"), [
    ("bound", {"router": "10.0.0.1 10.0.0.9"}, "via 10.0.0.1 "),
    ("renew", {"staticroutes": "169.254.0.2/32 10.0.0.4 169.254.0.0/16 10.0.0.3 0.0.0.0/0 10.0.0.2",
               "router": "10.0.0.1"}, "via 10.0.0.4 "),
    ("bound", {"msstaticroutes": "169.254.0.0/16 0.0.0.0", "router": "10.0.0.1"}, ""),
])
def test_lease_installs_only_the_boot_portal_route(tmp_path, initramfs, action, options, nexthop):
    write, run = initramfs
    write("tmp/forge-ibft-device", NIC)
    write("tmp/forge-ibft-portal", PORTAL)
    result = run(action, interface=NIC, ip=IP, mask="24", **options)
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "ip.log").read_text().splitlines() == [
        f"-4 addr replace {IP}/24 dev {NIC}",
        f"-4 route replace {PORTAL}/32 {nexthop}dev {NIC} src {IP}",
    ]
    assert (tmp_path / "tmp/forge-ibft-lease").read_text().strip() == IP


@pytest.mark.parametrize(("options", "gateway", "servers"), [
    ({"router": "10.0.0.1 10.0.0.9", "dns": "169.254.169.254 bad 224.0.0.1 10.0.0.10"},
     "10.0.0.1", "169.254.169.254 10.0.0.10"),
    ({"staticroutes": "169.254.0.2/32 10.0.0.4 0.0.0.0/0 10.0.0.2",
      "msstaticroutes": "0.0.0.0/0 10.0.0.5", "router": "10.0.0.1"}, "10.0.0.2", ""),
    ({"msstaticroutes": "0.0.0.0/0 10.0.0.5", "router": "10.0.0.1"}, "10.0.0.5", ""),
    ({"staticroutes": "169.254.0.2/32 10.0.0.4", "router": "10.0.0.1"}, None, ""),
    ({"staticroutes": "169.254.0.2/32 10.0.0.4 0.0.0.0/0 0.0.0.0", "router": "10.0.0.1"}, None, ""),
    ({"staticroutes": "169.254.0.2/32 10.0.0.4 0.0.0.0/0 224.1.2.3"}, None, ""),
])
def test_accepted_lease_hands_management_default_to_sysv(tmp_path, initramfs, options, gateway, servers):
    write, run = initramfs
    write("tmp/forge-ibft-device", NIC)
    write("tmp/forge-ibft-portal", PORTAL)
    marker = tmp_path / "tmp/forge-ibft-dhcp"
    marker.write_text("stale\n")
    result = run("bound", interface=NIC, ip=IP, mask="24", **options)
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "tmp/forge-ibft-lease").read_text().strip() == IP
    if gateway:
        assert marker.read_text() == f"{IP}\n{gateway}\n{servers}\n"
    else:
        assert not marker.exists()
    assert "default" not in (tmp_path / "ip.log").read_text()


def test_unusable_or_unrelated_lease_never_marks_dhcp_success(tmp_path, initramfs):
    write, run = initramfs
    write("tmp/forge-ibft-device", NIC)
    write("tmp/forge-ibft-portal", PORTAL)
    env = dict(ip=IP, mask="24", router="10.0.0.1")
    for event in ("deconfig", "nak", "leasefail"):
        assert run(event, interface=NIC).returncode == 0
    assert run("bound", interface="eth0", **env).returncode != 0
    # RFC 3442 says classless routes take precedence over the Router option.
    assert run("bound", interface=NIC, staticroutes="192.0.2.0/24 10.0.0.2", **env).returncode != 0
    assert not (tmp_path / "ip.log").exists()
    write("tmp/forge-ibft-lease", IP)
    write("tmp/forge-ibft-dhcp", "obsolete\n")
    assert run("bound", interface=NIC, REJECT_ROUTE="1", **env).returncode != 0
    assert (tmp_path / "ip.log").read_text().splitlines()[-1] == f"-4 addr del {IP}/24 dev {NIC}"
    assert not (tmp_path / "tmp/forge-ibft-lease").exists()
    assert not (tmp_path / "tmp/forge-ibft-dhcp").exists()


def install_firmware(write, origin):
    iqn = "iqn.2026-01.example:boot"
    mac = "52:54:00:11:22:33"
    for root, values in [
        ("sys/firmware/ibft/target0", {"flags": "3", "nic-assoc": "0", "ip-addr": PORTAL,
                                      "port": "3260", "lun": "00000000", "target-name": iqn, "chap-type": "0"}),
        ("sys/firmware/ibft/initiator", {"initiator-name": "iqn.2026-01.example:initiator"}),
        ("sys/firmware/ibft/ethernet0", {"index": "0", "flags": "3", "mac": mac, "origin": origin}),
        ("sys/class/net/eth0", {"address": "52:54:00:11:22:34", "type": "1", "carrier": "1"}),
        (f"sys/class/net/{NIC}", {"address": mac, "type": "1", "carrier": "1"}),
        ("sys/class/iscsi_session/session3", {"targetname": iqn}),
        ("sys/class/iscsi_connection/connection3:0", {"address": PORTAL, "port": "3260"}),
    ]:
        for field, value in values.items():
            write(f"{root}/{field}", value + "\n")


@pytest.mark.parametrize(("origin", "env", "calls", "success"), [
    ("3", {}, ["-b"], True),
    ("1", {}, ["-N", "-b"], True),
    ("3", {"NO_DHCP": "1"}, ["-N", "-b"], True),
    ("3", {"REJECT_ROUTE": "1", "BAD_FIRMWARE": "1"}, ["-N"], False),
    ("3", {"ROUTE_NIC": "eth0"}, [], False),
])
def test_only_log_in_after_configuring_selected_nic(tmp_path, initramfs, origin, env, calls, success):
    write, run = initramfs
    install_firmware(write, origin)
    write("tmp/forge-ibft-dhcp", "stale\n")
    result = run(**env)
    assert (result.returncode == 0) == success, result.stderr
    iscsi = tmp_path / "iscsi.log"
    assert (iscsi.read_text().splitlines() if iscsi.exists() else []) == calls
    dhcp = tmp_path / "dhcp.log"
    assert dhcp.exists() == (origin == "3")
    if dhcp.exists():
        assert f" -i {NIC} " in dhcp.read_text()
    if origin != "3" or env.get("NO_DHCP") or env.get("REJECT_ROUTE"):
        assert not (tmp_path / "tmp/forge-ibft-dhcp").exists()
    assert "eth0" not in (tmp_path / "ip.log").read_text()


@pytest.mark.parametrize("extra", ["ibft/target1", "iscsi_boot4/target0"])
@pytest.mark.parametrize("origin", ["3", "1"])
def test_extra_unselected_firmware_target_never_reaches_initiator(tmp_path, initramfs, extra, origin):
    write, run = initramfs
    install_firmware(write, origin)
    write(f"sys/firmware/{extra}/flags", "1\n")
    write(f"sys/firmware/{extra}/target-name", "iqn.fixture:must-not-use\n")
    write("sys/firmware/ibft/ethernet0/ip-addr", IP)
    write("sys/firmware/ibft/ethernet0/prefix-len", "24")
    write("sys/firmware/ibft/ethernet0/gateway", "10.0.0.7")
    result = run()
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "iscsi.log").read_text().splitlines() == [
        f"-i iqn.2026-01.example:initiator -t iqn.2026-01.example:boot -g 1 -a {PORTAL} -p 3260"
    ]
    assert (tmp_path / "dhcp.log").exists() == (origin == "3")
    if origin == "1":
        assert f"via 10.0.0.7 dev {NIC} src {IP}" in (tmp_path / "ip.log").read_text()
    assert "must-not-use" not in (tmp_path / "boot.log").read_text()


@pytest.mark.parametrize("extra", ["ibft/target1", "iscsi_boot4/target0"])
def test_two_boot_selected_targets_are_ambiguous(tmp_path, initramfs, extra):
    write, run = initramfs
    install_firmware(write, "3")
    write(f"sys/firmware/{extra}/flags", "3\n")
    assert run().returncode != 0
    assert "2 target(s), 2 selected" in (tmp_path / "boot.log").read_text()
    assert not (tmp_path / "iscsi.log").exists()
    assert not (tmp_path / "dhcp.log").exists()


def test_matching_pci_function_resolves_two_nics_with_the_same_mac(tmp_path, initramfs):
    write, run = initramfs
    install_firmware(write, "3")
    write("sys/class/net/eth0/address", "52:54:00:11:22:33\n")
    for nic, function in (("eth0", "0000:a1:00.0"), (NIC, "0000:61:00.0")):
        pci = tmp_path / "sys/devices" / function
        pci.mkdir(parents=True)
        (tmp_path / "sys/class/net" / nic / "device").symlink_to(pci)
        if nic == NIC:
            (tmp_path / "sys/firmware/ibft/ethernet0/device").symlink_to(pci)
    result = run()
    assert result.returncode == 0, result.stderr
    assert f" -i {NIC} " in (tmp_path / "dhcp.log").read_text()


def test_valid_associated_nic_uses_only_selected_firmware_target(tmp_path, initramfs):
    write, run = initramfs
    install_firmware(write, "3")
    write("sys/firmware/ibft/ethernet0/flags", "1\n")
    write("sys/firmware/ibft/target0/port", "3261\n")
    write("sys/class/iscsi_connection/connection3:0/port", "3261\n")
    result = run()
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "iscsi.log").read_text().splitlines() == [
        f"-i iqn.2026-01.example:initiator -t iqn.2026-01.example:boot -g 1 -a {PORTAL} -p 3261"
    ]
    log = (tmp_path / "boot.log").read_text()
    assert "ethernet0 flags=1 PCI=unavailable" in log
    assert "Verified firmware iSCSI session" in log
    assert "iqn." not in log and PORTAL not in log


@pytest.mark.parametrize(("flags", "chap", "message"), [
    ("0", "0", "NIC record is invalid"),
    ("1", "1", "CHAP requires a sole firmware target"),
])
def test_unsupported_firmware_login_explains_reason(tmp_path, initramfs, flags, chap, message):
    write, run = initramfs
    install_firmware(write, "3")
    write("sys/firmware/ibft/ethernet0/flags", flags)
    write("sys/firmware/ibft/target0/chap-type", chap)
    write("sys/firmware/ibft/target0/chap-secret", "sensitive-fixture")
    assert run().returncode != 0
    log = (tmp_path / "boot.log").read_text()
    assert message in log and "sensitive-fixture" not in log
    assert not (tmp_path / "iscsi.log").exists()


@pytest.mark.parametrize(("pci_class", "firmware_mac", "pci_nic", "success"), [
    ("0x020000", "52:54:00:11:22:90", NIC, True),  # separate iSCSI MAC
    ("0x060000", "52:54:00:11:22:33", None, True),  # firmware PCI points to host bridge
    ("0x020000", "52:54:00:11:22:33", "eth0", False),  # conflicting network device
])
def test_nic_identity_and_actual_handover_mac(tmp_path, initramfs, pci_class, firmware_mac, pci_nic, success):
    write, run = initramfs
    install_firmware(write, "3")
    write("sys/firmware/ibft/ethernet0/mac", firmware_mac + "\n")
    write("sys/devices/0000:71:00.0/class", pci_class + "\n")
    pci = tmp_path / "sys/devices/0000:71:00.0"
    (tmp_path / "sys/firmware/ibft/ethernet0/device").symlink_to(pci)
    if pci_nic:
        (tmp_path / "sys/class/net" / pci_nic / "device").symlink_to(pci)
    result = run()
    assert (result.returncode == 0) == success, result.stderr
    log = (tmp_path / "boot.log").read_text()
    assert "1 target(s), 1 selected, and 1 ACPI NIC record(s)" in log and "PCI=0000:71:00.0" in log
    if success:
        assert (tmp_path / "tmp/forge-ibft-mac").read_text().strip() == "52:54:00:11:22:33"
        assert f" -i {NIC} " in (tmp_path / "dhcp.log").read_text()
    else:
        assert "PCI matches=1 MAC matches=1 joint matches=0" in log
        assert not (tmp_path / "iscsi.log").exists()
        assert not (tmp_path / "dhcp.log").exists()


@pytest.mark.parametrize(("flags", "env", "success"), [
    ("1", {}, True),
    ("3", {"BAD_FIRMWARE": "1"}, True),
    ("1", {"ROUTE_SOURCE": "10.0.0.101"}, False),
    ("1", {"ROUTE_NIC": "eth0"}, False),
])
def test_lease_free_firmware_path_uses_recorded_source_and_gateway(tmp_path, initramfs, flags, env, success):
    write, run = initramfs
    install_firmware(write, "1")
    for field, value in {"ip-addr": IP, "prefix-len": "24", "gateway": "10.0.0.77", "flags": flags}.items():
        write(f"sys/firmware/ibft/ethernet0/{field}", value + "\n")
    result = run(**env)
    assert (result.returncode == 0) == success, result.stderr
    calls = (tmp_path / "ip.log").read_text().splitlines()
    assert f"-4 addr replace {IP}/24 dev {NIC}" in calls
    assert f"-4 route replace {PORTAL}/32 via 10.0.0.77 dev {NIC} src {IP}" in calls
    iscsi = tmp_path / "iscsi.log"
    if flags == "3":
        assert iscsi.read_text().splitlines() == ["-N", "-b"]
    elif success:
        assert iscsi.read_text().splitlines() == [
            f"-i iqn.2026-01.example:initiator -t iqn.2026-01.example:boot -g 1 -a {PORTAL} -p 3260"
        ]
    else:
        assert not iscsi.exists()
