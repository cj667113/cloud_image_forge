"""Keep the firmware iSCSI root live as CentOS 5 enters and leaves SysV runlevels."""
from __future__ import annotations

import re
from pathlib import Path

from .legacy_virtio import _digest, _text
from .platform import _safe_path

# Insert the network guard in the entry points used by both network and udev.
# An iBFT name can change during udev enumeration. Its MAC belongs to the
# interface on which early userspace established the live root session.
_NATIVE = r'''case " $(cat /proc/cmdline) " in
    *" forge_ibft=1 "*) forge_ibft=yes ;;
    *) forge_ibft=no ;;
esac'''
_INTERFACE = _NATIVE + r'''
if [ "$forge_ibft" = yes ] && [ "$REALDEVICE" != lo ]; then
    if ! IFS= read -r forge_mac < /dev/.forge-ibft-mac ||
       ! [[ "$forge_mac" =~ ^([0-9a-f]{2}:){5}[0-9a-f]{2}$ ]]; then
        echo "Cannot identify the active iSCSI boot interface." >&2
        exit 1
    fi
    [ -r "/sys/class/net/$REALDEVICE/address" ] || exit 1
    if [ "$(cat "/sys/class/net/$REALDEVICE/address")" = "$forge_mac" ]; then
        # Usually eth0 is the primary VNIC and the stock ifcfg works as-is.
        # If eth0 instead carries storage, reuse the portable DHCP policy on
        # the single other physical Ethernet interface on this host.
        if [ "${2:-}" = boot ] && [ "$DEVICE" = eth0 ] && [ "$BOOTPROTO" = dhcp ]; then
            forge_other=
            for forge_port in /sys/class/net/*; do
                [ -e "$forge_port/device" ] && [ "$(cat "$forge_port/type")" = 1 ] || continue
                [ "$(cat "$forge_port/address")" != "$forge_mac" ] || continue
                [ -z "$forge_other" ] || { forge_other=; break; }
                forge_other=${forge_port##*/}
            done
            if [[ "$forge_other" =~ ^[a-zA-Z0-9_]{1,15}$ ]] && [ ! -e "ifcfg-$forge_other" ]; then
                # need_config accepts an absolute filename. /var/run is
                # recreated by rc.sysinit so a subsequent BIOS boot never sees it.
                forge_config="/var/run/forge-ibft/ifcfg-$forge_other"
                (
                    umask 077
                    mkdir -p /var/run/forge-ibft &&
                    printf 'DEVICE=%s\nTYPE=Ethernet\nBOOTPROTO=dhcp\nONBOOT=yes\nNOZEROCONF=yes\n' "$forge_other" > "$forge_config"
                ) || exit 1
                exec "$0" "$forge_config" boot
            fi
        fi
        exit 0
    fi
fi'''

# On OCI the primary VNIC carries both management and boot storage. A DHCP
# default on that NIC is handed to SysV without re-running stock ifup on it.
_SHARED_INTERFACE = _INTERFACE.replace(
    '        # Usually eth0', '        [ ! -r /dev/.forge-ibft-dhcp ] || exit 0\n        # Usually eth0')
_MANAGEMENT = _NATIVE + r'''
if [ "$forge_ibft" = yes ] && [ -r /dev/.forge-ibft-dhcp ]; then
    forge_start_management() {
        local mac port device pid src gw dns pidfile=/var/run/dhclient-forge-ibft.pid
        IFS= read -r mac < /dev/.forge-ibft-mac && [[ "$mac" =~ ^([0-9a-f]{2}:){5}[0-9a-f]{2}$ ]] || return 1
        for port in /sys/class/net/*; do
            [ "$(cat "$port/address" 2>/dev/null)" = "$mac" ] || continue
            [ -z "$device" ] || return 1
            device=${port##*/}
        done
        [ -n "$device" ] || return 1
        if [ -r "$pidfile" ] && IFS= read -r pid < "$pidfile" && [[ "$pid" =~ ^[0-9]+$ ]] &&
           [ "$(readlink "/proc/$pid/exe")" = /sbin/dhclient ] &&
           grep -Fq "$pidfile" "/proc/$pid/cmdline"; then
            return 0
        fi
        # EL5's confined DHCP script cannot read initramfs files on /dev.
        # Pass the boot identity through ISC's explicit script environment.
        { IFS= read -r src && IFS= read -r gw && IFS= read -r dns; } < /dev/.forge-ibft-dhcp || return 1
        FORGE_IBFT_DHCP=yes FORGE_IBFT_MAC="$mac" FORGE_IBFT_SOURCE="$src" \
            FORGE_IBFT_GATEWAY="$gw" FORGE_IBFT_DNS="$dns" reason=FORGE_BOOT interface="$device" \
            /sbin/dhclient-script || return 1
        if [ -c /dev/ttyS0 ]; then
            printf 'Forge network: management default route active on %s; iSCSI portal route retained.\n' "$device" > /dev/ttyS0
        fi
        /sbin/dhclient -q -nw -e FORGE_IBFT_DHCP=yes -e "FORGE_IBFT_MAC=$mac" -e "FORGE_IBFT_SOURCE=$src" \
            -cf /etc/dhclient-forge-ibft.conf \
            -lf /var/lib/dhclient/dhclient-forge-ibft.leases -pf "$pidfile" "$device"
    }
    if ! forge_start_management; then
        echo 'Forge network: could not configure or renew management DHCP on the firmware interface.' >&2
        [ ! -c /dev/ttyS0 ] || echo 'Forge network: management DHCP setup failed.' > /dev/ttyS0
        rc=1
    fi
fi'''

_DHCLIENT_CONF = "/etc/dhclient-forge-ibft.conf"
# Match the Ethernet client identifier sent by udhcpc during early boot.
_CLIENT_OPTIONS = b"""send dhcp-client-identifier = hardware;
option forge-classless code 121 = array of unsigned integer 8;
option forge-ms-classless code 249 = array of unsigned integer 8;
request subnet-mask, routers, domain-name-servers, forge-classless, forge-ms-classless;
"""

# The traditional services gate logout and daemon shutdown on _netdev in
# /etc/mtab, which EL5 rebuilds after mounting its ext3 root.
_KEEP_SESSION = _NATIVE + r'''
if [ "$forge_ibft" = yes ]; then
    case "$1" in
        restart|reload)
            status iscsid >/dev/null 2>&1 || exec /etc/init.d/iscsid start
            exit 0 ;;
        stop|condrestart)
            echo "Retaining the active firmware iSCSI root session."
            exit 0 ;;
    esac
fi'''

_DAEMON = r'''	if [ "$forge_ibft" = yes ]; then
		# Recover the session under the same firmware initiator that logged in.
		RETVAL=1
		IFS= read -r forge_iname < /sys/firmware/ibft/initiator/initiator-name || return 1
		case "$forge_iname" in ""|*[[:space:]]*) return 1 ;; esac
		forge_path=/var/run/forge-ibft-initiatorname.iscsi
		(umask 077; printf 'InitiatorName=%s\n' "$forge_iname" > "$forge_path") || return 1
		if [ -r /selinux/enforce ] || [ -r /sys/fs/selinux/enforce ]; then
			chcon --reference=/etc/iscsi/initiatorname.iscsi "$forge_path" || return 1
		fi
		daemon iscsid -i "$forge_path"
	else
		daemon iscsid
	fi'''

# These stock paths execute before the normal interface mutations and service
# teardown. Match the complete approved script after undoing our own edits, so
# a modified hook cannot still bring down a live root device.
_IFUP = "/sbin/ifup"
_IFDOWN = "/sbin/ifdown"
_ISCSI = "/etc/rc.d/init.d/iscsi"
_ISCSID = "/etc/rc.d/init.d/iscsid"
_NETWORK_FUNCTIONS = "/etc/sysconfig/network-scripts/network-functions"
_NETWORK = "/etc/rc.d/init.d/network"
_DHCLIENT_SCRIPT = "/sbin/dhclient-script"
_ORIGINAL_HASHES = {
    _NETWORK: "391b256f844e283bb07011c5f794291e097a25f959d766f9e82d0b6a226b9802",
    _DHCLIENT_SCRIPT: "3ba47ab0c1dad29dd4451c940a0882ea54f041f62acf09933170606ed7b4e7b8",
    _NETWORK_FUNCTIONS: "2039b94612267244e3c3ee4ecd154609dd28002786e2b5673ddea1e454b9652e",
    _IFUP: "152f98e50500fdb0b7ab552ff09cbff2f41c0f01dd8567f3bca28bfa8c8c6a4c",
    _IFDOWN: "f53fdb7a8734546c103a721e2a6b30be29f46da2a2b084696af2dabaea6db6e5",
    _ISCSI: "d2fe406a6b674479eacafd5174fdcab3be03aed854e91a0d878a93b1c70a0588",
    _ISCSID: "5e8bcdb3f02669839a4406263ae12f15a05c4497558ba7d3f96f9432a04f1470",
}
_SOURCE_CONFIG = "\nsource_config\n"
_DEVICE = (_SOURCE_CONFIG, _SOURCE_CONFIG + "\n" + _INTERFACE + "\n")
_SERVICE = ('\ncase "$1" in\n', "\n" + _KEEP_SESSION + '\n\ncase "$1" in\n')
# dhclient-script rediscovers its configuration by interface name on every
# DHCP event (including lease renewal). The ephemeral config must be visible
# to need_config, just like a regular ifcfg, for the lifetime of this boot.
_LOOKUP = '    CONFIG="ifcfg-${1}"\n    [ -f "${CONFIG}" ] && return\n'
_RUNTIME_CONFIG = r'''    if [[ "$1" =~ ^[a-zA-Z0-9_]{1,15}$ ]] && [ -r "/var/run/forge-ibft/ifcfg-$1" ]; then
        case " $(cat /proc/cmdline) " in
            *" forge_ibft=1 "*) CONFIG="/var/run/forge-ibft/ifcfg-$1"; return ;;
        esac
    fi
'''
_OLD_EDITS = {_NETWORK_FUNCTIONS: ((_LOOKUP, _LOOKUP + _RUNTIME_CONFIG),), _IFUP: (_DEVICE,), _IFDOWN: (_DEVICE,),
              _ISCSI: (_SERVICE,), _ISCSID: (_SERVICE, ("\n\tdaemon iscsid\n", "\n" + _DAEMON + "\n"))}
_LOOPBACK = '\taction $"Bringing up loopback interface: " ./ifup ifcfg-lo\n'
_GUARD = (_SOURCE_CONFIG, _SOURCE_CONFIG + "\n" + _SHARED_INTERFACE + "\n")
_DHCP_HANDLER = Path(__file__).with_name("el5_bm_dhcp.sh").read_text()
_EDITS = {**_OLD_EDITS, _NETWORK: ((_LOOPBACK, _LOOPBACK + _MANAGEMENT + "\n"),),
          _DHCLIENT_SCRIPT: (("#!/bin/bash\n", "#!/bin/bash\n" + _DHCP_HANDLER + "\n"),),
          _IFUP: (_GUARD,), _IFDOWN: (_GUARD,)}
# The first shared-VNIC release inserted these byte counts immediately after
# each stock anchor. Trust its whole-file digest and verify the recovered RPM
# script again before replacing the confined /dev handoff.
_PREVIOUS_INSERTIONS = {
    _NETWORK: ("c7ac6b43b576860f9150257d9a8e0fe1cbea80ef230bbf3be7b2bae13a9a9e58", 1415),
    _DHCLIENT_SCRIPT: ("285ee8b9eb80e8a33721db07d3a0764643d3fb8d86add47ad3b28d659df53211", 4473),
}


def _check_startup(g):
    default = re.findall(r"^id:([235]):initdefault:[ \t]*$", _text(g, "/etc/inittab"), re.M)
    if len(default) != 1:
        raise ValueError("Expected a conventional CentOS 5 SysV default runlevel.")
    startup = "/etc/rc.d/rc" + default[0] + ".d/S[0-9][0-9]"
    if not any(g.realpath(link) == _ISCSID for link in g.glob_expand(startup + "iscsid")):
        raise ValueError("The iSCSI initiator service must start in the guest's default runlevel to maintain its boot session.")
    if g.glob_expand(startup + "NetworkManager"):
        raise ValueError("Native EL5 boot requires network-scripts to manage the physical interfaces.")
    identity = "/etc/iscsi/initiatorname.iscsi"
    _safe_path(g, identity)
    if not g.is_file(identity):
        raise ValueError("The installed iSCSI initiator configuration is missing.")


def _original_script(path, contents):
    digest = _digest(contents.encode())
    if digest == _ORIGINAL_HASHES[path]:
        return contents
    previous = _PREVIOUS_INSERTIONS.get(path)
    if previous and digest == previous[0]:
        start, anchor, tail = contents.partition(_EDITS[path][0][0])
        original = start + anchor + tail[previous[1]:]
        if anchor and _digest(original.encode()) == _ORIGINAL_HASHES[path]:
            return original
    for replacements in (_EDITS[path], _OLD_EDITS.get(path, ())):
        original = contents
        for old, new in replacements:
            if original.count(new) != 1:
                break
            original = original.replace(new, old, 1)
        if _digest(original.encode()) == _ORIGINAL_HASHES[path]:
            return original
    raise ValueError("Unrecognized CentOS 5 firmware handover script: " + path)


def _plan(g):
    _check_startup(g)
    edits, hashes, managed = {}, {}, set()
    for path, replacements in _EDITS.items():
        contents = _text(g, path)
        st = g.statns(path)
        if st["st_nlink"] != 1 or (path != _NETWORK_FUNCTIONS and not st["st_mode"] & 0o111):
            raise ValueError(f"Expected a regular, single-linked CentOS 5 networking file at {path}.")
        original = _original_script(path, contents)
        if original != contents:
            managed.add(path)
        updated = original
        for old, new in replacements:
            if updated.count(old) != 1:
                raise ValueError("Ambiguous CentOS 5 startup hook: " + path)
            updated = updated.replace(old, new, 1)
        if updated != contents:
            edits[path] = updated.encode()
        hashes[path] = _digest(updated.encode())
    _safe_path(g, _DHCLIENT_CONF)
    if g.exists(_DHCLIENT_CONF):
        if _text(g, _DHCLIENT_CONF).encode() != _CLIENT_OPTIONS:
            raise ValueError("Unrecognized firmware DHCP client configuration: " + _DHCLIENT_CONF)
    else:
        edits[_DHCLIENT_CONF] = _CLIENT_OPTIONS
    hashes[_DHCLIENT_CONF] = _digest(_CLIENT_OPTIONS)
    evidence = {"ready": True, "prepared": not edits, "errors": [], "installed_sha256": hashes}
    if edits and managed.issuperset(_OLD_EDITS):
        evidence["upgrade_available"] = True
    return evidence, edits


def inspect_handover(g):
    try:
        return _plan(g)[0]
    except (AttributeError, RuntimeError, OSError, ValueError) as exc:
        return {"ready": False, "prepared": False, "errors": [str(exc)]}


def install_handover(g, expected=None):
    from .engine import _relabel_edited_files

    evidence, edits = _plan(g)
    if expected is not None and evidence != expected:
        raise ValueError("The CentOS 5 firmware handover scripts changed after inspection.")
    for path, contents in edits.items():
        g.write(path, contents)
    _relabel_edited_files(g, list(edits))
    final, pending = _plan(g)
    if pending or final["installed_sha256"] != evidence["installed_sha256"]:
        raise ValueError("The native CentOS 5 network and iSCSI service handover failed readback.")
    return final
