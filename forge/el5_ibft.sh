#!/bin/sh
# Single-path network root discovered from the destination firmware.
set -eu
B=/bin/busybox

# udhcpc gives the hook a decoded prefix length and classless route pairs.
# Install only the route needed by the SAN. CentOS configures management
# routes after switch_root and must be free to choose its own default.
network_settings() {
    $B awk -v purpose="$1" -v portal="$portal" -v client="$ip" -v prefix="$mask" \
        -v routes="${staticroutes:-${msstaticroutes:-}}" -v routers="${router:-}" -v dns="${dns:-}" '
        function ipv4(s, octets, i, n) {
            if (split(s, octets, /\./) != 4) return -1
            n = 0
            for (i=1; i<=4; i++) {
                if (octets[i] !~ /^[0-9]+$/ || octets[i]+0 > 255) return -1
                n = 256*n + octets[i]
            }
            return n
        }
        function matches(a,b,bits, size,k) {
            # The static initramfs awk has no libm exponentiation.
            size = 1
            for (k=bits; k<32; k++) size *= 2
            return int(a/size) == int(b/size)
        }
        function unicast(s, n,first) {
            n = ipv4(s)
            first = int(n/16777216)
            return n > 0 && first > 0 && first < 224 && first != 127
        }
        BEGIN {
            dst = ipv4(portal); src = ipv4(client)
            if (dst <= 0 || src <= 0 || prefix !~ /^[0-9]+$/ || prefix+0 > 32) exit 1
            best = -1
            if (matches(dst,src,prefix)) { best = prefix+0; gw = "0.0.0.0" }
            if (routes != "") {
                count = split(routes, fields, " ")
                if (count % 2 != 0) exit 1
                for (i=1; i<=count; i+=2) {
                    if (split(fields[i], cidr, "/") != 2) exit 1
                    net = ipv4(cidr[1]); bits = cidr[2]
                    if (net < 0 || bits !~ /^[0-9]+$/ || bits+0 > 32 || ipv4(fields[i+1]) < 0) exit 1
                    if (bits+0 >= best && matches(dst,net,bits)) { best = bits+0; gw = fields[i+1] }
                    if (bits+0 == 0 && net == 0 && !default_gw) default_gw = fields[i+1]
                }
            } else {
                count = split(routers, fields, " ")
                if (best < 0 && count && ipv4(fields[1]) > 0) { best = 0; gw = fields[1] }
                for (i=1; i<=count; i++) {
                    if (unicast(fields[i])) { default_gw = fields[i]; break }
                }
            }
            if (purpose == "handover") {
                if (!unicast(client) || !unicast(default_gw) || default_gw == client) exit 1
                print client
                print default_gw
                count = split(dns, fields, " ")
                for (i=1; i<=count; i++) {
                    if (!unicast(fields[i])) continue
                    if (servers != "") servers = servers " "
                    servers = servers fields[i]
                }
                print servers
                exit
            }
            if (best < 0) exit 1
            print gw
        }'
}

configure_portal() {
    via=$(network_settings portal) || return 1
    $B ip -4 addr replace "$ip/$mask" dev "$interface" || return 1
    if [ "$via" = 0.0.0.0 ]; then
        set -- dev "$interface" src "$ip"
    else
        set -- via "$via" dev "$interface" src "$ip"
    fi
    if ! $B ip -4 route replace "$portal/32" "$@"; then
        $B ip -4 addr del "$ip/$mask" dev "$interface"
        return 1
    fi
}

case "${1:-}" in
bound|renew)
    [ "$interface" = "$($B cat /tmp/forge-ibft-device)" ]
    $B rm -f /tmp/forge-ibft-lease /tmp/forge-ibft-dhcp
    portal=$($B cat /tmp/forge-ibft-portal)
    configure_portal
    # The SAN route can differ from the management default. Only the
    # accepted DHCP lease can supply a gateway for the SysV handover.
    network_settings handover > /tmp/forge-ibft-dhcp || $B rm -f /tmp/forge-ibft-dhcp
    # udhcpc exits successfully on ACK even if its event script failed.
    echo "$ip" > /tmp/forge-ibft-lease
    exit 0 ;;
''|--check-root) ;;  # Explicit invocations from /init.
*) exit 0 ;;         # udhcpc also reports leasefail, nak and deconfig.
esac

if [ "${1:-}" = "--check-root" ]; then
    session=$($B cat /tmp/forge-ibft-session)
    boot_lun=$($B cat /tmp/forge-ibft-lun)
    major=$($B stat -c %t "$2")
    minor=$($B stat -c %T "$2")
    slaves=/sys/dev/block/$((0x$major)):$((0x$minor))/slaves
    for slave in "$slaves"/*; do
        [ -e "$slave" ] || exit 1
        path=$($B readlink -f "$slave")
        case "$path" in *"/$session/"*"/block/"*) ;; *) exit 1 ;; esac
        scsi=${path%%/block/*}
        lun=${scsi##*:}
        case "$lun" in ''|*[!0-9]*) exit 1 ;; esac
        # Match the SCSI LUN's four big-endian 16-bit levels to the sysfs
        # iBFT driver's rendering (%x per byte, without leading zeros).
        encoded=
        for level in 0 1 2 3; do
            encoded=$encoded$($B printf '%x%x' "$(((lun >> 8) & 255))" "$((lun & 255))")
            lun=$((lun >> 16))
        done
        [ "$encoded" = "$boot_lun" ]
    done
    exit 0
fi

fw=/sys/firmware/ibft
log() { /sbin/forge-boot-log "$1"; }
die() { log "$1"; exit 1; }
attribute() {
    [ -r "$1" ] && $B cat "$1" || die "Cannot read iBFT field ${1##*/}"
}
number() {
    case "$1" in ''|*[!0-9]*) die "Invalid iBFT $2" ;; esac
}
[ -d /sys/firmware/efi ] || die "EFI firmware is unavailable"
[ -d "$fw" ] || die "The kernel did not publish an iBFT table"
target=
targets=0
selected=0
nics=0
for entry in "$fw"/ethernet*; do
    [ ! -d "$entry" ] || nics=$((nics+1))
done
for entry in "$fw"/target* /sys/firmware/iscsi_boot*/target*; do
    [ -d "$entry" ] || continue
    targets=$((targets+1))
    flags=$(attribute "$entry/flags")
    number "$flags" "target flags"
    tree=${entry%/*}
    log "iBFT discovery ${tree##*/}/${entry##*/} flags=$flags"
    if [ $((flags & 2)) -ne 0 ]; then
        selected=$((selected+1))
        if [ $((flags & 1)) -eq 1 ] && [ "$tree" = "$fw" ]; then target=$entry; fi
    fi
done
log "iBFT discovery found $targets target(s), $selected selected, and $nics ACPI NIC record(s)"
[ "$selected" -eq 1 ] && [ -n "$target" ] || die "Expected a single valid firmware-selected ACPI iSCSI target"
index=$(attribute "$target/nic-assoc")
number "$index" "target NIC association"
record="$fw/ethernet$index"
[ -d "$record" ] || die "Selected iBFT target references missing ethernet$index"
flags=$(attribute "$record/flags")
number "$flags" "NIC flags"
pci=
if [ -e "$record/device" ]; then pci=$($B readlink -f "$record/device"); fi
bdf=${pci##*/}
log "iBFT selected ethernet$index flags=$flags PCI=${bdf:-unavailable}"
[ $((flags & 1)) -eq 1 ] || die "Selected iBFT NIC record is invalid"
# iBFT's PCI address has no domain. Some firmware addresses resolve to a
# host bridge in domain zero rather than to the network controller.
if [ -n "$pci" ] && [ -r "$pci/class" ]; then
    case "$($B cat "$pci/class")" in 0x02*) ;; *) pci= ;; esac
fi
mac=$($B cat "$record/mac" 2>/dev/null || :)
address=$(attribute "$target/ip-addr")
port=$(attribute "$target/port")
boot_lun=$(attribute "$target/lun")
iqn=$(attribute "$target/target-name")
[ -n "$iqn" ] && [ -n "$address" ] && [ -n "$boot_lun" ] || die "Selected iBFT target has incomplete boot parameters"
number "$port" "target port"
# EL5 -b and -N enumerate every firmware target. Restrict those modes to
# a single record. The explicit path uses only the selected target and NIC.
explicit=0
if [ $((flags & 2)) -eq 0 ] || [ "$targets" -ne 1 ]; then
    explicit=1
    chap=$(attribute "$target/chap-type")
    [ "$chap" = 0 ] || die "CHAP requires a sole firmware target and a boot-selected NIC with this EL5 initiator"
    initiator=$(attribute "$fw/initiator/initiator-name")
    [ -n "$initiator" ] || die "The iBFT initiator name is missing"
fi
device=
attempt=0
while [ -z "$device" ]; do
    by_pci=0; by_mac=0; by_both=0
    for iface in /sys/class/net/*; do
        [ -r "$iface/type" ] && [ "$($B cat "$iface/type")" = 1 ] || continue
        name=${iface##*/}
        mac_match=0
        if [ -n "$mac" ] && [ "$($B cat "$iface/address")" = "$mac" ]; then
            by_mac=$((by_mac+1)); mac_iface=$name; mac_match=1
        fi
        if [ -n "$pci" ] && [ -e "$iface/device" ]; then
            case "$($B readlink -f "$iface/device")" in
                "$pci"|"$pci"/*)
                    by_pci=$((by_pci+1)); pci_iface=$name
                    if [ "$mac_match" = 1 ]; then by_both=$((by_both+1)); both_iface=$name; fi ;;
            esac
        fi
    done
    if [ "$by_both" -eq 1 ]; then
        device=$both_iface
    elif [ "$by_pci" -eq 1 ] && [ "$by_mac" -eq 0 ]; then
        device=$pci_iface
    elif [ "$by_mac" -eq 1 ] && [ "$by_pci" -eq 0 ] && [ -z "$pci" ]; then
        device=$mac_iface
    else
        attempt=$((attempt+1))
        [ "$attempt" -lt 30 ] || die "Cannot uniquely match iBFT NIC: PCI matches=$by_pci MAC matches=$by_mac joint matches=$by_both"
        $B sleep 1
    fi
done
log "Matched iBFT NIC $device (PCI matches=$by_pci MAC matches=$by_mac joint matches=$by_both)"
# The SysV handover protects the live network interface, including when
# firmware reports a separate iSCSI MAC and only the PCI function matched.
mac=$($B cat "/sys/class/net/$device/address")

log "Waiting for carrier on the firmware-selected iSCSI interface"
$B ip link set dev "$device" up || die "Could not enable the iSCSI interface"
attempt=0
while [ "$($B cat "/sys/class/net/$device/carrier" 2>/dev/null || :)" != 1 ]; do
    attempt=$((attempt+1))
    if [ "$attempt" -ge 90 ]; then log "Timed out waiting for carrier on the iSCSI interface"; exit 1; fi
    $B sleep 1
done
origin=$(attribute "$record/origin")
lease=
$B rm -f /tmp/forge-ibft-lease /tmp/forge-ibft-dhcp
if [ "$origin" = 3 ]; then
    log "Requesting DHCPv4 on the firmware-selected iSCSI interface"
    echo "$device" > /tmp/forge-ibft-device
    echo "$address" > /tmp/forge-ibft-portal
    if $B udhcpc -f -n -q -t 5 -T 4 -i "$device" -s /sbin/forge-ibft \
        -O staticroutes -O msstaticroutes >/dev/null 2>&1 && [ -s /tmp/forge-ibft-lease ]; then
        lease=$($B cat /tmp/forge-ibft-lease)
        log "DHCPv4 lease applied"
    else
        $B rm -f /tmp/forge-ibft-lease /tmp/forge-ibft-dhcp
        log "No usable DHCPv4 lease; trying the address recorded in firmware"
    fi
fi
expected_source=$lease
if [ -z "$lease" ]; then
    log "Applying the network configuration recorded in iBFT"
    if [ "$explicit" = 1 ] || ! /sbin/iscsistart -N >/dev/null 2>&1; then
        # -N can also return an empty netdev for a missing PCI device
        # symlink. Use only this firmware record and our verified netdev.
        log "Applying the selected NIC's firmware IPv4 address and portal route"
        vlan=$($B cat "$record/vlan" 2>/dev/null || :)
        case "$vlan" in ''|0) ;; *) die "Tagged firmware iSCSI networks require VLAN support" ;; esac
        ip=$(attribute "$record/ip-addr")
        mask=$(attribute "$record/prefix-len")
        router=$($B cat "$record/gateway" 2>/dev/null || :)
        staticroutes=; msstaticroutes=
        interface=$device; portal=$address
        configure_portal || die "Firmware IPv4 settings did not provide a usable iSCSI portal route"
        expected_source=$ip
    fi
fi
# EL5 ifup can replace the default and link-local subnet routes while bringing
# up the management interfaces. Retain the actual firmware path to the portal.
route=$($B ip -4 route get "$address") || die "No IPv4 route to the iSCSI portal"
field() { $B printf '%s\n' "$route" | $B awk -v key="$1" '{for(i=1;i<NF;i++) if ($i==key) {print $(i+1);exit}}'; }
[ "$(field dev)" = "$device" ] || die "Route to the iSCSI portal uses a different interface"
source=$(field src)
[ -n "$source" ] || die "Route to the iSCSI portal has no source address"
[ -z "$expected_source" ] || [ "$source" = "$expected_source" ] || die "Route to the iSCSI portal uses a different source address"
gateway=$(field via)
if [ -n "$gateway" ]; then
    $B ip -4 route replace "$address/32" via "$gateway" dev "$device" src "$source" || die "Could not retain the iSCSI portal route via its gateway"
else
    $B ip -4 route replace "$address/32" dev "$device" src "$source" || die "Could not retain the direct iSCSI portal route"
fi
route=$($B ip -4 route get "$address") || die "Cannot verify the retained iSCSI portal route"
[ "$(field dev)" = "$device" ] && [ "$(field src)" = "$source" ] || die "Retained iSCSI portal route changed interface or source"
if [ "$explicit" = 0 ]; then
    log "Logging in to the firmware iSCSI target"
    /sbin/iscsistart -b >/dev/null 2>&1 || die "Firmware iSCSI login failed"
else
    # EL5 firmware login requires the boot-selected flag on the NIC too.
    # The selected target explicitly identifies this valid NIC via nic-assoc.
    # Use the same portal group (1) as EL5's firmware path. Keep firmware
    # CHAP credentials out of command arguments.
    log "Logging in using the selected target's associated iBFT NIC"
    /sbin/iscsistart -i "$initiator" -t "$iqn" -g 1 -a "$address" -p "$port" >/dev/null 2>&1 || die "Associated-NIC iSCSI login failed"
fi
session=
for entry in /sys/class/iscsi_session/session*; do
    [ -r "$entry/targetname" ] && [ "$($B cat "$entry/targetname")" = "$iqn" ] || continue
    candidate=${entry##*/}
    for conn in /sys/class/iscsi_connection/connection"${candidate#session}":*; do
        [ -r "$conn/address" ] && [ "$($B cat "$conn/address")" = "$address" ] || continue
        [ "$($B cat "$conn/port")" = "$port" ] || continue
        [ -z "$session" ] || die "Multiple sessions match the firmware iSCSI target and portal"
        session=$candidate
    done
done
[ -n "$session" ] || die "No session matches the firmware iSCSI target and portal after login"
log "Verified firmware iSCSI session"
$B printf '%s\n' "$mac" > /tmp/forge-ibft-mac
$B printf '%s\n' "$session" > /tmp/forge-ibft-session
$B printf '%s\n' "$boot_lun" > /tmp/forge-ibft-lun
