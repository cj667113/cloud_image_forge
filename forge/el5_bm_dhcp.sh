# Run before the stock EL5 DHCP hook, which can flush addresses even in PREINIT.
# Limit this path to the interface carrying the live firmware iSCSI root.
forge_shared_dhcp() {
    local src=${FORGE_IBFT_SOURCE:-} gw dns addr routes default_dev tmp
    forge_unicast "$src" || return 1
    case "$reason" in
        FORGE_BOOT)
            gw=${FORGE_IBFT_GATEWAY:-}
            forge_unicast "$gw" || return 1
            dns=${FORGE_IBFT_DNS:-} ;;
        BOUND|RENEW|REBIND|REBOOT|TIMEOUT)
            if [ "${new_ip_address:-}" != "$src" ]; then
                echo 'Forge network: DHCP offered a different address on the live iSCSI interface.' >&2
                return 1
            fi
            # Both classless options are arrays of decimal octets in our ISC
            # client configuration. An advertised classless list supersedes routers.
            routes=${new_forge_classless:-${new_forge_ms_classless:-}}
            if [ -n "$routes" ]; then
                gw=$(awk -v routes="$routes" 'BEGIN {
                    n=split(routes,a," ")
                    for (i=1;i<=n;i++) if (a[i] !~ /^[0-9]+$/ || a[i]+0>255) exit 1
                    for (i=1;i<=n;) {
                        width=a[i++]+0
                        if (width>32) exit 1
                        i+=int((width+7)/8)
                        if (i+3>n) exit 1
                        if (width==0 && !gateway) gateway=a[i]"."a[i+1]"."a[i+2]"."a[i+3]
                        i+=4
                    }
                    print gateway
                }') || return 1
            else
                gw=${new_routers%% *}
            fi
            dns=${new_domain_name_servers:-}
            ;;
        *) return 0 ;; # PREINIT, EXPIRE, FAIL, STOP and RELEASE must preserve root.
    esac
    /sbin/ip -o -4 addr show dev "$interface" | awk -v addr="$src" '
        $3=="inet" {split($4,a,"/"); if(a[1]==addr) found=1} END {exit !found}' || return 1
    if [ -z "$gw" ]; then
        # A renewal can withdraw the default. Only remove the route we own.
        /sbin/ip -4 route del default dev "$interface" metric 1024 2>/dev/null || :
        return 0
    fi
    forge_unicast "$gw" || return 1
    /sbin/ip -4 route replace default via "$gw" dev "$interface" src "$src" metric 1024 || return 1
    # Leave DNS to a separately configured interface when its default wins.
    default_dev=$(/sbin/ip -4 route show default | awk 'NR==1 {for(i=1;i<NF;i++) if($i=="dev") print $(i+1)}')
    [ "$default_dev" = "$interface" ] && [ -n "$dns" ] || return 0
    tmp=$(mktemp /tmp/forge-resolv.XXXXXX) || return 1
    # Preserve existing search domains and resolver options.
    if [ -f /etc/resolv.conf ]; then
        sed '/^[[:space:]]*nameserver[[:space:]]/d' /etc/resolv.conf > "$tmp"
    fi
    local servers=0
    for addr in $dns; do
        if forge_unicast "$addr"; then
            printf 'nameserver %s\n' "$addr" >> "$tmp"
            servers=$((servers+1))
        fi
    done
    if [ "$servers" -gt 0 ] && ! cmp -s "$tmp" /etc/resolv.conf; then
        cat "$tmp" > /etc/resolv.conf || { rm -f "$tmp"; return 1; }
    fi
    rm -f "$tmp"
}
forge_unicast() {
    awk -v value="$1" 'BEGIN {
        if (split(value,a,/\./)!=4 || a[1]+0<1 || a[1]+0==127 || a[1]+0>=224) exit 1
        for (i=1;i<=4;i++) if (a[i] !~ /^[0-9]+$/ || a[i]+0>255) exit 1
    }'
}
if [ "${FORGE_IBFT_DHCP:-}" = yes ]; then
    forge_status=1
    case " $(cat /proc/cmdline) " in
        *" forge_ibft=1 "*)
            if [[ "${interface:-}" =~ ^[a-zA-Z0-9_]{1,15}$ ]] &&
               [[ "${FORGE_IBFT_MAC:-}" =~ ^([0-9a-f]{2}:){5}[0-9a-f]{2}$ ]] &&
               [ "$(cat "/sys/class/net/$interface/address" 2>/dev/null)" = "$FORGE_IBFT_MAC" ]; then
                forge_shared_dhcp
                forge_status=$?
            fi ;;
    esac
    # The dedicated client must never fall through to the destructive stock
    # hook. ISC treats a nonzero BOUND or RENEW status as an address conflict
    # and sends DHCPDECLINE, even when only local routing or DNS setup failed.
    if [ "$forge_status" -ne 0 ]; then
        echo "Forge network: retained the iSCSI interface after a failed DHCP event ($reason)." >&2
        case "$reason" in FORGE_BOOT|TIMEOUT) exit 1 ;; esac
    fi
    exit 0
fi
