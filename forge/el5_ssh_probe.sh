# Called inside an offline virt-customize appliance. OpenSSH 4.3 has no
# sshd -T. Offer each supplied public key without possessing a signing key.
unset SSH_AUTH_SOCK
mkdir -m 700 "$forge_tmp"
forge_sshd=
cleanup() {
    if test -n "$forge_sshd"; then
        kill "$forge_sshd" 2>/dev/null || :
        wait "$forge_sshd" 2>/dev/null || :
    fi
    rm -f "$forge_tmp/key" "$forge_tmp/key.pub" "$forge_tmp/pid" "$forge_tmp/hosts" \
        "$forge_tmp/public" "$forge_tmp/public.pub" "$forge_tmp/client" "$forge_tmp/server"
    rmdir "$forge_tmp"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
ssh-keygen -q -t rsa -b 3072 -N "" -f "$forge_tmp/key"
/usr/sbin/sshd -t -f /etc/ssh/sshd_config -h "$forge_tmp/key"
# Each validation gets its own appliance with external networking disabled.
port=49222
awk -v port="$port" '{print "127.0.0.1,[127.0.0.1]:" port, $1, $2}' "$forge_tmp/key.pub" > "$forge_tmp/hosts"
/usr/sbin/sshd -D -e -f /etc/ssh/sshd_config -h "$forge_tmp/key" -p "$port" \
    -o ListenAddress=127.0.0.1 -o PidFile="$forge_tmp/pid" >"$forge_tmp/server" 2>&1 &
forge_sshd=$!
: > "$forge_tmp/public"
forge_probe() {
    # The named identity has a public half only. Only this identity may be offered.
    result=0
    /usr/bin/ssh -v -F /dev/null -2 -p "$port" -o ConnectTimeout=5 -o ConnectionAttempts=4 \
        -o GlobalKnownHostsFile=/dev/null -o UserKnownHostsFile="$forge_tmp/hosts" -o StrictHostKeyChecking=yes \
        -o BatchMode=yes -o IdentitiesOnly=yes -o PreferredAuthentications=publickey \
        -i "$forge_tmp/public" -l "$1" 127.0.0.1 /bin/false </dev/null >"$forge_tmp/client" 2>&1 || result=$?
    test "$result" = 255 && kill -0 "$forge_sshd" || { echo "EL5 SSH probe failed for $1" >&2; exit 1; }
    if test "$forge_passwords_disabled" = yes; then
        awk '/^debug1: Authentications that can continue: / {
            seen=1; list=$NF; sub(/\r$/, "", list); n=split(list,a,",")
            for(i=1;i<=n;i++) if(a[i]=="password" || a[i]=="keyboard-interactive") bad=1
        } END {exit !(seen && !bad)}' "$forge_tmp/client" || { echo 'EL5 daemon did not confirm password authentication is disabled' >&2; exit 1; }
    fi
    if test "$2" = key; then
        grep -Eq '^debug1: Server accepts key: pkalg ssh-rsa blen [0-9]+' "$forge_tmp/client" || {
            echo "EL5 OpenSSH did not accept the requested RSA key for $1" >&2
            exit 1
        }
    fi
}
