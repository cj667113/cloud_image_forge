# Verify the guest service configuration over an isolated loopback SSH2
# connection using the new client's current algorithms and a temporary host key.
unset SSH_AUTH_SOCK
export PATH=/usr/libexec/forge-openssh:$PATH
mkdir -m 700 "$forge_tmp"
forge_sshd=
cleanup() {
    if test -n "$forge_sshd"; then
        kill "$forge_sshd" 2>/dev/null || :
        wait "$forge_sshd" 2>/dev/null || :
    fi
    rm -f "$forge_tmp/key" "$forge_tmp/key.pub" "$forge_tmp/public.pub" "$forge_tmp/effective" \
          "$forge_tmp/pid" "$forge_tmp/hosts" "$forge_tmp/client" "$forge_tmp/server"
    rmdir "$forge_tmp"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
ssh-keygen -q -t rsa -b 3072 -N "" -f "$forge_tmp/key"
sshd_bin=/usr/libexec/forge-openssh/sshd
port=49222
"$sshd_bin" -t -f /etc/ssh/sshd_config -h "$forge_tmp/key"
"$sshd_bin" -T -f /etc/ssh/sshd_config -h "$forge_tmp/key" > "$forge_tmp/effective"
forge_effective() {
    grep -Fxi "$1 $2" "$forge_tmp/effective" >/dev/null || {
        echo "Modern OpenSSH did not preserve the requested $1 setting" >&2; exit 1;
    }
}
awk -v port="$port" '{print "[127.0.0.1]:" port, $1, $2}' "$forge_tmp/key.pub" > "$forge_tmp/hosts"
"$sshd_bin" -D -e -f /etc/ssh/sshd_config -h "$forge_tmp/key" -p "$port" \
    -o ListenAddress=127.0.0.1 -o PidFile="$forge_tmp/pid" >"$forge_tmp/server" 2>&1 &
forge_sshd=$!
: > "$forge_tmp/public.pub"
forge_probe() {
    result=0
    ssh -vv -F /dev/null -T -p "$port" -o ConnectTimeout=4 -o ConnectionAttempts=4 \
        -o GlobalKnownHostsFile=/dev/null -o UserKnownHostsFile="$forge_tmp/hosts" -o StrictHostKeyChecking=yes \
        -o KexAlgorithms=curve25519-sha256 -o HostKeyAlgorithms=rsa-sha2-512 -o BatchMode=yes \
        -o IdentitiesOnly=yes -o PreferredAuthentications=publickey -i "$forge_tmp/public.pub" \
        -l "$1" 127.0.0.1 /bin/false </dev/null >"$forge_tmp/client" 2>&1 || result=$?
    if ! { test "$result" = 255 && kill -0 "$forge_sshd" &&
           grep -Fq 'kex: algorithm: curve25519-sha256' "$forge_tmp/client" &&
           grep -Fq 'kex: host key algorithm: rsa-sha2-512' "$forge_tmp/client" &&
           grep -q '^debug1: Authentications that can continue:' "$forge_tmp/client"; }; then
        echo 'Modern OpenSSH did not complete its Curve25519 and RSA/SHA-2 handshake' >&2; exit 1
    fi
    if test "$2" = key && ! grep -q '^debug1: Server accepts key:' "$forge_tmp/client"; then
        echo "Modern OpenSSH did not accept the requested key for $1" >&2; exit 1
    fi
}
