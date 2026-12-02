#!/bin/sh
# Early userspace for the pinned UEK4 x86_64 kernel and a named EL5 ext3 LVM root.
set -f
export PATH=/bin:/sbin
B=/bin/busybox
fail() {
    echo "Forge initramfs failed while $1" >/dev/console
    # Keep the diagnostic on the console until the operator selects the fallback.
    while :; do $B sleep 300; done
}
$B mount -t proc proc /proc || fail "mounting proc"
$B mount -t sysfs sysfs /sys || fail "mounting sysfs"
$B mount -t devtmpfs devtmpfs /dev || fail "mounting devtmpfs"
exec </dev/console >/dev/console 2>&1

# LOAD_MODULES

for arg in $($B cat /proc/cmdline); do
    case "$arg" in root=/dev/*/*) root=${arg#root=/dev/} ;; esac
done
vg=${root%/*}
lv=${root#*/}
case "$vg:$lv" in :*|*:|-*|*:-*|*[!a-zA-Z0-9_+.:\-]*) fail "reading the LVM root from GRUB" ;; esac
mapper=$($B printf '%s' "$vg" | $B sed 's/-/--/g')-$($B printf '%s' "$lv" | $B sed 's/-/--/g')
attempt=0
while [ ! -b "/dev/mapper/$mapper" ]; do
    /sbin/lvm vgchange -ay --ignorelockingfailure "$vg" && [ -b "/dev/mapper/$mapper" ] && break
    attempt=$((attempt + 1))
    [ "$attempt" -lt 30 ] || fail "activating the LVM root"
    $B sleep 1
done
$B mount -t ext3 -o ro "/dev/mapper/$mapper" /root || fail "mounting the LVM root"
# EL5 udev expects a labelable tmpfs and already-active LVM device nodes.
# Copy the populated devtmpfs before its startup scripts inspect /dev.
$B mount -t tmpfs -o mode=0755 tmpfs /root/dev || fail "mounting the guest device filesystem"
$B cp -a /dev/. /root/dev/ || fail "preserving the activated device nodes"
for fs in proc sys; do
    $B mount -o move "/$fs" "/root/$fs" || fail "transferring $fs"
done
exec $B switch_root /root /sbin/init
