#!/bin/sh
# Run in the mounted guest after package and boot configuration edits.
set -eu
export LC_ALL=C
die() { echo "$*" >&2; exit 1; }

# EL5 mkinitrd probes the appliance's hardware. Carry over the original boot
# storage modules and LVM root so an export can still boot on its own hardware.
rebuild_nash() {
    archive=/boot/initrd-"$version".img
    test -f "$archive" || die "No existing nash initrd for $version"
    temp=$(mktemp -d /boot/.forge-initrd.XXXXXX)
    trap 'rm -rf "$temp"' EXIT
    read_init() {
        gzip -t "$1" || die "Invalid gzip-compressed initrd $1"
        gzip -dc "$1" | cpio -i --to-stdout --quiet 'init' './init'
    }
    read_init "$archive" > "$temp/before"
    grep -qx '#!/bin/nash' "$temp/before" || die "Expected an EL5 nash init script in $archive"
    root=$(awk '$1 == "mkrootdev" {print $NF; n++} END {if (n != 1) exit 1}' "$temp/before") ||
        die "Expected one root device in $archive"
    case "$root" in /dev/*|UUID=*|LABEL=*) ;; *) die "Cannot determine the original nash root in $archive";; esac
    set -- "--rootdev=$root"
    # Only literal /lib/<module>.ko entries become mkinitrd arguments.
    drivers=$(awk '$1 == "insmod" {
        if ($2 !~ /^\/lib\/[[:alnum:]_-]+\.ko$/) exit 1
        sub(/^\/lib\//, "", $2); sub(/\.ko$/, "", $2); print $2; count++
    } END {if (!count) exit 1}' "$temp/before") || die "Cannot identify the original nash drivers in $archive"
    for driver in $drivers; do set -- "$@" "--preload=$driver"; done
    mkinitrd "$@" "$temp/image" "$version"
    read_init "$temp/image" > "$temp/after"
    awk '$1 == "mkrootdev" {print $NF}' "$temp/after" | grep -Fxq -- "$root" || die "The rebuilt initrd lost its original root for $version"
    if grep -q '^lvm vgchange ' "$temp/before"; then
        grep -q '^lvm vgchange ' "$temp/after" || die "The rebuilt initrd lost LVM activation for $version"
    fi
    for driver in $drivers; do
        grep -Eq "^[[:space:]]*insmod[[:space:]]+/lib/${driver}\.ko([[:space:]]|$)" "$temp/after" || die "The rebuilt initrd lost $driver for $version"
    done
    chmod --reference="$archive" "$temp/image"
    mv -f "$temp/image" "$archive"
    rm -rf "$temp"
    trap - EXIT
}

# Debian and Ubuntu can install either implementation of update-initramfs.
# Ask the guest's package database after package edits, including usrmerged paths.
backend=mkinitrd
if command -v dracut >/dev/null; then backend=dracut; fi
if command -v update-initramfs >/dev/null && { test -f /etc/debian_version || test "$backend" != dracut; }; then
    owner=
    if command -v dpkg-query >/dev/null; then
        owner=$(dpkg-query -S '*/sbin/update-initramfs' 2>/dev/null) || owner=
    fi
    case "$owner" in
        dracut:*|dracut-core:*) backend=dracut ;;
        *) backend=initramfs-tools ;;
    esac
fi

found=
for kernel in /boot/vmlinuz-*; do
    test -f "$kernel" || continue
    version=${kernel#/boot/vmlinuz-}
    case "$version" in 0-rescue-*) continue;; ''|*[!A-Za-z0-9_.+~-]*) die "Unsupported installed kernel version";; esac
    found=yes
    if test "$backend" = initramfs-tools; then
        path=/boot/initrd.img-"$version"
        mode=-c
        test ! -f "$path" || mode=-u
        update-initramfs "$mode" -k "$version"
    elif test "$backend" = dracut; then
        path=/boot/initramfs-"$version".img
        if test -f /boot/initrd.img-"$version" || { test -f /etc/debian_version && test ! -f "$path"; }; then
            path=/boot/initrd.img-"$version"
        fi
        set -- --force --no-hostonly
        if dracut --help 2>&1 | grep -q -- '--no-hostonly-cmdline'; then
            set -- "$@" --no-hostonly-cmdline
        fi
        dracut "$@" "$path" "$version"
    elif command -v mkinitrd >/dev/null; then
        path=/boot/initrd-"$version".img
        rebuild_nash
    else
        die "No supported initramfs generator found for $version"
    fi
    test -s "$path" || die "Initramfs generation did not produce $path"
done
test -n "$found" || die "No installed non-rescue kernel was found for initramfs preparation"
