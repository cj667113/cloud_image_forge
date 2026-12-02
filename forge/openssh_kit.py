"""Build and verify the x86_64 EL5 OpenSSH kit in the native Docker build stage."""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile

from .kernel_kit import packages

SSH = "openssh-10.6p2"
CRYPTO = "libressl-4.4.1"
SECCOMP_HEADERS = "kernel-headers-3.10.0-1160.el7.x86_64.rpm"
GUEST_DIR = "/usr/libexec/forge-openssh"
PROGRAMS = ("sshd", "sshd-auth", "sshd-session", "ssh", "ssh-keygen")
ORACLE = "https://yum.oracle.com/repo/OracleLinux/OL5/latest/x86_64/getPackage/"
OPENBSD = "https://cdn.openbsd.org/pub/OpenBSD/"


def inventory():
    urls = {SSH + ".tar.gz": OPENBSD + "OpenSSH/portable/", CRYPTO + ".tar.gz": OPENBSD + "LibreSSL/"}
    result = {}
    for line in Path(__file__).with_name("el5_openssh_sources.sha256").read_text().splitlines():
        checksum, name = line.split()
        base = ORACLE if name.endswith(".rpm") else urls[name]
        if name == SECCOMP_HEADERS:
            base = ORACLE.replace("/OL5/", "/OL7/")
        result[name] = (base + name, checksum)
    return result


def prepare_sysroot(inputs, sysroot):
    sysroot.mkdir()
    for name in sorted(inventory()):
        if name.endswith(".rpm") and name != SECCOMP_HEADERS:
            subprocess.run(["bsdtar", "--no-same-owner", "--no-same-permissions", "-xf", inputs / name,
                            "-C", sysroot], check=True)
    # Use the modern kernel UAPI only for the seccomp/filter constants. Keep
    # the target libc and the remaining headers at their EL5 interfaces.
    subprocess.run(["bsdtar", "-xf", inputs / SECCOMP_HEADERS, "-C", sysroot,
                    "./usr/include/linux/seccomp.h", "./usr/include/linux/prctl.h",
                    "./usr/include/linux/futex.h"], check=True)
    # The compiler must resolve the RPMs' absolute library links inside EL5.
    for path in sysroot.rglob("*"):
        if path.is_symlink() and (link := path.readlink()).is_absolute():
            path.unlink()
            path.symlink_to(os.path.relpath(sysroot / str(link).lstrip("/"), path.parent))
    # glibc 2.5 predates these endian.h macros used by portable LibreSSL.
    # This sysroot is exclusively x86_64, where little-endian is native.
    with (sysroot / "usr/include/endian.h").open("a") as header:
        for bits in (16, 32, 64):
            for prefix in (f"htobe{bits}", f"be{bits}toh"):
                header.write(f"\n#define {prefix}(x) __builtin_bswap{bits}(x)\n")
            for prefix in (f"htole{bits}", f"le{bits}toh"):
                header.write(f"\n#define {prefix}(x) ((__uint{bits}_t)(x))\n")


def verified_binary(path, daemon):
    data = path.read_bytes()
    if data[:6] != b"\x7fELF\x02\x01" or data[18:20] != b"\x3e\x00":
        raise ValueError("Expected an x86_64 ELF executable: " + path.name)
    dep = subprocess.check_output(["readelf", "-Wd", path], text=True)
    if re.search(r"\((?:RPATH|RUNPATH)\)|\[lib(?:ssl|crypto)\.so", dep):
        raise ValueError("Unexpected loader path or crypto dependency in " + path.name)
    abi = subprocess.check_output(["readelf", "-WV", path], text=True)
    versions = re.findall(r"\bGLIBC_([\d.]+)\b", abi)
    if not versions or max(tuple(map(int, v.split("."))) for v in versions) > (2, 5):
        raise ValueError("OpenSSH binary exceeds the EL5 glibc ABI: " + path.name)
    if daemon and not all(lib in dep for lib in ("libpam.so.0", "libselinux.so.1", "libgssapi_krb5.so.2")):
        raise ValueError("The SSH session helper lacks EL5 integration libraries")
    return data


def build(output, inputs, work):
    sysroot, crypto_prefix = work / "sysroot", work / "crypto"
    prepare_sysroot(inputs, sysroot)
    for source in (SSH, CRYPTO):
        subprocess.run(["tar", "-xzf", inputs / (source + ".tar.gz"), "-C", work], check=True)
    env = dict(os.environ, LC_ALL="C", TZ="UTC", SOURCE_DATE_EPOCH="1793868654",
               CC=f"x86_64-linux-gnu-gcc --sysroot={sysroot} -B{sysroot}/usr/lib64/",
               CFLAGS=f"-O2 -fgnu89-inline -fPIC -ffile-prefix-map={work}=/usr/src/forge",
               LDFLAGS=f"-Wl,-rpath-link,{sysroot}/lib64 -Wl,-rpath-link,{sysroot}/usr/lib64 -Wl,--exclude-libs,ALL")
    jobs = "-j" + str(min(8, os.cpu_count() or 1))
    crypto = work / CRYPTO
    subprocess.run(["./configure", f"--prefix={crypto_prefix}", "--with-openssldir=/etc/pki/tls",
                    "--disable-shared", "--enable-static", "--disable-tests"], env=env, cwd=crypto, check=True)
    subprocess.run(["make", jobs, "-C", "crypto"], env=env, cwd=crypto, check=True)
    (crypto_prefix / "lib").mkdir(parents=True)
    shutil.copyfile(crypto / "crypto/.libs/libcrypto.a", crypto_prefix / "lib/libcrypto.a")
    shutil.copytree(crypto / "include/openssl", crypto_prefix / "include/openssl")

    ssh = work / SSH
    # Adapt the native SELinux file-context API and the stock EL5 kernel fallback.
    subprocess.run(["patch", "-p1", "-i", Path(__file__).with_name("el5_openssh_compat.patch").resolve()], cwd=ssh, check=True)
    env.update(LIBS="-lpthread", CPPFLAGS=f"-I{sysroot}/usr/kerberos/include",
               PKG_CONFIG_LIBDIR=f"{sysroot}/usr/lib64/pkgconfig", PKG_CONFIG_SYSROOT_DIR=str(sysroot))
    subprocess.run(["./configure", "--prefix=/usr", "--sysconfdir=/etc/ssh", f"--libexecdir={GUEST_DIR}",
                    "--with-privsep-user=sshd", "--with-privsep-path=/var/empty/sshd", "--with-pam",
                    "--with-selinux", f"--with-kerberos5={sysroot}/usr/kerberos", "--without-rpath",
                    "--with-sandbox=seccomp_filter", f"--with-ssl-dir={crypto_prefix}"], env=env, cwd=ssh, check=True)
    subprocess.run(["make", jobs, *PROGRAMS], env=env, cwd=ssh, check=True)
    files = {}
    for name in PROGRAMS:
        subprocess.run(["x86_64-linux-gnu-strip", ssh / name], check=True)
        files[name] = verified_binary(ssh / name, name == "sshd-session")
    files["LICENSE"] = (ssh / "LICENCE").read_bytes() + b"\n\nLibreSSL\n\n" + (crypto / "COPYING").read_bytes()
    write_kit(output, files)


def write_kit(output, files):
    output.mkdir(exist_ok=True, parents=True)
    with (output / "payload.tar.gz").open("wb") as raw, gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as gz, \
            tarfile.open(fileobj=gz, mode="w|", format=tarfile.USTAR_FORMAT) as archive:
        for name, data in files.items():
            entry = tarfile.TarInfo(f"{GUEST_DIR[1:]}/{name}")
            entry.mode = 0o644 if name == "LICENSE" else 0o755
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
    manifest = {"architecture": "x86_64", "version": SSH.removeprefix("openssh-"),
                "payload_sha256": hashlib.sha256((output / "payload.tar.gz").read_bytes()).hexdigest(),
                "files": {GUEST_DIR + "/" + n: hashlib.sha256(v).hexdigest() for n, v in files.items()}}
    (output / "manifest.json").write_text(json.dumps(manifest, sort_keys=True) + "\n")


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("output", type=Path)
    cli.add_argument("--packages", type=Path, help="use already downloaded packages and verify all input hashes")
    args = cli.parse_args()
    with tempfile.TemporaryDirectory(prefix="forge-openssh-") as scratch:
        work = Path(scratch)
        inputs = args.packages.resolve() if args.packages else work
        packages(inputs, not args.packages, inventory())
        build(args.output.resolve(), inputs, work)
