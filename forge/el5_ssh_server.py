"""Install and recognize the modern OpenSSH server on the stock CentOS 5.11 guest."""
import hashlib
import json
from pathlib import Path
import re
import tarfile
import tempfile

from .architecture import normalize_arch, worker_arch

KIT = Path("/opt/forge-el5-openssh")
BIN = "/usr/libexec/forge-openssh"
DAEMON = BIN + "/sshd"
PROGRAMS = ("sshd", "sshd-auth", "sshd-session", "ssh", "ssh-keygen")
PAYLOAD_FILES = (*PROGRAMS, "LICENSE")
VENDOR_DAEMON = "4a5dc3f7f7c4427b1516cc1386dc4b22313b24491ad1ae7c2508c6087b42a954"
# Reversible substitutions in the checksum-verified EL5 service. Keep the stock
# PID, signal and runlevel handling, and generate an RSA host key on first boot.
SERVICE_EDITS = (("SSHD=/usr/sbin/sshd\n", "SSHD=" + DAEMON + "\n"),
                 ("\tdo_rsa1_keygen\n\tdo_rsa_keygen\n\tdo_dsa_keygen\n", "\tdo_rsa_keygen\n"))
# Only enable the automatic migration for the old server's reviewed global
# configuration. Hand other launch and authentication policies back to their owner.
SUPPORTED_DIRECTIVES = {
    "protocol", "syslogfacility", "passwordauthentication", "challengeresponseauthentication",
    "gssapiauthentication", "gssapicleanupcredentials", "usepam", "acceptenv", "x11forwarding",
    "subsystem", "permitrootlogin", "pubkeyauthentication", "authorizedkeysfile", "usedns",
}
CONTEXTS = {
    BIN + "/sshd(-auth|-session)?": "sshd_exec_t",
    BIN + "/ssh": "ssh_exec_t",
    BIN + "/ssh-keygen": "ssh_keygen_exec_t",
}


def service_script(text, *, install):
    for old, new in SERVICE_EDITS:
        before, after = (old, new) if install else (new, old)
        if text.count(before) != 1:
            raise ValueError("Unexpected CentOS 5 SSH service script")
        text = text.replace(before, after, 1)
    return text


def is_managed(text):
    return "SSHD=" + DAEMON in text.splitlines()


def manifest():
    try:
        data = json.loads((KIT / "manifest.json").read_text())
    except (ValueError, OSError) as exc:
        raise ValueError("The worker needs a readable CentOS 5 OpenSSH kit manifest") from exc
    if (data.get("architecture") != "x86_64" or not re.fullmatch(r"[0-9]+[.][0-9]+p[0-9]+", data.get("version", ""))
            or set(data.get("files", {})) != {BIN + "/" + name for name in PAYLOAD_FILES}
            or not all(re.fullmatch("[a-f0-9]{64}", d) for d in [data.get("payload_sha256", ""), *data["files"].values()])
            or not (KIT / "payload.tar.gz").is_file()):
        raise ValueError("The worker needs a complete CentOS 5 OpenSSH kit")
    return data


def verify_install(g, data):
    from .ssh_access import _safe
    _safe(g, BIN)
    if not g.is_dir(BIN) or set(g.ls(BIN)) != set(PAYLOAD_FILES):
        raise ValueError("Unexpected installed OpenSSH programs in " + BIN)
    for path in (BIN, *data["files"]):
        _safe(g, path, regular=path != BIN)
        stat = g.statns(path)
        if stat["st_uid"] != 0 or stat["st_gid"] != 0 or stat["st_mode"] & 0o7777 != (0o644 if path == BIN + "/LICENSE" else 0o755):
            raise ValueError("Unexpected OpenSSH ownership or permissions: " + path)
        if path != BIN and (not g.is_file(path) or g.checksum("sha256", path) != data["files"][path]):
            raise ValueError("Installed OpenSSH binary differs from the worker kit: " + path)


def selected_kernel(platform, boot):
    # Unknown EFI entries can select a different kernel from the BIOS menu.
    if boot.get("mode") != "bios" and not platform.get("modern_kernel_uek6_bm", {}).get("prepared"):
        return None
    versions = {evidence["selected_kernel"] for name in ("modern_kernel", "modern_kernel_uek6", "emulated_ide", "legacy_virtio")
                if (evidence := platform.get(name)) and not evidence.get("errors") and evidence.get("selected_kernel")}
    return versions.pop() if len(versions) == 1 else None


def check_boot_kernels(g, selected):
    from .ssh_access import _read
    kernels = g.glob_expand("/boot/vmlinuz-*")
    paths = ["/boot/vmlinuz-" + selected] if selected else kernels
    if not paths or len(paths) > 128:
        raise ValueError("Refresh the boot kernel inventory before selecting the OpenSSH upgrade")
    for path in paths:
        version = path.removeprefix("/boot/vmlinuz-")
        if path not in kernels or not re.fullmatch(r"[A-Za-z0-9_.+-]{1,120}", version):
            raise ValueError("The selected boot kernel could not be identified for the OpenSSH upgrade")
        if re.fullmatch(r"2\.6\.18-[A-Za-z0-9_.+-]+\.el5", version):
            continue
        config = _read(g, "/boot/config-" + version, optional=True).splitlines()
        if not {"CONFIG_SECCOMP=y", "CONFIG_SECCOMP_FILTER=y"}.issubset(config):
            raise ValueError("OpenSSH needs a boot kernel with seccomp filtering or a stock 2.6.18 EL5 kernel; check " + version)


def inspect_server(g, arch, service, directives, selected=None):
    from .ssh_access import _read, _safe, _selinux_policy
    try:
        if normalize_arch(arch) != "x86_64" or not re.fullmatch(r"CentOS release 5\.11 \(Final\)", _read(g, "/etc/redhat-release").strip()):
            raise ValueError("Automatic OpenSSH installation supports CentOS 5.11 x86_64")
        if g.checksum("sha256", "/usr/sbin/sshd") != VENDOR_DAEMON:
            raise ValueError("The original CentOS 5.11 OpenSSH server has been customized")
        unknown = sorted({key for _, _, key, _ in directives} - SUPPORTED_DIRECTIVES)
        if unknown:
            raise ValueError("Custom SSH directives require review: " + ", ".join(unknown))
        for _, _, key, values in directives:
            if not values or (key not in {"acceptenv", "subsystem", "authorizedkeysfile"} and len(values) != 1):
                raise ValueError("Unexpected CentOS SSH configuration arguments: " + key)
            if key == "subsystem" and values != ["sftp", "/usr/libexec/openssh/sftp-server"]:
                raise ValueError("A custom SSH subsystem requires review")
        if not g.is_file("/etc/pam.d/sshd") or not g.is_dir("/var/empty/sshd"):
            raise ValueError("The CentOS SSH PAM configuration and privilege separation directory are required")
        if _selinux_policy(g) and not all(g.is_file(p) for p in ("/usr/sbin/semanage", "/usr/sbin/matchpathcon", "/sbin/restorecon")):
            raise ValueError("The guest needs semanage, matchpathcon and restorecon for the OpenSSH service labels")
        _safe(g, BIN)
        for parent in ("/usr", "/usr/libexec"):
            stat = g.statns(parent)
            if not g.is_dir(parent) or stat["st_uid"] != 0 or stat["st_mode"] & 0o022:
                raise ValueError("A root-owned, protected OpenSSH parent directory is required: " + parent)
        if worker_arch() != "x86_64" and not (KIT / "manifest.json").is_file():
            raise ValueError("Use the x86_64 worker to inspect and apply the CentOS 5 SSH server upgrade")
        data = manifest()
        managed = is_managed(service)
        if managed:
            verify_install(g, data)
        elif g.exists(BIN):
            raise ValueError("The OpenSSH installation directory is already occupied")
        try:
            check_boot_kernels(g, selected)
        except (ValueError, RuntimeError) as exc:
            return {"status": "unavailable", "reason": str(exc), "kernel_unsupported": True}
        return {"status": "installed" if managed else "eligible", "version": data["version"],
                **({"selected_kernel": selected} if selected else {})}
    except (ValueError, RuntimeError, AttributeError, OSError, KeyError, TypeError) as exc:
        return {"status": "unavailable", "reason": "The worker OpenSSH kit is unavailable" if isinstance(exc, OSError) else str(exc)}


def install(g, arch, service, directives, selected=None):
    from .ssh_access import CONFIG, EL5_INIT, _read, _write
    evidence = inspect_server(g, arch, service, directives, selected)
    if evidence["status"] == "installed":
        return False
    if evidence["status"] != "eligible":
        raise ValueError(evidence["reason"])
    data = manifest()
    payload = KIT / "payload.tar.gz"
    with payload.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != data["payload_sha256"]:
            raise ValueError("OpenSSH payload checksum does not match the worker manifest")
    g.mkdir(BIN)
    g.chown(0, 0, BIN)
    g.chmod(0o755, BIN)
    with tarfile.open(payload, "r:gz") as archive:
        members = archive.getmembers()
        if ({m.name for m in members} != {p.lstrip("/") for p in data["files"]}
                or len(members) != len(PAYLOAD_FILES)):
            raise ValueError("Unexpected files in the worker OpenSSH payload")
        for member in members:
            if not member.isfile() or not 0 < member.size <= 32 * 1024**2:
                raise ValueError("Invalid OpenSSH binary in the worker kit")
            path = "/" + member.name
            blob = archive.extractfile(member).read()
            if hashlib.sha256(blob).hexdigest() != data["files"][path]:
                raise ValueError("OpenSSH program checksum does not match the worker manifest")
            # guestfs write has a protocol message size limit. Stream larger
            # binaries through the file transfer channel.
            with tempfile.NamedTemporaryFile() as temp:
                temp.write(blob)
                temp.flush()
                g.upload(temp.name, path)
            g.chown(0, 0, path)
            g.chmod(0o644 if member.name.endswith("/LICENSE") else 0o755, path)
    verify_install(g, data)
    # EL5 allowed root password login by default, subject to PAM and the
    # configured authentication methods. Preserve the effective setting.
    keys = {key for _, _, key, _ in directives}
    old_defaults = [line for key, line in (("permitrootlogin", "PermitRootLogin yes"), ("usedns", "UseDNS yes"))
                    if key not in keys]
    if old_defaults:
        config = _read(g, CONFIG)
        meta = g.statns(CONFIG)
        _write(g, CONFIG, config.rstrip("\n") + "\n" + "\n".join(old_defaults) + "\n",
               meta["st_mode"] & 0o7777, meta["st_uid"], meta["st_gid"])
    _write(g, EL5_INIT, service_script(service, install=True), mode=0o755)
    return True


def auth_settings(directives, disable_password):
    """Check first-value semantics and the legacy effective authentication defaults."""
    settings = {}
    for _, _, key, values in directives:
        if key in {"passwordauthentication", "challengeresponseauthentication", "usepam",
                   "gssapiauthentication", "gssapicleanupcredentials", "permitrootlogin",
                   "pubkeyauthentication", "usedns"}:
            settings.setdefault(key, values[0].lower())
    settings["kbdinteractiveauthentication"] = settings.pop("challengeresponseauthentication", "yes")
    settings.setdefault("usepam", "no")
    settings.setdefault("pubkeyauthentication", "yes")
    settings.setdefault("passwordauthentication", "yes")
    settings.setdefault("gssapiauthentication", "no")
    if settings.get("permitrootlogin") == "without-password":
        settings["permitrootlogin"] = "prohibit-password"  # sshd -T's canonical spelling.
    if disable_password:
        settings.update(passwordauthentication="no", kbdinteractiveauthentication="no")
    return settings


def label_setup(g):
    import shlex
    from .ssh_access import _selinux_policy
    policy = _selinux_policy(g)
    if not policy:
        return ""
    commands = ["set -eu"]
    for pattern, kind in CONTEXTS.items():
        commands.append("/usr/sbin/semanage fcontext -S " + shlex.quote(policy)
                        + " -a -t " + kind + " " + shlex.quote(pattern))
    return "\n".join(commands) + "\n"


def verify_labels(g):
    from .ssh_access import _context, _selinux_policy
    if not _selinux_policy(g):
        return
    for program in PROGRAMS:
        path = BIN + "/" + program
        kind = next(kind for pattern, kind in CONTEXTS.items() if re.fullmatch(pattern, path))
        stored = _context(g.lgetxattr(path, "security.selinux"))
        if stored.split(":")[2] != kind:
            raise ValueError("Unexpected CentOS OpenSSH SELinux label: " + path)
        expected = _context(g.command(["/usr/sbin/matchpathcon", "-n", path]))
        if expected != stored:
            raise ValueError("The SELinux policy did not retain the OpenSSH file context: " + path)
