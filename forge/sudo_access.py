"""Apply and verify an explicit passwordless sudo grant to a local login account."""
from pathlib import PurePosixPath
import shlex


def administrators(options):
    return [user["username"] for user in options.get("users", []) if user.get("grant_admin")]


def _sudo_rs(g):
    target = g.realpath("/usr/bin/sudo") if g.exists("/usr/bin/sudo") else ""
    return PurePosixPath(target).name == "sudo-rs" or "/cargo/bin/" in target


def policy_path(g):
    if _sudo_rs(g) and g.exists("/etc/sudoers-rs"):
        return "/etc/sudoers-rs"
    return "/etc/sudoers"


def check_policy(g, names, accounts, *, install=False):
    from .ssh_access import LIMIT, USERNAME, _login_uid_min, _login_user, _read
    path = policy_path(g)
    if not g.exists(path):
        raise ValueError("Administrator access requires sudo and a local sudoers policy in the guest")
    text = _read(g, path)
    for protected in ("/", "/etc", path):
        stat = g.statns(protected)
        if stat["st_uid"] != 0 or stat["st_mode"] & 0o022:
            raise ValueError("Administrator access requires a root-owned policy protected from other writers: " + protected)
    append = ""
    uid_min = _login_uid_min(g)
    sudo_rs = _sudo_rs(g)
    lines = text.splitlines()
    for name in names:
        user = accounts.get(name)
        if (not USERNAME.fullmatch(name) or not user or user["uid"] == 0 or not _login_user(user, uid_min)
                or not g.is_file(g.realpath(user["shell"]))
                or PurePosixPath(g.realpath(user["shell"])).name in {"false", "nologin", "true"}
                or sum(u["uid"] == user["uid"] for u in accounts.values()) != 1):
            raise ValueError("Administrator access requires a unique non-root local login identity: " + name)
        marker = "# Cloud Image Forge administrator: " + name
        rule = name + " ALL=(root) NOPASSWD: ALL"
        # Classic sudo may inherit requiretty from an include or NSS policy.
        # sudo-rs does not implement that option.
        defaults = "" if sudo_rs else "Defaults:" + name + " !requiretty\n"
        block = marker + "\n" + defaults + rule + "\n"
        if "\n" + block in "\n" + text and lines.count(marker) == 1:
            continue
        if marker in lines:
            raise ValueError("The managed sudo grant has been changed for " + name)
        if not install:
            raise ValueError("The managed administrator grant is missing for " + name)
        append += "\n" + block
    if append:
        if len((text + append).encode()) > LIMIT:
            raise ValueError("The requested grants exceed the sudoers file size limit")
        # Appending preserves all existing bytes, ownership, mode, ACL and
        # SELinux context. This also works on EL5 without an active includedir.
        g.write_append(path, append.encode())
        text += append
    return path, text


def verification_script(names):
    if not names:
        return ""
    commands = [
        "set -eu", "export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin",
        "command -v sudo >/dev/null && command -v visudo >/dev/null && command -v su >/dev/null || "
        "{ echo 'Administrator access requires sudo, visudo and su in the guest' >&2; exit 1; }",
        "visudo -c >/dev/null || { echo 'The guest sudoers policy failed validation' >&2; exit 1; }",
    ]
    for name in names:
        account = shlex.quote(name)
        # Test the actual account after dropping root. -k ignores cached
        # credentials and -n disallows password prompts.
        check = 'printf "%s:%s:" "$(id -un)" "$(id -u)"; exec sudo -k -n -u root /usr/bin/id -u'
        commands.append(f"forge_uid=$(awk -F: -v u={account} '$1 == u {{print $3}}' /etc/passwd)")
        commands.append(f'test "$(su -s /bin/sh -c {shlex.quote(check)} {account} </dev/null)" = "{name}:$forge_uid:0" || '
                        f"{{ echo 'Passwordless administrator access could not be verified for {name}' >&2; exit 1; }}")
    return "\n".join(commands)
