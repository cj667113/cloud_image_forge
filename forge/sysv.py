"""Read SysV init scripts and their configured order from a mounted guest."""
import posixpath
import re
import stat


SERVICE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.+-]{0,126}")
LIMIT = 512


def inspect_sysv(g):
    inittab = "/etc/inittab"
    if not g.is_file(inittab) or g.filesize(inittab) > 64 * 1024:
        return None
    entries = g.read_file(inittab).decode("utf-8", errors="replace").splitlines()
    # An inittab can also be present on a systemd or Upstart guest. Require
    # an actual runlevel transition that invokes the SysV rc dispatcher.
    dispatch = set()
    defaults = []
    for entry in entries:
        fields = entry.strip().split(":", 3)
        if len(fields) != 4 or fields[0].startswith("#"):
            continue
        _, levels, action, command = fields
        if action == "initdefault":
            defaults.append(levels)
        if action == "wait" and re.fullmatch(r"[0-6]", levels) and re.fullmatch(
                r"(?:/etc/rc\.d/rc|/etc/init\.d/rc|/etc/rc)[ \t]+" + levels, command):
            dispatch.add(levels)
    if not dispatch:
        return None
    runlevel = defaults[0] if len(defaults) == 1 and defaults[0] in dispatch else None
    directories = ("/etc/rc.d/init.d", "/etc/init.d")
    scripts = next((g.realpath(d) for d in directories if g.is_dir(d, followsymlinks=True)), None)
    if not scripts:
        return None
    names = sorted(name for name in g.ls(scripts) if SERVICE.fullmatch(name))
    truncated = len(names) > LIMIT
    names = names[:LIMIT]
    installed = {}
    for name, info in zip(names, g.lstatnslist(scripts, names)):
        mode = info["st_mode"]
        path = scripts + "/" + name
        if stat.S_ISLNK(mode) and g.is_file(path, followsymlinks=True):
            mode = g.statns(path)["st_mode"]
        if stat.S_ISREG(mode) and mode & 0o111:
            installed[name] = None
    if runlevel:
        candidates = (f"/etc/rc.d/rc{runlevel}.d", f"/etc/rc{runlevel}.d")
        rcdir = next((g.realpath(d) for d in candidates if g.is_dir(d, followsymlinks=True)), None)
        if rcdir:
            links = sorted(name for name in g.ls(rcdir) if re.fullmatch(r"S[0-9]{2}.+", name))
            truncated |= len(links) > LIMIT
            links = links[:LIMIT]
            for link, target in zip(links, g.readlinklist(rcdir, links)):
                service = link[3:]
                if not target or service not in installed or installed[service] is not None:
                    continue
                script = scripts + "/" + service
                if target in (script, posixpath.relpath(script, rcdir)):
                    installed[service] = int(link[1:3])
                elif g.is_file(rcdir + "/" + link, followsymlinks=True) and g.realpath(rcdir + "/" + link) == g.realpath(script):
                    installed[service] = int(link[1:3])
    return {"version": 1, "default_runlevel": runlevel, "truncated": truncated,
            "services": [{"name": name, "start_order": order} for name, order in installed.items()]}
