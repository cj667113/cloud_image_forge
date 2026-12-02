import stat

import pytest

from forge.engine import EngineError, _validate_recipe
from forge.sysv import inspect_sysv
from test_systemd import FakeGuest


class SysvGuest(FakeGuest):
    def is_dir(self, path, followsymlinks=False):
        return super().is_dir(self._resolve(path) if followsymlinks else path)

    def is_file(self, path, followsymlinks=False):
        return (followsymlinks or path not in self.links) and super().is_file(path)

    def realpath(self, path):
        return self._resolve(path)

    def lstatnslist(self, directory, names):
        return [{"st_mode": stat.S_IFREG | (0o644 if name == "functions" else 0o755)} for name in names]

    def readlinklist(self, directory, names):
        return [self.links.get(directory + "/" + name, "") for name in names]


def test_sysv_inventory_uses_executable_scripts_and_resolves_default_runlevel_links():
    scripts = "/etc/rc.d/init.d/"
    rc = "/etc/rc.d/rc3.d/"
    guest = SysvGuest({"/etc/inittab": b"id:3:initdefault:\nl3:3:wait:/etc/rc.d/rc 3\n",
                       scripts + "sshd": b"", scripts + "cups": b"", scripts + "functions": b""},
                      {rc + "S55sshd": "../init.d/sshd", rc + "S40cups": "../init.d/sshd",
                       rc + "K20cups": "../init.d/cups", "/etc/rc.d/rc5.d/S90cups": "../init.d/cups"})
    result = inspect_sysv(guest)
    assert result["default_runlevel"] == "3" and not result["truncated"]
    assert result["services"] == [{"name": "cups", "start_order": None}, {"name": "sshd", "start_order": 55}]
    with pytest.raises(EngineError, match="uses SysV init"):
        _validate_recipe({"services": [{"name": "sshd.service", "action": "enable"}]},
                         {"os": {"arch": "x86_64"}, "sysv": result})


def test_inittab_without_runlevel_dispatch_does_not_identify_sysv():
    assert inspect_sysv(SysvGuest({"/etc/inittab": b"id:3:initdefault:\n"})) is None
