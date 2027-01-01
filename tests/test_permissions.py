"""Only the administrator's system executable may receive capabilities."""
import os
from pathlib import Path
import stat
import subprocess
from types import SimpleNamespace

import pytest

import netaudit_core as core


def test_untrusted_path_cannot_select_an_executable(tmp_path, monkeypatch):
    fake = tmp_path / "nmap"
    fake.write_text("#!/bin/sh\nexit 1\n")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path))
    assert core.nmap_path() == str(fake)
    assert not core.trusted_nmap()
    script = (Path(__file__).resolve().parents[1] / "install.sh").read_text()
    # Test the installer's guard in isolation, without installing anything.
    guard = script[script.index("trusted_nmap() {"):script.index("if ! trusted_nmap;")]
    assert subprocess.run(["/bin/bash", "-c", guard + "trusted_nmap"]).returncode == 1


@pytest.mark.parametrize("unsafe,uid,mode", [
    (None, 0, 0),
    ("/", 0, stat.S_IFDIR | 0o777),
    ("/usr", 1000, stat.S_IFDIR | 0o755),
    ("/usr/bin", 0, stat.S_IFDIR | 0o775),
    ("/usr/bin", 0, stat.S_IFLNK | 0o755),
    ("/usr/bin/nmap", 1000, stat.S_IFREG | 0o755),
    ("/usr/bin/nmap", 0, stat.S_IFREG | 0o757),
    ("/usr/bin/nmap", 0, stat.S_IFREG | 0o644),
    ("/usr/bin/nmap", 0, stat.S_IFLNK | 0o755),
    ("/usr/bin/nmap", 0, stat.S_IFDIR | 0o755),
    ("/usr/bin/nmap", None, None),
])
def test_system_nmap_trust_chain(monkeypatch, unsafe, uid, mode):
    def info(path):
        if path == unsafe:
            if uid is None:
                raise FileNotFoundError
            return SimpleNamespace(st_uid=uid, st_mode=mode)
        kind = stat.S_IFREG if path == "/usr/bin/nmap" else stat.S_IFDIR
        return SimpleNamespace(st_uid=0, st_mode=kind | 0o755)

    with monkeypatch.context() as patch:
        patch.setattr(core, "nmap_path", lambda: "/usr/bin/nmap")
        patch.setattr(os, "lstat", info)
        trusted = core.trusted_nmap()
    assert trusted is (unsafe is None)
