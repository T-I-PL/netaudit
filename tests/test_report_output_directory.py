import json
import os
from pathlib import Path
import stat
import pytest
import netaudit_core as core
import netaudit_server as srv
import netaudit_storage as storage


SCAN = {"id": "test-1", "name": "Office", "targets": ["192.0.2.10"], "target_key": "192.0.2.10",
        "date": "2026-01-02 03:00", "started": "2026-01-02T03:00:00", "duration": 5,
        "hosts": [], "findings": [], "params": {}}


def mode(path):
    return stat.S_IMODE(path.stat().st_mode)


@pytest.fixture
def data(tmp_path, monkeypatch):
    folder = tmp_path / "netaudit"
    for var, name in (("DATA_DIR", ""), ("SCAN_DIR", "scans"), ("RAW_DIR", "raw"),
                      ("PROFILES", "profiles.json"), ("SETTINGS", "settings.json")):
        monkeypatch.setattr(core, var, str(folder / name))
    monkeypatch.setitem(srv.CFG, "langs", ["en", "pl"])
    monkeypatch.setitem(srv.CFG, "reports", str(folder / "reports"))
    return folder


@pytest.mark.parametrize("kind", ["symlink", "hardlink"])
def test_writing_replaces_entry_not_target(tmp_path, kind):
    other = tmp_path / "other"
    other.write_text("unchanged")
    other.chmod(0o644)
    dest = tmp_path / "report" / "changes.txt"
    dest.parent.mkdir()
    if kind == "symlink":
        dest.symlink_to(other)
    else:
        os.link(other, dest)
    with storage.writer(dest) as f:
        f.write("report")
    assert other.read_text() == "unchanged" and mode(other) == 0o644
    assert not dest.is_symlink() and dest.read_text() == "report"


def test_reject_parent_symlink_before_writing(tmp_path, data):
    other = tmp_path / "outside"
    other.mkdir(mode=0o755)
    link = data / "reports" / "Office"
    link.parent.mkdir(parents=True)
    link.symlink_to(other, target_is_directory=True)
    with pytest.raises(OSError):
        srv.write_reports(SCAN, [SCAN])
    assert not list(other.iterdir())


def test_report_cli_explicit_directory(data):
    import subprocess
    import sys

    core.save_scan(SCAN)
    dest = data.parent / "out"
    cmd = [sys.executable, srv.__file__, "--config", str(data / "none.json"), "--lang", "en", "--data", str(data),
           "report", SCAN["id"], "--out", str(dest)]
    dest.mkdir()
    dest.chmod(0o755)
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
    assert result.returncode != 0 and "private report directory" in result.stderr and "Traceback" not in result.stderr
    assert mode(dest) == 0o755 and not list(dest.iterdir())
    dest.chmod(0o700)
    original = data.parent / "original"
    original.write_text("unchanged")
    (dest / "scan.json").symlink_to(original)
    subprocess.run(cmd, capture_output=True, text=True, timeout=20, check=True, umask=0o022)
    assert original.read_text() == "unchanged"
    assert not (dest / "scan.json").is_symlink()
    assert json.loads((dest / "scan.json").read_text()) == SCAN
    assert len(list(dest.glob("*.html"))) == 1
    assert all(mode(p) == 0o600 for p in dest.iterdir())


def test_explicit_report_directory_keeps_its_read_only_mode(tmp_path):
    folder = tmp_path / "read-only"
    folder.mkdir()
    folder.chmod(0o500)
    try:
        with pytest.raises(PermissionError):
            srv.write_reports(SCAN, [SCAN], dest=folder)
        assert not list(folder.iterdir()) and mode(folder) == 0o500
    finally:
        folder.chmod(0o700)


def test_custom_report_root_cannot_be_replaced_by_other_users(data, monkeypatch):
    folder = data.parent / "custom"
    folder.mkdir()
    monkeypatch.setitem(srv.CFG, "reports", str(folder))
    folder.chmod(0o775)
    with pytest.raises(PermissionError):
        srv.write_reports(SCAN, [SCAN])
    assert not list(folder.iterdir()) and mode(folder) == 0o775
    folder.chmod(0o755)
    base, paths, _, _ = srv.write_reports(SCAN, [SCAN])
    assert mode(folder) == 0o755
    assert mode(Path(base)) == mode(Path(base).parent) == 0o700
    assert all(mode(Path(path)) == 0o600 for path in paths)



def test_report_files_replace_links(data):
    base = data / "reports" / "Office" / "2026-01-02_030000"
    base.mkdir(parents=True)
    other = data.parent / "outside"
    other.write_text("unchanged")
    for name in ("scan.json", "changes.txt", "Office_2026-01-02_0300_en.html"):
        (base / name).symlink_to(other)
    folder, paths, _, summary = srv.write_reports(SCAN, [SCAN])
    assert Path(folder) == base and (base.parent / "latest").resolve() == base
    assert other.read_text() == "unchanged" and len(paths) == 2
    for p in (base / "scan.json", Path(summary), *map(Path, paths)):
        assert not p.is_symlink() and mode(p) == 0o600
