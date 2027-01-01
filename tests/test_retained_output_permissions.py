import os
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


def test_saving_history_locks_retained_files(data):
    scans = data / "scans"
    scans.mkdir(parents=True)
    old = scans / "previous.json"
    old.write_text('{"id":"previous"}')
    old.chmod(0o644)
    scans.chmod(0o755)
    core.save_scan({"id": "current"})
    assert mode(scans) == 0o700
    assert {mode(p) for p in (old, scans / "current.json")} == {0o600}


def test_migrate_other_retained_report_directories(data):
    other = data / "reports" / "Other" / "2025-01-02_030000"
    other.mkdir(parents=True)
    (other / "scan.json").write_text("{}")
    (other / "scan.json").chmod(0o644)
    for path in (data, other.parent.parent, other.parent, other):
        path.chmod(0o755)
    srv.write_reports(SCAN, [SCAN])
    for path in (data, other.parent.parent, other.parent, other):
        assert mode(path) == 0o700
    assert mode(other / "scan.json") == 0o600


def test_legacy_files_without_changing_external_links(data):
    root = data / "raw"
    scan = root / "scan"
    scan.mkdir(parents=True)
    output = scan / "scan.log"
    other = data.parent / "other"
    for p in (output, other):
        p.write_text("test data")
        p.chmod(0o644)
    (scan / "link").symlink_to(other)
    storage.secure_tree(root, depth=1)
    assert mode(root) == mode(scan) == 0o700
    assert mode(output) == 0o600 and mode(other) == 0o644



def test_retained_history_ignores_multiple_links(data):
    scans = data / "scans"
    scans.mkdir(parents=True)
    other = data.parent / "other.json"
    other.write_text("unchanged")
    other.chmod(0o644)
    os.link(other, scans / "previous.json")
    core.save_scan({"id": "current"})
    assert mode(other) == 0o644 and other.read_text() == "unchanged"
