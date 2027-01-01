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


def test_create_and_rewrite_with_permissive_umask(tmp_path):
    parent = tmp_path / "reports"
    path = parent / "scan.json"
    old = os.umask(0)
    try:
        for i in range(2):
            with storage.writer(path) as f:
                assert stat.S_IMODE(os.fstat(f.fileno()).st_mode) == 0o600
                f.write(str(i))
            assert mode(parent) == 0o700 and mode(path) == 0o600
            assert path.read_text() == str(i)
            if not i:
                path.chmod(0o644)
                parent.chmod(0o755)
    finally:
        os.umask(old)


def test_log_and_profile_permissions(data):
    job = core.ScanJob({"targets": ["192.0.2.1"]}, False, lambda *_: None, lambda *_: None, lambda *_: None)
    job._save_log()
    core.save_settings({"lang": "pl"})
    core.save_profiles([])
    assert mode(data / "raw") == mode(data / "raw" / job.id) == 0o700
    assert mode(data / "raw" / job.id / "scan.log") == 0o600
    assert mode(data / "settings.json") == mode(data / "profiles.json") == 0o600


@pytest.mark.parametrize("kind", ["file", "dir", "symlink", "fifo", "hardlink"])
def test_profile_reads_refuse_untrusted_files(data, kind):
    data.mkdir()
    original = data.parent / "other.json"
    original.write_text('[{"name":"other"}]')
    original.chmod(0o644)
    file = data / "profiles.json"
    if kind == "file":
        file.write_text('[{"name":"local"}]')
        file.chmod(0o644)
    elif kind == "dir":
        file.mkdir()
    elif kind == "symlink":
        file.symlink_to(original)
    elif kind == "fifo":
        os.mkfifo(file)
    else:
        os.link(original, file)
    profiles = core.load_profiles()
    if kind == "file":
        assert profiles == [{"name": "local"}]
        assert mode(file) == 0o600
    else:
        assert profiles == []
    assert mode(original) == 0o644


def test_scan_lock_rejects_non_files_and_leaves_link_target_intact(data, monkeypatch):
    monkeypatch.setitem(srv.CFG, "data", str(data))
    data.mkdir()
    file = data / "scan.lock"
    original = data.parent / "untouched"
    original.write_text("unchanged")
    file.symlink_to(original)
    with pytest.raises(OSError):
        with srv.ScanLock():
            pytest.fail("unexpected acquired lock")
    assert original.read_text() == "unchanged"
    file.unlink()
    os.mkfifo(file)
    with pytest.raises(OSError):
        srv.ScanLock()
    file.unlink()
    with srv.ScanLock():
        assert file.read_text() == str(os.getpid())
        assert mode(file) == 0o600
        with pytest.raises(SystemExit):
            with srv.ScanLock(wait=False):
                pytest.fail("unexpected concurrent acquisition")



def test_report_and_history_modes(data):
    old = os.umask(0)
    try:
        for i in range(2):
            core.save_scan(SCAN)
            folder, paths, _, summary = srv.write_reports(SCAN, [SCAN])
            base = Path(folder)
            assert mode(base) == 0o700
            for path in [base / "scan.json", Path(summary), data / "scans" / "test-1.json", *map(Path, paths)]:
                assert mode(path) == 0o600
                if i == 0:
                    path.chmod(0o644)
    finally:
        os.umask(old)
