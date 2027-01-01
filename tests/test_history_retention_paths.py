import json
import pytest
import netaudit_core as core
import netaudit_server as srv


SCAN = {"id": "test-1", "name": "Office", "targets": ["192.0.2.10"], "target_key": "192.0.2.10",
        "date": "2026-01-02 03:00", "started": "2026-01-02T03:00:00", "duration": 5,
        "hosts": [], "findings": [], "params": {}}


@pytest.fixture
def data(tmp_path, monkeypatch):
    folder = tmp_path / "netaudit"
    for var, name in (("DATA_DIR", ""), ("SCAN_DIR", "scans"), ("RAW_DIR", "raw"),
                      ("PROFILES", "profiles.json"), ("SETTINGS", "settings.json")):
        monkeypatch.setattr(core, var, str(folder / name))
    monkeypatch.setitem(srv.CFG, "langs", ["en", "pl"])
    monkeypatch.setitem(srv.CFG, "reports", str(folder / "reports"))
    return folder


@pytest.mark.parametrize("sid", [None, 3, "", ".", "..", "../outside", "/absolute", "a/b", "abc\n", "a\\b"])
def test_reject_non_identifiers(data, sid):
    assert not core.delete_scan(sid)
    with pytest.raises(ValueError):
        core.save_scan(dict(SCAN, id=sid))


def test_delete_raw_never_follows_link(data):
    other = data.parent / "other"
    other.mkdir()
    (other / "file").write_text("ok")
    (data / "raw").mkdir(parents=True)
    (data / "raw" / "ok").symlink_to(other)
    core.save_scan(dict(SCAN, id="ok"))
    assert core.delete_scan("ok")
    assert (other / "file").read_text() == "ok"
    assert not (data / "scans" / "ok.json").exists()


def test_skip_forged_records_and_prune_valid_scan(data):
    scans, raw = data / "scans", data / "raw"
    scans.mkdir(parents=True)
    raw.mkdir()
    out = data / "outside"
    out.mkdir()
    marker = out / "marker"
    marker.write_text("unchanged")
    for filename, sid in [("bad", "../outside"), ("other", "ok"), ("ok", "ok")]:
        (scans / (filename + ".json")).write_text(json.dumps(dict(SCAN, id=sid)))
    (raw / "ok").mkdir()
    assert [s["id"] for s in core.list_scans()] == ["ok"]
    core.save_scan(dict(SCAN, id="new", started="2026-01-03T03:00:00"))
    assert srv.prune(SCAN["target_key"], 1) == 1
    assert marker.read_text() == "unchanged"
    assert not (raw / "ok").exists() and not (scans / "ok.json").exists()


@pytest.mark.parametrize("broken", [{"findings": [None]}, {"findings": [{}]}, {"started": "invalid"},
                                     {"hosts": [None]}, {"targets": [None]},
                                     {"hosts": [{"ip": "192.0.2.1", "ports": [{}]}]}])
def test_bad_history_does_not_break_comparisons_or_count_towards_retention(data, broken):
    core.save_scan(SCAN)
    invalid = dict(SCAN, id="partial", started="2026-01-03T03:00:00")
    invalid.update(broken)
    path = data / "scans" / "partial.json"
    path.write_text(json.dumps(invalid))
    current = dict(SCAN, id="next-scan", started="2026-01-04T03:00:00")
    core.compare_with_previous(current)
    assert current["compared_to"]["id"] == SCAN["id"]
    core.save_scan(current)
    assert srv.prune(current["target_key"], 2) == 0
    assert path.is_file()
    assert (data / "scans" / (SCAN["id"] + ".json")).is_file()


def test_legacy_history_can_use_the_timestamp_as_its_display_date(data):
    previous = SCAN.copy()
    del previous["date"]
    core.save_scan(previous)
    assert core.load_scan(previous["id"])["date"] == SCAN["date"]
