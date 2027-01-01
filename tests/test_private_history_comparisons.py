import json
from pathlib import Path

import pytest

import netaudit_core as core
import netaudit_exposure as exposure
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


@pytest.mark.parametrize("old_mask", [False, True])
def test_masked_comparison_does_not_copy_old_evidence(data, old_mask):
    f = dict(ip=SCAN["targets"][0], hostname="example.com", port="443/tcp", title="Example", sev="INFO",
             detail="old-private", verify=["old-private"], evidence=[{"snippet": "old-private"}])
    core.save_scan(dict(SCAN, params={"redact": old_mask}, findings=[f]))
    current = dict(SCAN, id="next-scan", started="2026-01-03T03:00:00")
    core.compare_with_previous(current)
    assert current["resolved"][0]["title"] == "Example"
    assert "old-private" not in str(current)
    core.save_scan(current)
    folder, paths, _, summary = srv.write_reports(current)
    for path in [Path(folder) / "scan.json", Path(summary), data / "scans" / "next-scan.json", *map(Path, paths)]:
        assert "old-private" not in path.read_text()
    assert "old-private" in json.loads((data / "scans" / "test-1.json").read_text())["findings"][0]["detail"]


def test_masked_preview_url():
    url = "https://example:sample@example.com/doc?id=example#part"
    response = dict(status=200, ctype="text/plain", body="sample", data=b"sample")
    assert exposure.evidence(url, response)["url"] == "https://••••••@example.com/doc"
    assert exposure.evidence(url, response, mask=False)["url"] == url
