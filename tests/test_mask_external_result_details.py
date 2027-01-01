import os
from pathlib import Path
import stat

import pytest

import netaudit_core as core
import netaudit_server as srv


@pytest.fixture
def data(tmp_path, monkeypatch):
    folder = tmp_path / "netaudit"
    for var, name in (("DATA_DIR", ""), ("SCAN_DIR", "scans"), ("RAW_DIR", "raw"),
                      ("PROFILES", "profiles.json"), ("SETTINGS", "settings.json")):
        monkeypatch.setattr(core, var, str(folder / name))
    monkeypatch.setitem(srv.CFG, "langs", ["en", "pl"])
    monkeypatch.setitem(srv.CFG, "reports", str(folder / "reports"))
    return folder


@pytest.mark.parametrize("mask", [True, False])
def test_nuclei_callback_masks_arbitrary_extractor_values(tmp_path, mask):
    import json
    from pathlib import Path
    import netaudit_external as ext
    host = {"ip": "192.0.2.1", "hostname": "example.com",
            "ports": [{"port": 80, "proto": "tcp", "name": "http", "scripts": {}}]}
    [(_, cmd, parse)] = ext.plan_nuclei({"example": host}, str(tmp_path), "nuclei", mask=mask)
    file = Path(cmd[cmd.index("-o") + 1])
    record = {"template-id": "test", "matched-at": "http://example.com:80/page?key=sensitive",
              "extracted-results": ["unknown-data", "api_key=private-value"]}
    file.write_text(json.dumps(record))
    [finding] = parse()
    assert "nuclei:test" in finding["detail"]
    assert "page" in finding["detail"]
    for secret in ["unknown-data", "private-value", "sensitive"]:
        assert (secret in finding["detail"]) != mask


@pytest.mark.parametrize("redact", [True, False])
def test_masked_output_stays_out_of_application_log(data, redact):
    """Simulate a tool writing a raw file and repeating the result on its console."""
    import sys

    job = core.ScanJob({"targets": ["192.0.2.1"], "redact": redact}, False,
                       lambda *_: None, lambda *_: None, lambda *_: None)
    raw = Path(job.raw)
    raw.mkdir(parents=True, mode=0o700)
    tool = data.parent / "tool.py"
    tool.write_text('import sys\n'
                    'with open(sys.argv[-1], "w") as f:\n'
                    '    f.write("private-extractor-value")\n'
                    'print("private-extractor-value")\n'
                    'print("private-tail", end="")\n')
    output = raw / "results.jsonl"
    old = os.umask(0o022)
    try:
        assert job._exec("local", [sys.executable, str(tool), "-jsonl", str(output)]) == 0
    finally:
        os.umask(old)
    assert stat.S_IMODE(output.stat().st_mode) == 0o600 and output.read_text() == "private-extractor-value"
    log = Path(job._save_log())
    for value in ("private-extractor-value", "private-tail"):
        assert (value in log.read_text()) != redact
