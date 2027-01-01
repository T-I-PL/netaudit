"""Only local fixture processes and synthetic port lists. No external scanners."""
from pathlib import Path
import signal
import subprocess
import sys
import time

import pytest

import netaudit_core as core
import netaudit_external as ext
import netaudit_server as srv


def host(ip, *ports, site=None):
    return {"ip": ip, "target_name": site, "site_of": ip if site else None,
            "ports": [{"proto": "tcp", "port": p, "name": "https"} for p in ports]}


def test_tls_jobs_share_the_address_limit_and_stop_at_total(tmp_path, monkeypatch):
    monkeypatch.setattr(ext, "TESTSSL_PER_ADDRESS", 2)
    monkeypatch.setattr(ext, "TESTSSL_MAX_JOBS", 3)
    hosts = {"one": host("192.0.2.1", 443, 8443, 9443),
             "alias": host("192.0.2.1", 443, site="www.example.com"),
             "two": host("192.0.2.2", 443, 8443)}
    log, partial = [], []
    jobs = ext.plan_testssl(hosts, str(tmp_path), "unused", log=log.append,
                            on_incomplete=lambda: partial.append(True))
    assert [cmd[-1] for _, cmd, _ in jobs] == ["192.0.2.1:443", "192.0.2.1:8443", "192.0.2.2:443"]
    assert partial == [True] and len(log) == 1 and "3" in log[0]
    assert "9443" in log[0]


def job():
    return core.ScanJob({"targets": ["192.0.2.1"]}, False, lambda *_: None, lambda *_: None, lambda *_: None)


@pytest.mark.parametrize("setup", [
    "",
    "import os; os.closerange(0, 3)",
    "import signal; signal.signal(signal.SIGTERM, signal.SIG_IGN)",
    "import sys; sys.stdout.write('local\\n' * 100); sys.stdout.flush()",
])
def test_local_process_timeout_also_bounds_wait_after_terminal_closes(setup):
    task = job()
    start = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        task._exec("fixture", [sys.executable, "-c", setup + "\nimport time; time.sleep(8)"], timeout=0.25)
    assert time.monotonic() - start < 4
    assert task.proc.poll() is not None


def test_cancel_before_start_never_launches(monkeypatch):
    task = job()
    task.cancel()
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: pytest.fail("unexpected launch"))
    with pytest.raises(core.JobCancelled):
        task._exec("local", ["unused"], timeout=1)


def test_stop_signals_the_whole_group_after_leader_exits(monkeypatch):
    signals = []

    class LocalProcess:
        pid = 123

        def wait(self, timeout):
            return 0

    monkeypatch.setattr(core.os, "killpg", lambda pid, sig: signals.append((pid, sig)))
    core._stop_group(LocalProcess())
    assert signals == [(123, signal.SIGTERM), (123, signal.SIGKILL)]


def test_partial_file_cannot_suppress_basic_tls(tmp_path):
    record = host("192.0.2.1", 443)
    port = record["ports"][0]
    port["scripts"] = {"ssl-cert": {}, "ssl-enum-ciphers": {}}
    file = ext.testssl_file(record, 443, str(tmp_path))
    Path(file).write_text("[")
    ext.drop_basic_tls(record, str(tmp_path), ["ssl-enum-ciphers"], completed=set())
    assert "ssl-enum-ciphers" in port["scripts"]
    Path(file).write_text("[]")
    ext.drop_basic_tls(record, str(tmp_path), ["ssl-enum-ciphers"], completed={file})
    assert "ssl-enum-ciphers" not in port["scripts"]


@pytest.mark.parametrize("stage_expired", [False, True])
def test_tls_deadline_still_saves_scan(tmp_path, monkeypatch, stage_expired):
    for key, name in (("DATA_DIR", ""), ("RAW_DIR", "raw"), ("SCAN_DIR", "scans")):
        monkeypatch.setattr(core, key, str(tmp_path / name))
    monkeypatch.setattr(core.cdb, "info", lambda: None)
    monkeypatch.setattr(ext, "testssl_path", lambda: "fixture")
    monkeypatch.setattr(core, "TESTSSL_STAGE_SECONDS", 0 if stage_expired else 15)
    monkeypatch.setattr(core, "TESTSSL_JOB_SECONDS", 0.3)
    xml = tmp_path / "input.xml"
    xml.write_text('<nmaprun><host><status state="up"/><address addr="192.0.2.1" addrtype="ipv4"/>'
                   '<ports><port protocol="tcp" portid="443"><state state="open"/>'
                   '<service name="https"/></port></ports></host></nmaprun>')
    params = dict(srv.BASE_PARAMS, targets=["192.0.2.1"], name="local", tls="testssl",
                  fingerprint=False, exposure=False, cve_source="none")
    result, log, calls = {}, [], []
    task = core.ScanJob(params, False, log.append, lambda *_: None,
                        lambda scan, err: result.update(scan=scan, err=err))
    Path(task.raw).mkdir(mode=0o700, parents=True)
    monkeypatch.setattr(task, "build_phases", lambda: [("local", [], str(xml))])
    execute = task._exec

    def fake(stage, cmd, **kwargs):
        if not cmd:
            return 0
        calls.append(kwargs["timeout"])
        return execute(stage, [sys.executable, "-c", "import time; time.sleep(8)"], **kwargs)

    monkeypatch.setattr(task, "_exec", fake)
    monkeypatch.setattr(ext, "parse_testssl", lambda *a: pytest.fail("incomplete results parsed"))
    task.run()
    assert result["err"] is None
    scan = next(s for s in core.list_scans() if s["id"] == result["scan"]["id"])
    assert scan["incomplete"] and scan["hosts"][0]["ip"] == "192.0.2.1"
    assert calls == ([] if stage_expired else [0.3])
    assert any("limit czasu" in line.lower() for line in log)


@pytest.mark.parametrize("output, rc, finished", [("[]", 0, True), ("[", 0, False),
                                                   (None, 0, False), ("[]", 1, False)])
def test_only_completed_files_replace_basic_tls(tmp_path, monkeypatch, output, rc, finished):
    task = job()
    tls = ext.plan_testssl({"x": host("192.0.2.1", 443)}, str(tmp_path), "fixture")
    _, cmd, _ = tls[0]
    path = cmd[cmd.index("--jsonfile") + 1]
    if output is not None:
        Path(path).write_text(output)
    monkeypatch.setattr(task, "_exec", lambda *a, **k: rc)
    findings, completed = task._run_extra_jobs(tls, [])
    assert not findings and (path in completed) == finished
    assert task.incomplete != finished


def test_timeout_leaves_following_jobs_independent(monkeypatch):
    task = job()
    calls = []

    def run(stage, cmd, **kwargs):
        calls.append((stage, kwargs))
        if cmd == ["first"]:
            raise subprocess.TimeoutExpired(cmd, 1)
        return 0

    monkeypatch.setattr(task, "_exec", run)
    tls = [("one", ["first"], lambda: pytest.fail("partial file parsed")),
           ("two", ["second", "--jsonfile", "ok"], lambda: ["ok"])]
    other = [("other", ["other"], lambda: ["other"])]
    assert task._run_extra_jobs(tls, other) == (["ok", "other"], {"ok"})
    assert task.incomplete and len(calls) == 3
    assert 0 < calls[1][1]["timeout"] <= core.TESTSSL_JOB_SECONDS
    assert not calls[-1][1]


def test_cancel_active_local_process_does_not_save_timeout():
    task = job()
    task.on_line = lambda line: task.cancel() if line.strip() == "ready" else None
    with pytest.raises(core.JobCancelled):
        task._exec("local", [sys.executable, "-c", "import time; print('ready', flush=True); time.sleep(8)"],
                   timeout=3)
    assert task.proc.poll() is not None and not task.incomplete
