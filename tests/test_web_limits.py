"""Bound scheduling and offline checks with deterministic clocks and local fixtures."""
from pathlib import Path
import subprocess
import sys
import time

import pytest

import netaudit_core as core
import netaudit_exposure as ex
import netaudit_fingerprint as fp
import netaudit_net as net
import netaudit_server as srv


def host(ip, ports, name=None):
    return {"ip": ip, "target_name": name, "site_of": ip if name else None,
            "ports": [{"port": port, "proto": "tcp", "name": "http", "scripts": {}} for port in ports]}


def stage(module, hosts, budget, endpoints=None, workers=1):
    if module == "products":
        return fp.fingerprint_hosts(hosts, endpoints, workers=workers, budget=budget)
    return ex.check_hosts(hosts, {}, endpoints or fp.endpoints, lambda ip: False, workers=workers, budget=budget)


@pytest.mark.parametrize("module", ["products", "files"])
def test_endpoint_cap_includes_aliases_and_preserves_next_ip(module, monkeypatch):
    visits, messages, partial = [], [], []
    monkeypatch.setattr(net, "WEB_ENDPOINTS_PER_IP", 2)
    hosts = {"one": host("192.0.2.1", [80, 8080, 8081, 8082]),
             "alias": host("192.0.2.1", [443], "www.example.com"),
             "two": host("192.0.2.2", [80])}

    def endpoints(h):
        for i, endpoint in enumerate(fp.endpoints(h)):
            assert i <= 2
            yield endpoint

    def visit(*args):
        visits.append(net.web_ip.get())
        return []

    monkeypatch.setattr(fp, "fingerprint_url", visit)
    monkeypatch.setattr(ex, "check", visit)
    budget = net.WebBudget(messages.append, lambda: partial.append(True))
    stage(module, hosts, budget, endpoints)
    assert visits == ["192.0.2.1", "192.0.2.2", "192.0.2.1"]
    assert partial == [True] and len(messages) == 1 and messages[0].endswith("192.0.2.1")


@pytest.fixture
def clock(monkeypatch):
    now = [0.0]
    monkeypatch.setattr(net, "monotonic", lambda: now[0])
    monkeypatch.setattr(net, "WEB_IP_SECONDS", 3)
    return now


@pytest.mark.parametrize("module", ["products", "files"])
def test_ports_on_one_address_share_a_deadline(module, monkeypatch, clock):
    visits, messages = [], []
    hosts = {"one": host("192.0.2.1", [80, 8080, 8081]),
             "two": host("192.0.2.2", [80])}

    def visit(*args):
        visits.append((net.web_ip.get(), net.web_timeout(6)))
        if net.web_ip.get() == "192.0.2.1":
            clock[0] += 2
        return []

    monkeypatch.setattr(fp, "fingerprint_url", visit)
    monkeypatch.setattr(ex, "check", visit)
    stage(module, hosts, net.WebBudget(messages.append))
    assert visits == [("192.0.2.1", 3), ("192.0.2.2", 3), ("192.0.2.1", 1)]
    assert len(messages) == 1 and "czasu" in messages[0]


def test_nested_listing_does_not_restart_the_budget(monkeypatch, clock):
    calls = []

    def read(url, **kwargs):
        calls.append(net.web_timeout(6))
        clock[0] += 2
        return {"body": '<title>Index of /</title><a href="x/">x</a>', "status": 200}

    monkeypatch.setattr(ex, "raw", read)

    @net.bounded_web
    def run():
        clock[0] += 2
        return ex.walk_listing("https://example.com", ["/", "/sub/"])

    files, dirs, truncated = run()
    assert truncated and dirs == ["/"] and calls == [1]
    assert net.web_end.get() is None


def test_standalone_check_stops_probes_and_resets_context(monkeypatch, clock):
    monkeypatch.setattr(ex, "fetch", lambda *a: {"body": "", "status": 200})
    calls = []

    def read(url, **kwargs):
        calls.append(net.web_timeout(6))
        clock[0] += 1
        return None

    monkeypatch.setattr(ex, "raw", read)
    assert ex.check("https://example.com") == []
    assert calls == [3, 2, 1]
    assert not net.web_stopped() and net.web_timeout(6) == 6


def test_budget_propagates_to_socket_timeout(monkeypatch, clock):
    calls = []

    class LocalOpener:
        def open(self, request, timeout):
            calls.append(timeout)
            raise TimeoutError()

    monkeypatch.setattr(fp.urllib.request, "build_opener", lambda *a: LocalOpener())

    @net.bounded_web
    def run():
        clock[0] += 2
        assert fp.fetch("https://example.com") is None
        clock[0] += 1
        assert fp.fetch("https://example.com") is None

    run()
    assert len(calls) == 1 and 0 < calls[0] <= 1


def test_web_stages_share_one_deadline(monkeypatch, clock):
    monkeypatch.setattr(net, "WEB_TOTAL_SECONDS", 1)
    hosts = {"one": host("192.0.2.1", [80, 8080])}
    calls, messages = [], []

    def visit(*args):
        calls.append(net.web_timeout(6))
        clock[0] += 1
        return []

    monkeypatch.setattr(fp, "fingerprint_url", visit)
    monkeypatch.setattr(ex, "check", lambda *a: pytest.fail("second stage launched"))
    budget = net.WebBudget(messages.append)
    for module in ("products", "files"):
        stage(module, hosts, budget)
    assert calls == [1] and len(messages) == 1 and "łączny" in messages[0]


@pytest.fixture
def offline_job(tmp_path, monkeypatch):
    for key, name in (("DATA_DIR", ""), ("RAW_DIR", "raw"), ("SCAN_DIR", "scans")):
        monkeypatch.setattr(core, key, str(tmp_path / name))
    monkeypatch.setattr(core.cdb, "info", lambda: None)
    xml = tmp_path / "input.xml"
    xml.write_text('<nmaprun><host><status state="up"/><address addr="192.0.2.1" addrtype="ipv4"/>'
                   '<ports><port protocol="tcp" portid="80"><state state="open"/>'
                   '<service name="http"/></port></ports></host></nmaprun>')
    params = dict(srv.BASE_PARAMS, targets=["192.0.2.1"], name="local", tls="off",
                  fingerprint=True, exposure=True, cve_source="none")
    result, log = {}, []
    task = core.ScanJob(params, False, log.append, lambda *_: None,
                        lambda scan, err: result.update(scan=scan, err=err))
    Path(task.raw).mkdir(mode=0o700, parents=True)
    monkeypatch.setattr(task, "build_phases", lambda: [("local", [], str(xml))])
    monkeypatch.setattr(ex, "check", lambda *a: pytest.fail("unexpected web check"))
    monkeypatch.setattr(fp, "fingerprint_url", lambda *a: pytest.fail("unexpected web check"))
    return task, result, log


def test_scan_saves_partial_after_web_time_limit(offline_job, monkeypatch):
    task, result, log = offline_job
    monkeypatch.setattr(net, "WEB_TOTAL_SECONDS", 0)
    monkeypatch.setattr(task, "_exec", lambda *a: 0)
    task.run()
    assert result["err"] is None
    scan = next(s for s in core.list_scans() if s["id"] == result["scan"]["id"])
    assert scan["incomplete"] and scan["hosts"][0]["ip"] == "192.0.2.1"
    assert sum("łączny limit" in line for line in log) == 1


def test_global_deadline_keeps_only_finished_phases(offline_job, monkeypatch):
    task, result, log = offline_job
    monkeypatch.setattr(core, "SCAN_WORK_SECONDS", 0.6)
    partial = Path(task.raw) / "unfinished.xml"
    partial.write_text("<nmaprun>")
    phases = task.build_phases()
    phases[0] = ("local", [sys.executable, "-c", "pass"], phases[0][-1])
    phases.append(("wait", [sys.executable, "-c", "import time; time.sleep(8)"], str(partial)))
    monkeypatch.setattr(task, "build_phases", lambda: phases)
    start = time.monotonic()
    task.run()
    assert time.monotonic() - start < 4 and task.proc.poll() is not None
    assert result["err"] is None
    scan = next(s for s in core.list_scans() if s["id"] == result["scan"]["id"])
    assert scan["incomplete"] and len(scan["hosts"]) == 1
    assert any("limit czasu skanu" in line for line in log)


def test_no_results_at_deadline_leave_explicit_error(offline_job, monkeypatch):
    task, result, log = offline_job
    monkeypatch.setattr(core, "SCAN_WORK_SECONDS", 0)
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: pytest.fail("unexpected process"))
    task.run()
    assert not result["scan"] and "limit czasu skanu" in result["err"]


def test_expired_scan_skips_optional_jobs(offline_job, monkeypatch):
    task, _, _ = offline_job
    task.deadline = time.monotonic() - 1
    monkeypatch.setattr(task, "_exec", lambda *a, **k: pytest.fail("unexpected process"))
    jobs = [("fixture", [], lambda: pytest.fail("unfinished file parsed"))]
    assert task._run_extra_jobs(jobs) == []
    assert task.incomplete


@pytest.mark.parametrize("workers", [1, 2, 6, 12])
def test_each_allowed_endpoint_runs_once(monkeypatch, workers):
    hosts = {ip: host(ip, range(8000, 8016)) for ip in ("192.0.2.1", "192.0.2.2", "192.0.2.3")}
    calls = []

    def visit(urls, *_args):
        calls.append((net.web_ip.get(), urls[0]))
        return []

    monkeypatch.setattr(fp, "fingerprint_url", visit)
    budget = net.WebBudget(on_incomplete=lambda: pytest.fail("unexpected truncation"))
    stage("products", hosts, budget, workers=workers)
    assert len(set(calls)) == len(calls) == 48
    assert {url for _, url in calls} == {f"http://{ip}:{p}" for ip in hosts for p in range(8000, 8016)}


def test_extra_names_use_a_bounded_port_list(monkeypatch, offline_job):
    task, _, log = offline_job
    monkeypatch.setattr(net, "WEB_ENDPOINTS_PER_IP", 2)
    task.groups = [("one.example.com", ["two.example.com"], False)]
    ports = []
    monkeypatch.setattr(task, "_tcp_cmd", lambda *a, **k: ports.extend(k["only_ports"]) or [])
    monkeypatch.setattr(task, "_exec", lambda *a: 1)
    h = host("192.0.2.1", [80, 443, 8080], "one.example.com")
    h.update(site_of=None, hostname="one.example.com", mac="", vendor="")
    task._scan_sites({h["ip"]: h})
    assert ports == [80, 443] and task.incomplete
    assert [p["port"] for p in h["sites"]["two.example.com"]["ports"]] == ports
    assert any("limit portów" in line for line in log)
