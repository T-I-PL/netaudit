"""Use command arguments and saved XML only. No scanner, DNS or web traffic."""
import socket

import pytest

import netaudit_core as core
import netaudit_server as server


@pytest.fixture
def job(tmp_path, monkeypatch):
    for key, path in (("DATA_DIR", tmp_path), ("SCAN_DIR", tmp_path / "scans"), ("RAW_DIR", tmp_path / "raw")):
        monkeypatch.setattr(core, key, str(path))
    monkeypatch.setattr(core.cdb, "info", lambda: None)
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [
        (socket.AF_INET, 1, 0, "", ("192.0.2.3", 0)),
        (socket.AF_INET6, 1, 0, "", ("2001:db8::3", 0, 0, 0))])
    params = dict(server.BASE_PARAMS, targets=["2001:db8::/120"], ipv6=True, fingerprint=False,
                  exposure=False, shodan=False, name="example", udp=False, tls="nmap", nuclei="off",
                  exclude=["skip.example.com", "192.0.2.8", "2001:db8::8"])
    result = {}
    return core.ScanJob(params, False, lambda *_: None, lambda *_: None,
                        lambda scan, err: result.update(scan=scan, err=err)), result


@pytest.mark.parametrize("ipv6,expected", [
    (True, {"skip.example.com", "2001:db8::3", "2001:db8::8"}),
    (False, {"skip.example.com", "192.0.2.3", "192.0.2.8"}),
])
def test_exclude_arguments_keep_names_and_addresses_for_each_family(job, ipv6, expected):
    task, _ = job
    for ports in (None, [443]):
        args = task._tcp_cmd("test.xml", v6=ipv6, only_ports=ports)
        assert set(args[args.index("--exclude") + 1].split(",")) == expected


def test_unresolved_exclusion_stops_before_execution(job, monkeypatch):
    task, result = job
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [])
    monkeypatch.setattr(task, "_exec", lambda *a: pytest.fail("unexpected launch"))
    task.run()
    assert result["scan"] is None and "wykluczeń" in result["err"]


def test_excluded_hosts_and_sites_never_reach_analysis_or_history(job, monkeypatch, tmp_path):
    task, result = job
    xml = tmp_path / "result.xml"
    records = [("2001:db8::1", "keep.example.com"), ("2001:db8::1", "skip.example.com"),
               ("2001:db8::3", "alias.example.com"), ("2001:db8::8", "other.example.com")]
    xml.write_text("<nmaprun>" + "".join(
        f'<host><status state="up"/><address addr="{ip}" addrtype="ipv6"/>'
        f'<hostnames><hostname name="{name}" type="user"/></hostnames><ports>'
        '<port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port></ports></host>'
        for ip, name in records) + "</nmaprun>")
    monkeypatch.setattr(task, "build_phases", lambda: [("local", [], str(xml))])
    monkeypatch.setattr(task, "_exec", lambda *a: 0)
    seen = []
    monkeypatch.setattr(core.na, "analyze", lambda host, *a, **k: seen.append(host["target_name"]) or [])
    task.run()
    assert result["err"] is None
    assert seen == ["keep.example.com"]
    [stored] = core.list_scans()
    [host] = stored["hosts"]
    assert host["ip"] == "2001:db8::1" and "skip.example.com" not in host.get("names", [])
