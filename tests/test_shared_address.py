"""Several names on one IP address: ports once, web pages and certificates for every name."""
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import netaudit as na
import netaudit_core as core
import netaudit_exposure as exq
import netaudit_external as ext
import netaudit_fingerprint as fp
import netaudit_report as rep

IP = "192.0.2.10"
PARAMS = {"name": "test", "exclude": [], "ports": "1000", "custom_ports": "", "extra_ports": "", "timing": "4",
          "os": True, "udp": False, "min_cvss": 7.0, "cve_source": "none", "tls": "nmap", "discovery": "auto"}


def port_xml(port, not_after="2099-01-01T00:00:00", name="https"):
    cert = f"""<script id="ssl-cert" output=""><table key="validity"><elem key="notAfter">{not_after}</elem></table>
        </script>""" if name == "https" else ""
    return (f'<port protocol="tcp" portid="{port}"><state state="open"/><service name="{name}" product="nginx" '
            f'version="99.0"/>{cert}</port>')


def host_xml(name, ports, ip=IP):
    hn = f'<hostname name="{name}" type="user"/>' if name else ""
    return (f'<host><status state="up"/><address addr="{ip}" addrtype="ipv4"/><hostnames>{hn}</hostnames>'
            f'<ports>{ports}</ports></host>')


def write(path, *hosts):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("<nmaprun>" + "".join(hosts) + "</nmaprun>")
    return str(path)


def parse(tmp_path, *host_elements):
    hosts = {}
    na.parse_nmap_xml(write(tmp_path / "x.xml", *host_elements), hosts)
    return hosts


def test_parser_keeps_every_name_and_does_not_duplicate_ports(tmp_path):
    hosts = parse(tmp_path, host_xml("a.example.com", port_xml(443)), host_xml("b.example.com", port_xml(443)))
    assert list(hosts) == [IP]
    h = hosts[IP]
    assert h["target_name"] == "a.example.com" and h["names"] == ["a.example.com", "b.example.com"]
    assert [p["port"] for p in h["ports"]] == [443]
    assert [v["target_name"] for v in na.web_views(hosts).values()] == ["a.example.com", "b.example.com"]
    assert na.host_label(h) == "a.example.com, b.example.com"
    assert "sites" not in core.host_to_json(h)
    json.dumps(core.host_to_json(h))


def test_address_and_name_together_are_one_host(tmp_path):
    hosts = parse(tmp_path, host_xml("", port_xml(443)), host_xml("a.example.com", port_xml(443, "2001-01-01")))
    h = hosts[IP]
    assert h["target_name"] == "a.example.com" and "sites" not in h and len(h["ports"]) == 1
    assert [f["title"] for f in na.analyze(h, 7.0)] == ["Certyfikat TLS wygasł"]      # the result asked by name wins


def test_site_reports_certificate_but_not_services(tmp_path):
    ports = port_xml(443, "2001-01-01T00:00:00") + port_xml(23, name="telnet")
    hosts = parse(tmp_path, host_xml("a.example.com", port_xml(443) + port_xml(23, name="telnet")),
                  host_xml("b.example.com", ports))
    main, site = na.web_views(hosts).values()
    assert not any("Certyfikat" in f["title"] for f in na.analyze(main, 7.0, context="internet"))
    assert [(f["hostname"], f["title"]) for f in na.analyze(site, 7.0, context="internet")] == \
        [("b.example.com", "Certyfikat TLS wygasł")]


def test_group_names_does_not_depend_on_order():
    dns = {"a.example.com": IP, "b.example.com": IP, "c.example.com": "192.0.2.11", "gone.example.com": None}
    targets = ["b.example.com", "10.0.0.0/24", "gone.example.com", "c.example.com", "a.example.com", "a.example.com"]
    for order in (targets, targets[::-1]):
        left, groups = core.group_names(order, resolve=lambda n, v6: dns[n])
        assert sorted(left) == ["10.0.0.0/24", "a.example.com", "c.example.com", "gone.example.com"]
        assert groups == {"a.example.com": ["b.example.com"]}


def test_result_files_are_separate_for_every_name(tmp_path):
    hosts = parse(tmp_path, *(host_xml(n, port_xml(443)) for n in ("a.example.com", "b-c.example.com",
                                                                 "b.c.example.com")))
    views = na.web_views(hosts)
    tls = ext.plan_testssl(views, str(tmp_path), "testssl")
    files = [cmd[cmd.index("--jsonfile") + 1] for _, cmd, _ in tls]
    assert len(set(files)) == 3
    assert [cmd[-1] for _, cmd, _ in tls] == ["a.example.com:443", "b-c.example.com:443", "b.c.example.com:443"]
    assert os.path.basename(files[0]) == "testssl_192_0_2_10_443.json"
    # These three virtual sites cannot use the address-only external planner.
    assert ext.plan_nuclei(views, str(tmp_path), "nuclei") == []
    assert not list(tmp_path.glob("nuclei_*"))


def test_finding_key_is_unchanged_without_site():
    f = {"ip": IP, "port": "443/tcp", "title": "X", "hostname": "a.example.com"}
    assert core.fkey(f) == f"{IP}|443/tcp|X"
    assert core.fkey(dict(f, site="b.example.com")) != core.fkey(f)


def test_verify_commands_use_the_name_of_the_site():
    hosts = {IP: {"ip": IP, "target_name": "a.example.com"}}
    assert rep._target({"ip": IP, "site": "b.example.com"}, hosts) == "b.example.com"
    assert rep._target({"ip": IP}, hosts) == "a.example.com"


@pytest.mark.parametrize("module", ["fingerprint", "exposure"])
def test_at_most_two_sites_at_once_on_one_address(monkeypatch, tmp_path, module):
    hosts = parse(tmp_path, *(host_xml(f"s{i}.example.com", port_xml(443)) for i in range(8)))
    lock, now, peak = threading.Lock(), [0], [0]
    pause = threading.Event()

    def visit(*_a):
        with lock:
            now[0] += 1
            peak[0] = max(peak[0], now[0])
        pause.wait(0.02)
        with lock:
            now[0] -= 1
        return []
    views = na.web_views(hosts)
    if module == "fingerprint":
        monkeypatch.setattr(fp, "fingerprint_url", visit)
        fp.fingerprint_hosts(views)
    else:
        monkeypatch.setattr(exq, "check", visit)
        exq.check_hosts(views, {}, fp.endpoints, lambda ip: False)
    assert peak[0] == 2


@pytest.fixture
def web():
    """Two virtual hosts on one local server; only b.example.com exposes a file with a password."""
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            name = self.headers.get("Host", "").split(":")[0]
            seen.append((name, self.path))
            leak = name == "b.example.com" and self.path == "/.env"
            body = b"DB_HOST=localhost\nDB_PASSWORD=not-a-real-one\n" if leak else b"<html><title>x</title></html>"
            self.send_response(200 if leak or self.path == "/" else 404)
            self.send_header("Content-Type", "text/plain" if leak else "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1], seen
    srv.shutdown()


@pytest.mark.parametrize("second_run_fails", [False, True])
def test_whole_scan_checks_both_names(monkeypatch, tmp_path, web, second_run_fails):
    port, seen = web
    ip = "127.0.0.1"
    monkeypatch.setattr(core, "SCAN_DIR", str(tmp_path / "scans"))
    monkeypatch.setattr(core, "RAW_DIR", str(tmp_path / "raw"))
    monkeypatch.setattr(core.cdb, "info", lambda: None)
    real = core.socket.getaddrinfo
    monkeypatch.setattr(core.socket, "getaddrinfo",
                        lambda host, *a, **k: real(ip if str(host).endswith("example.com") else host, *a, **k))
    commands = []

    def fake_nmap(self, stage, cmd):
        commands.append(cmd)
        if len(commands) == 2 and second_run_fails:
            return 1
        name = cmd[-1]
        write(cmd[cmd.index("-oX") + 1], host_xml(name, port_xml(port, name="http"), ip=ip))
        return 0
    monkeypatch.setattr(core.ScanJob, "_exec", fake_nmap)
    result = {}
    job = core.ScanJob(dict(PARAMS, targets=["b.example.com", "a.example.com"]), True, lambda s: None,
                       lambda *a: None, lambda scan, err: result.update(scan=scan, err=err))
    job.run()

    assert result["err"] is None
    assert [c[-1] for c in commands] == ["a.example.com", "b.example.com"]
    first, second = commands
    assert "--top-ports" in first and "-O" in first
    assert second[second.index("-p") + 1] == str(port) and "-O" not in second and "-Pn" in second
    assert {n for n, p in seen if p == "/.env"} == {"a.example.com", "b.example.com"}
    scan = result["scan"]
    assert len(scan["hosts"]) == 1 and scan["hosts"][0]["names"] == ["a.example.com", "b.example.com"]
    leaks = [f for f in scan["findings"] if ".env" in f["title"] + f["detail"]]
    assert leaks and {(f["hostname"], f.get("site")) for f in leaks} == {("b.example.com", "b.example.com")}
    html = rep.build_html(scan["findings"], scan["hosts"], {"date": scan["date"], "targets": scan["targets"]})
    assert "a.example.com, b.example.com" in html
