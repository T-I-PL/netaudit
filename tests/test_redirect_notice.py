"""A page that redirects outside the scan: the scanner does not follow it, but says where it leads."""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import netaudit_exposure as exq
import netaudit_fingerprint as fp
import netaudit_i18n as i18n
import netaudit_report as rep

TITLE = "Strona przekierowuje na inny adres"


def resp(location, url="http://www.example.com:80", status=301):
    return {"status": status, "headers": {"location": location}, "body": "", "title": "", "url": url}


def host(name, *ports, ip="192.0.2.10"):
    return {"ip": ip, "hostname": name, "target_name": name,
            "ports": [{"port": p, "proto": "tcp", "name": "http"} for p in ports]}


@pytest.mark.parametrize("location, target", [
    ("https://www.example.com/login?token=x", ("https", "www.example.com", 443)),
    ("//Shop.Example.com./", ("http", "shop.example.com", 80)),
    ("http://192.0.2.20:8080/", ("http", "192.0.2.20", 8080)),
    ("http://[2001:DB8::1]/", ("http", "2001:db8::1", 80)),
    ("/login", None),                                    # same page
    ("http://www.example.com/", None),
    ("http://user:secret@other.example.com/", None),      # hostile or malformed values are never shown
    ("http://<b>x</b>.example.com/", None),
    ("http://a..example.com/", None),
    ("http://" + "a" * 64 + ".example.com/", None),
    ("http://[::1/", None),
    ("http://other.example.com:99999/", None),
    ("javascript:alert(1)", None),
    ("file:///etc/passwd", None),
    ("", None),
    ("http://10.0.0.1-254/", None),                       # nmap would read these as address ranges
    ("http://1-254.1-254.0-255.1-254/", None),
    ("http://2130706433/", None),
    ("http://127.0.0.0x1/", None),
    ("http://-oX.example.com/", None),
    ("https://xn--d1acufc.example/", ("https", "xn--d1acufc.example", 443)),
])
def test_only_a_valid_address_is_taken_from_the_header(location, target):
    assert fp.redirect_target(resp(location)) == target


def test_location_without_redirect_status_is_ignored():
    assert fp.redirect_target(resp("https://other.example.com/", status=200)) is None


def test_address_outside_the_scan_is_reported_once_with_all_ports():
    hosts = {"k": host("www.example.com", 80, 443)}
    target = ("https", "shop.example.com", 443)
    f, = fp.redirect_findings(hosts, {"k": [("443/tcp", target), ("80/tcp", target)]})
    assert (f["sev"], f["title"], f["port"], f["hostname"]) == ("INFO", TITLE, "80/tcp", "www.example.com")
    assert "https://shop.example.com – porty 80/tcp, 443/tcp." in f["detail"]
    assert f["detail"].endswith("dodaj do celów: shop.example.com")


def test_addresses_covered_by_the_scan_are_not_reported():
    hosts = {"a": host("www.example.com", 80, 443), "b": host("shop.example.com", 443, ip="192.0.2.20")}
    found = [("80/tcp", ("https", n, 443)) for n in ("www.example.com", "shop.example.com", "192.0.2.20")]
    assert fp.redirect_findings(hosts, {"a": found}) == []


@pytest.mark.parametrize("name", ["www.example.com", "closed.example.com"])
def test_known_host_with_a_port_missing_from_the_results(name):
    hosts = {"a": host("www.example.com", 80)}
    f, = fp.redirect_findings(hosts, {"a": [("80/tcp", ("https", name, 8443))]},
                              ["www.example.com", "closed.example.com", "192.0.2.0/24"])
    assert "portu 8443" in f["detail"] and "do celów" not in f["detail"]


def test_address_from_a_target_network_is_in_scope():
    f, = fp.redirect_findings({"a": host("", 80)}, {"a": [("80/tcp", ("http", "192.0.2.77", 80))]}, ["192.0.2.0/24"])
    assert "portu 80." in f["detail"] and "do celów" not in f["detail"]


def test_host_names_are_not_translated(monkeypatch):
    out = fp.redirect_findings({"a": host("", 80)}, {"a": [("80/tcp", ("https", "nowe.porty.example.com", 443))]})
    monkeypatch.setattr(i18n, "lang", lambda: "en")
    once = i18n.T(out[0]["detail"])
    assert once.startswith("https://nowe.porty.example.com – ports") and once.endswith(": nowe.porty.example.com")
    assert i18n.T(once) == once


def serve(monkeypatch, page):
    """A local server: page(path) -> (status, [(header, value)], body)."""
    monkeypatch.setenv("no_proxy", "127.0.0.1")

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            status, headers, body = page(self.path)
            self.send_response(status)
            for k, v in headers:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, args=(.02,), daemon=True).start()
    return srv


@pytest.mark.parametrize("location", ["/", "/\u00c5\u00bc", "https://shop.example.com/", "http://[::1"])
def test_no_redirect_hides_an_exposed_file(monkeypatch, location):
    """A redirect loop or a malformed header must not switch off the remaining checks of the page."""
    def page(path):
        if path == "/.env":
            return 200, [("Content-Type", "text/plain")], b"APP_ENV=production\nDB_PASSWORD=not-a-real-one\n"
        return (302, [("Location", location)], b"") if path == "/" else (404, [], b"")
    srv = serve(monkeypatch, page)
    try:
        found = exq.check(f"http://127.0.0.1:{srv.server_port}")
    finally:
        srv.shutdown()
        srv.server_close()
    assert any("/.env" in f["detail"] for f in found)


def test_non_ascii_redirect_is_followed_and_the_log_has_no_query(monkeypatch):
    srv = serve(monkeypatch, lambda path: (302, [("Location", "/\u00c5\u00bc?token=secret")], b"") if path == "/"
                else (200, [], path.encode()))
    log = []
    try:
        url = f"http://127.0.0.1:{srv.server_port}"
        assert fp.fetch(url)["body"] == "/%C5%BC?token=secret"
        fp.fingerprint_url(url, log)
    finally:
        srv.shutdown()
        srv.server_close()
    assert f"przekierowanie na {url}/%C5%BC," in log[0] and "secret" not in log[0]


def test_fetch_and_notice_use_the_same_location_header(monkeypatch):
    srv = serve(monkeypatch, lambda path: (302, [("Location", "https://shop.example.com/"), ("Location", "/x")], b""))
    try:
        r = fp.fetch(f"http://127.0.0.1:{srv.server_port}")
    finally:
        srv.shutdown()
        srv.server_close()
    assert fp.redirect_target(r) == ("https", "shop.example.com", 443)


def test_english_text_and_report_advice(monkeypatch):
    hosts = {"a": host("www.example.com", 80)}
    out = fp.redirect_findings(hosts, {"a": [("80/tcp", ("https", "shop.example.com", 443)),
                                             ("80/tcp", ("https", "www.example.com", 8443))]})
    assert all(rep.fix_for(f["title"])[0] for f in out)
    monkeypatch.setattr(i18n, "lang", lambda: "en")
    assert [i18n.T(f["detail"]) for f in out] == [
        "https://shop.example.com – ports 80/tcp. The scanner did not check the destination page. This address is not "
        "among the scan targets. If this is your site, add to the targets: shop.example.com",
        "https://www.example.com:8443 – ports 80/tcp. The scanner did not check the destination page. The scan results "
        "show no open port there: 8443. If this is your site, add that port to the ports to check."]
    assert i18n.T(TITLE) == "The page redirects to another address"


def test_redirect_is_logged_and_not_followed(monkeypatch):
    srv = serve(monkeypatch, lambda path: (302, [("Location", "https://shop.example.com/login?token=secret")], b""))
    try:
        hosts = {"127.0.0.1": host("", srv.server_port, ip="127.0.0.1")}
        log, redirects = [], {}
        assert fp.fingerprint_hosts(hosts, log=log.append, redirects=redirects) == {"127.0.0.1": []}
    finally:
        srv.shutdown()
        srv.server_close()
    assert redirects == {"127.0.0.1": [(f"{srv.server_port}/tcp", ("https", "shop.example.com", 443))]}
    assert any("przekierowanie na https://shop.example.com," in line for line in log)
    assert "secret" not in "".join(log)


def test_last_byte_of_a_non_ascii_address_is_kept():
    raw = " /kawą\t".encode().decode("iso-8859-1")          # headers arrive decoded as ISO-8859-1
    assert fp._location({"Location": raw}) == "/kaw%C4%85"
