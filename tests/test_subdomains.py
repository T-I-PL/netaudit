"""Subdomain search: sources of names, DNS answers, whose server it is, server CLI. No real network is used."""
import io
import json
import re
import socketserver
import sys
import threading

import pytest

pytest.importorskip("dns")
import dns.flags  # noqa: E402
import dns.message  # noqa: E402
import dns.rcode  # noqa: E402
import dns.rrset  # noqa: E402

import netaudit_i18n as i18n  # noqa: E402
import netaudit_maildns as md  # noqa: E402
import netaudit_server as srv  # noqa: E402
import netaudit_subdomains as sd  # noqa: E402

D = "example.com"
SOA = "ns1.example.com. admin.example.com. 1 3600 600 86400 300"
OWN = sd.parse_own("203.0.113.0/28")
POLISH = re.compile("[ąćęłńóśźżĄĆĘŁŃÓŚŹŻ]")

RECORDS = {
    "example.com": {"A": ["203.0.113.10"], "MX": ["10 mail.example.com."], "NS": ["ns1.example.com."], "SOA": [SOA]},
    "ns1.example.com": {"A": ["127.0.0.1"]},
    "www.example.com": {"A": ["203.0.113.10"], "AAAA": ["2001:db8::1"]},
    "mail.example.com": {"A": ["203.0.113.12"]},
    "shop.example.com": {"CNAME": ["shops.myshopify.com."]},
    "shops.myshopify.com": {"A": ["192.0.2.80"]},
    "dev.example.com": {"A": ["198.51.100.24"]},
    "intranet.example.com": {"A": ["10.0.0.5"]},
    "promo.example.com": {"CNAME": ["gone-campaign.example.net."]},
    "txtonly.example.com": {"TXT": ['"x"']},
    "broken.example.com": "SERVFAIL",
}


def answer(query, records):
    """Like a recursive server: follows CNAMEs and returns NXDOMAIN when the last name does not exist."""
    m = dns.message.make_response(query)
    m.flags |= dns.flags.RA
    q = query.question[0]
    name, qtype = q.name.to_text(omit_final_dot=True).lower(), dns.rdatatype.to_text(q.rdtype)
    while True:
        rec = records.get(name, records.get("*") if name.endswith("." + D) else None)
        if rec == "SERVFAIL":
            m.set_rcode(dns.rcode.SERVFAIL)
            return m
        if rec is None:
            m.set_rcode(dns.rcode.NXDOMAIN)
            return m
        if "CNAME" in rec:
            m.answer.append(dns.rrset.from_text(name + ".", 60, "IN", "CNAME", *rec["CNAME"]))
            name = rec["CNAME"][0].rstrip(".")
            continue
        if qtype in rec:
            m.answer.append(dns.rrset.from_text(name + ".", 60, "IN", qtype, *rec[qtype]))
        return m


@pytest.fixture
def resolver():
    servers = []

    def start(records):
        class H(socketserver.BaseRequestHandler):
            def handle(self):
                data, sock = self.request
                sock.sendto(answer(dns.message.from_wire(data), records).to_wire(), self.client_address)
        s = socketserver.ThreadingUDPServer(("127.0.0.1", 0), H)
        s.daemon_threads = True
        threading.Thread(target=s.serve_forever, daemon=True).start()
        servers.append(s)
        return md.Resolver(["127.0.0.1"], timeout=2, port=s.server_address[1])
    yield start
    for s in servers:
        s.shutdown()
        s.server_close()


def refused(ip, zone):
    return {"status": "refused", "count": 0, "names": [], "rcode": "REFUSED"}


def by_name(res):
    return {r["name"]: r for r in res["rows"]}


def search(resolver, records=RECORDS, **kw):
    kw.setdefault("axfr", refused)
    return sd.discover(D, kw.pop("own", OWN), kw.pop("sources", ("dict", "axfr")), res=resolver(records), **kw)


# --- names -----------------------------------------------------------------
@pytest.mark.parametrize("name, expected", [
    ("WWW.Example.com.", "www.example.com"), ("example.com", "example.com"), ("a.b.example.com", "a.b.example.com"),
    ("notexample.com", None), ("example.com.evil.test", None), ("*.example.com", None), ("_dmarc.example.com", None),
    ("-bad.example.com", "-bad.example.com" if md.DOMAIN_RX.match("-bad.example.com") else None),
])
def test_only_host_names_of_the_domain(name, expected):
    assert sd.in_domain(name, D) == expected


def test_import_plain_list():
    text = "www\nSklep.example.com  # comment\n\nother.test, api.example.com; mail"
    assert sd.parse_import(text, D) == ["api.example.com", "mail.example.com", "sklep.example.com", "www.example.com"]


def test_import_zone_file():
    zone = """$ORIGIN example.com.
$TTL 3600
@       IN SOA ns1 admin 1 3600 600 86400 300
        IN NS  ns1
        IN MX  10 mail
        IN TXT "v=spf1 -all"
ns1     IN A   192.0.2.1
mail    IN A   192.0.2.2
www     IN CNAME web.example.net.
_dmarc  IN TXT "v=DMARC1; p=none"
note    IN TXT "not a host"
$ORIGIN dev.example.com.
app     IN AAAA 2001:db8::5
"""
    assert sd.parse_import(zone, D) == ["app.dev.example.com", "mail.example.com", "ns1.example.com", "www.example.com"]


def test_import_broken_zone_is_reported():
    with pytest.raises(ValueError, match="pliku strefy"):
        sd.parse_import("$ORIGIN example.com.\nwww IN A not-an-address\n", D)


def test_names_from_earlier_scans(tmp_path):
    (tmp_path / "1").mkdir()
    (tmp_path / "1" / "tcp.xml").write_text(
        '<script id="ssl-cert" output="Subject: commonName=www.example.com/organizationName=X&#xa;Subject Alternative '
        'Name: DNS:www.example.com, DNS:*.example.com, DNS:api.example.com&#xa;Issuer"/>', encoding="utf-8")
    found = sd.names_from_scans(str(tmp_path), [{"hosts": [{"hostname": "ptr.example.com",
                                                          "names": ["a.example.com", "b.example.com"]}]}])
    assert found == {"www.example.com", "*.example.com", "api.example.com", "ptr.example.com", "a.example.com",
                     "b.example.com"}


def test_certificate_logs_request_and_parsing():
    asked = []

    def opener(req, timeout):
        asked.append(req)
        return io.BytesIO(json.dumps([{"common_name": "www.example.com", "name_value": "a.example.com\n*.example.com"},
                                      {"common_name": None, "name_value": "b.example.com"}]).encode())
    assert {"www.example.com", "a.example.com", "b.example.com", "*.example.com"} <= sd.names_from_ct(D, opener=opener)
    assert len(asked) == 1 and asked[0].full_url == "https://crt.sh/?q=%25.example.com&output=json"


# --- DNS and owners --------------------------------------------------------
def test_owner_of_every_kind_of_name(resolver):
    res = search(resolver, imported=["promo.example.com", "old.example.com", "txtonly.example.com",
                                     "broken.example.com"])
    rows = by_name(res)
    assert {n: r["status"] for n, r in rows.items()} == {
        "example.com": "own", "mail.example.com": "own", "www.example.com": "check", "shop.example.com": "foreign",
        "dev.example.com": "check", "intranet.example.com": "check", "ns1.example.com": "check",
        "promo.example.com": "dangling", "old.example.com": "gone", "txtonly.example.com": "gone",
        "broken.example.com": "error"}
    assert rows["www.example.com"]["addrs"] == ["203.0.113.10", "2001:db8::1"]
    assert "część adresów" in rows["www.example.com"]["note"]
    assert "Shopify" in rows["shop.example.com"]["note"]
    assert "gone-campaign.example.net" in rows["promo.example.com"]["note"]
    assert "przejąć subdomenę" in rows["promo.example.com"]["note"]
    assert "prywatny" in rows["intranet.example.com"]["note"]
    assert rows["mail.example.com"]["sources"] == ["dict", "dns"]
    assert [r["status"] for r in res["rows"]] == sorted((r["status"] for r in res["rows"]), key=sd.STATUS_ORDER.index)


def test_nothing_is_own_without_the_address_list(resolver):
    assert not [r for r in search(resolver, own=[])["rows"] if r["status"] == "own"]


def test_owner_is_updated_without_a_new_search(resolver):
    res = search(resolver, own=[])
    sd.reclassify(res, OWN)
    fresh = search(resolver)
    assert [(r["name"], r["status"], r["note"]) for r in res["rows"]] == \
        [(r["name"], r["status"], r["note"]) for r in fresh["rows"]]


def test_own_list_wins_over_a_known_service(resolver):
    assert by_name(search(resolver, own=sd.parse_own("192.0.2.80")))["shop.example.com"]["status"] == "own"


def test_wildcard_dns_does_not_invent_names(resolver):
    records = dict(RECORDS, **{"*": {"A": ["203.0.113.9"]}})
    res = search(resolver, records, imported=["listed.example.com"])
    rows = by_name(res)
    assert "vpn.example.com" not in rows and "dev.example.com" in rows
    assert "listed.example.com" in rows                      # supplied by the user, so it stays
    assert any("wildcard DNS" in w for w in res["warnings"])


def test_failed_lookups_of_common_names_are_not_hidden(resolver):
    res = search(resolver, dict(RECORDS, **{"vpn.example.com": "SERVFAIL"}))
    assert "vpn.example.com" not in by_name(res)
    assert any(w.startswith("Typowe nazwy, których nie udało się sprawdzić (błąd DNS): 1.") for w in res["warnings"])


def test_unknown_domain_is_an_error(resolver):
    with pytest.raises(ValueError, match="nie zna domeny"):
        sd.discover("nothing.test", res=resolver(RECORDS))


def test_zone_transfer_names(resolver):
    res = search(resolver, axfr=lambda ip, zone: {"status": "allowed", "count": 9, "rcode": "NOERROR",
                                                "names": ["example.com", "dev.example.com", "_dmarc.example.com"]})
    assert by_name(res)["dev.example.com"]["sources"] == ["dict", "axfr"]


def test_certificate_logs_are_asked_only_on_request(resolver):
    def ct(domain):
        raise AssertionError("crt.sh must not be asked")
    search(resolver, sources=("dict", "axfr", "scans"), ct=ct)
    seen = []
    res = search(resolver, sources=("ct",), ct=lambda d: seen.append(d) or {"dev.example.com", "*.example.com"})
    assert seen == [D] and by_name(res)["dev.example.com"]["sources"] == ["ct"]
    assert any("*.domena" in w for w in res["warnings"])


def test_search_goes_on_when_certificate_logs_fail(resolver):
    def ct(domain):
        raise OSError("HTTP Error 502")
    res = search(resolver, sources=("dict", "ct"), ct=ct)
    assert "www.example.com" in by_name(res) and any("502" in w for w in res["warnings"])


def test_search_can_be_stopped(resolver):
    with pytest.raises(sd.Cancelled):
        search(resolver, cancelled=lambda: True)


def test_invalid_own_address():
    with pytest.raises(ValueError, match="10.0.0.999"):
        sd.parse_own("10.0.0.1, 10.0.0.999")


# --- memory of earlier searches ---------------------------------------------
def test_new_names_are_marked(tmp_path):
    path = str(tmp_path / "data" / "domains.json")

    def result(date, *names):
        return {"domain": D, "date": date, "rows": [{"name": n} for n in names]}
    first = sd.remember(path, result("2026-01-01 10:00", "a.example.com"))
    assert not first["rows"][0]["new"]                       # first search: everything would be "new"
    second = sd.remember(path, result("2026-01-08 10:00", "a.example.com", "b.example.com"))
    assert [(r["new"], r["first"]) for r in second["rows"]] == [(False, "2026-01-01"), (True, "2026-01-08")]
    third = sd.remember(path, result("2026-01-15 10:00", "b.example.com"))
    assert not third["rows"][0]["new"]


# --- server edition and translation -----------------------------------------
@pytest.fixture
def cli(monkeypatch, tmp_path, resolver):
    monkeypatch.setattr(srv.core, "DOMAINS", str(tmp_path / "domains.json"))
    monkeypatch.setattr(srv.core, "SETTINGS", str(tmp_path / "settings.json"))
    monkeypatch.setattr(srv.core, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(srv.core, "RAW_DIR", str(tmp_path / "raw"))
    monkeypatch.setattr(srv.core, "SCAN_DIR", str(tmp_path / "scans"))
    res = resolver(RECORDS)
    real = sd.discover
    monkeypatch.setattr(sd, "discover", lambda *a, **k: real(*a, **dict(k, res=res, axfr=refused)))

    def run(*argv):
        monkeypatch.setattr(sys, "argv", ["netaudit-server", *argv])
        return srv.main()
    return run


def test_cli_lists_names_and_remembers_addresses(cli, capsys, tmp_path):
    i18n.set_lang("pl")
    assert cli("subdomains", D, "--own", "203.0.113.0/28") == 0
    text = capsys.readouterr().out
    assert re.search(r"mail\.example\.com +203\.0\.113\.12 +Twój serwer", text)
    assert json.loads((tmp_path / "settings.json").read_text())["own_addresses"] == ["203.0.113.0/28"]
    assert cli("subdomains", D, "--json") == 0
    raw = capsys.readouterr().out
    data = json.loads(raw)
    assert by_name(data)["mail.example.com"]["status"] == "own"      # addresses remembered
    assert "\ue000" not in raw


def test_cli_in_english_has_no_polish(cli, capsys, tmp_path):
    names = tmp_path / "names.txt"
    names.write_text("promo\nold\ntxtonly\nbroken\n", encoding="utf-8")
    i18n.set_lang("en")
    try:
        assert cli("subdomains", D, "--own", "203.0.113.0/28", "--import", str(names)) == 0
        cap = capsys.readouterr()
        assert not POLISH.search(cap.out + cap.err), cap.out + cap.err
        assert "Your server" in cap.out and "could register it" in cap.out
        for bad in (["not a domain"], [D, "--own", "x"]):
            with pytest.raises(SystemExit) as e:
                cli("subdomains", *bad)
            assert not POLISH.search(str(e.value)), e.value
    finally:
        i18n.set_lang("pl")


def test_cli_rejects_zone_over_limit_before_discovery(cli, tmp_path, monkeypatch):
    monkeypatch.setattr(sd, "MAX_NAMES", 1)
    monkeypatch.setattr(sd, "discover", lambda *a, **k: pytest.fail("unexpected discovery"))
    path = tmp_path / "test.zone"
    path.write_text("$TTL 3600\none IN A 192.0.2.1\ntwo IN A 192.0.2.2\n")
    with pytest.raises(SystemExit):
        cli("subdomains", D, "--import", str(path))
