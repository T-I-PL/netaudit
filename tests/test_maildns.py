"""Mail/DNS module (0.22.0): SPF, DMARC, DKIM, open relay, AXFR, open resolver.

No real network: DNS answers come from a fake resolver, and the active checks talk to tiny fake
servers bound to 127.0.0.1 on random ports.
"""
import socket
import socketserver
import struct
import threading

import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype
import dns.rrset
import pytest

import netaudit_maildns as md


# ---------------------------------------------------------------------------
# helpers: DNS messages and a fake resolver
# ---------------------------------------------------------------------------
def zone_answer(query, records, ra=True):
    """Build a response to a dnspython query from {(name, TYPE): [text rdata, ...]} (fake recursive server)."""
    q = query.question[0]
    name, typ = q.name.to_text(omit_final_dot=True).lower(), dns.rdatatype.to_text(q.rdtype)
    r = dns.message.make_response(query)
    r.flags = (r.flags | dns.flags.RA) if ra else (r.flags & ~dns.flags.RA)
    if ("SERVFAIL", name) in records:
        r.set_rcode(dns.rcode.SERVFAIL)
    elif (name, typ) in records:
        r.answer.append(dns.rrset.from_text_list(name + ".", 300, "IN", typ, records[(name, typ)]))
    elif any(k[0] == name for k in records if isinstance(k, tuple)):
        soa = records.get("SOA")
        if soa:                                       # NODATA with the zone's SOA in the authority section
            r.authority.append(dns.rrset.from_text(soa[0] + ".", 300, "IN", "SOA", soa[1]))
    else:
        r.set_rcode(dns.rcode.NXDOMAIN)
    return r


class FakeRes(md.Resolver):
    """Resolver answering from a dict {(name, type): [rdata, ...]}; missing = NXDOMAIN-like empty answer."""

    def __init__(self, records, fail=()):
        super().__init__(servers=["192.0.2.53"])
        self.records, self.fail, self.asked = records, set(fail), []
        self.zone = True

    def has_zone(self, name):
        return self.zone

    def lookup(self, name, qtype):
        name = name.lower().rstrip(".")
        self.asked.append((name, qtype))
        if (name, qtype) in self.fail:
            raise md.DNSError("SERVFAIL")
        return list(self.records.get((name, qtype), []))


def der_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def der(tag, body):
    return bytes([tag]) + der_len(len(body)) + body


def rsa_spki(bits, pkcs1=False):
    modulus = b"\x00" + b"\xc5" + b"\x11" * (bits // 8 - 1)        # leading 0 (positive INTEGER), top bit set
    rsapub = der(0x30, der(0x02, modulus) + der(0x02, b"\x01\x00\x01"))
    if pkcs1:
        return rsapub
    alg = der(0x30, der(0x06, bytes.fromhex("2a864886f70d010101")) + b"\x05\x00")
    return der(0x30, alg + der(0x03, b"\x00" + rsapub))


def dkim_txt(bits, pkcs1=False):
    import base64
    return "v=DKIM1; k=rsa; p=" + base64.b64encode(rsa_spki(bits, pkcs1)).decode()


def titles(fs):
    return {f["title"] for f in fs}


def by_title(fs, prefix):
    hits = [f for f in fs if f["title"].startswith(prefix)]
    assert hits, f"no finding starting with {prefix!r} in {titles(fs)}"
    return hits[0]


# ---------------------------------------------------------------------------
# wire format
# ---------------------------------------------------------------------------
@pytest.fixture
def dns_server(serve):
    """Fake recursive DNS server on 127.0.0.1 (UDP) answering from a dict; returns a Resolver pointed at it."""
    def start(records):
        class H(socketserver.BaseRequestHandler):
            def handle(self):
                data, sock = self.request
                sock.sendto(zone_answer(dns.message.from_wire(data), records).to_wire(), self.client_address)
        port = serve(H, udp=True)
        return md.Resolver(["127.0.0.1"], timeout=2, port=port)
    return start


RECORDS = {
    ("firma.pl", "TXT"): ['"v=spf1 " "-all"', '"google-site-verification=abc"'],
    ("firma.pl", "MX"): ["10 mail.firma.pl.", "20 backup.firma.pl."],
    ("firma.pl", "SOA"): ["ns1.firma.pl. admin.firma.pl. 2026121801 3600 600 86400 300"],
    ("mail.firma.pl", "A"): ["192.0.2.25"],
    ("firma.pl", "NS"): ["ns2.firma.pl.", "ns1.firma.pl."],
    ("SERVFAIL", "zepsuta.pl"): [],
    "SOA": ("firma.pl", "ns1.firma.pl. admin.firma.pl. 2026121801 3600 600 86400 300"),
}


def test_resolver_values_through_dnspython(dns_server):
    r = dns_server(RECORDS)
    assert sorted(r.txt("firma.pl")) == ["google-site-verification=abc", "v=spf1 -all"]   # strings joined
    assert r.mx("firma.pl") == [(10, "mail.firma.pl"), (20, "backup.firma.pl")]
    assert r.ns("firma.pl") == ["ns1.firma.pl", "ns2.firma.pl"]
    assert r.a("mail.firma.pl") == ["192.0.2.25"]
    assert r.txt("mail.firma.pl") == []                     # NODATA
    assert r.txt("nie-ma.pl") == [] and "nie-ma.pl" in r.nx  # NXDOMAIN
    with pytest.raises(md.DNSError):
        r.txt("zepsuta.pl")                                 # SERVFAIL


def test_has_zone_accepts_soa_in_answer_or_authority(dns_server):
    r = dns_server(RECORDS)
    assert r.has_zone("firma.pl")                            # SOA in the answer
    assert r.has_zone("mail.firma.pl")                       # NODATA + SOA in authority
    assert not r.has_zone("nie-ma.pl") and "nie-ma.pl" in r.nx
    empty = dns_server({("x.pl", "TXT"): ['"a"']})            # filtering server: no SOA anywhere
    assert not empty.has_zone("x.pl")


def test_missing_dnspython_is_reported_not_crashing(monkeypatch):
    monkeypatch.setattr(md, "HAVE_DNS", False)
    logs = []
    assert md.check_domains(["firma.pl"], log=logs.append) == []
    assert any("python3-dnspython" in x for x in logs)
    with pytest.raises(md.DNSError):
        md.Resolver(["127.0.0.1"])


def test_parse_domains():
    ok, bad = md.parse_domains("Firma.PL, firma.pl  sub.firma.com.; zle_domena 10.0.0.1")
    assert ok == ["firma.pl", "sub.firma.com"]
    assert bad == ["zle_domena", "10.0.0.1"]
    assert md.domains_from_targets(["192.168.1.0/24", "10.0.0.1-50", "vps.firma.pl"]) == ["vps.firma.pl"]


# ---------------------------------------------------------------------------
# SPF
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("record,expected,sev", [
    (None, "Poczta: brak rekordu SPF", "ŚREDNIE"),
    ("v=spf1 +all", "Poczta: SPF przepuszcza każdego nadawcę (+all)", "WYSOKIE"),
    ("v=spf1 mx all", "Poczta: SPF przepuszcza każdego nadawcę (+all)", "WYSOKIE"),
    ("v=spf1 mx ?all", "Poczta: SPF nie blokuje obcych serwerów (?all lub brak all)", "ŚREDNIE"),
    ("v=spf1 mx", "Poczta: SPF nie blokuje obcych serwerów (?all lub brak all)", "ŚREDNIE"),
])
def test_spf_problems(record, expected, sev):
    res = FakeRes({("firma.pl", "TXT"): ["google-site-verification=abc"] + ([record] if record else [])})
    fs = md.check_spf("firma.pl", res, has_mx=True)
    f = by_title(fs, expected)
    assert f["sev"] == sev and f["ip"] == "firma.pl" and f["port"] == "DNS"
    assert f["verify"] == ["dig +short TXT firma.pl"]
    assert f["evidence"][0]["url"] == "TXT firma.pl"


@pytest.mark.parametrize("record", ["v=spf1 mx -all", "v=spf1 ip4:192.0.2.0/24 ~all"])
def test_spf_good_records_give_no_findings(record):
    assert md.check_spf("firma.pl", FakeRes({("firma.pl", "TXT"): [record]}), True) == []


def test_spf_duplicate_records():
    res = FakeRes({("firma.pl", "TXT"): ["v=spf1 mx -all", "v=spf1 include:x.example -all"]})
    f = by_title(md.check_spf("firma.pl", res, True), "Poczta: kilka rekordów SPF")
    assert "permerror" in f["detail"] and "include:x.example" in f["evidence"][0]["snippet"]


def test_spf_redirect_policy_is_followed():
    res = FakeRes({("firma.pl", "TXT"): ["v=spf1 redirect=_spf.host.example"],
                   ("_spf.host.example", "TXT"): ["v=spf1 ip4:192.0.2.1 ?all"]})
    fs = md.check_spf("firma.pl", res, True)
    assert titles(fs) == {"Poczta: SPF nie blokuje obcych serwerów (?all lub brak all)"}
    assert len(fs[0]["evidence"]) == 2


def test_spf_lookup_limit_counts_nested_includes():
    recs = {("firma.pl", "TXT"): ["v=spf1 include:a.example include:b.example mx -all"],
            ("a.example", "TXT"): ["v=spf1 " + " ".join(f"include:a{i}.example" for i in range(5)) + " -all"],
            ("b.example", "TXT"): ["v=spf1 a mx ptr exists:%{i}.x.example -all"]}
    res = FakeRes(recs)
    assert md.spf_lookup_count(recs[("firma.pl", "TXT")][0], res) > 10
    f = by_title(md.check_spf("firma.pl", res, True), "Poczta: SPF przekracza limit 10 zapytań DNS")
    assert f["sev"] == "ŚREDNIE"
    small = FakeRes({("firma.pl", "TXT"): ["v=spf1 include:c.example mx -all"],
                     ("c.example", "TXT"): ["v=spf1 ip4:192.0.2.0/24 -all"]})
    assert md.check_spf("firma.pl", small, True) == []


def test_spf_include_loop_terminates():
    res = FakeRes({("a.example", "TXT"): ["v=spf1 include:b.example -all"],
                   ("b.example", "TXT"): ["v=spf1 include:a.example -all"]})
    assert md.spf_lookup_count("v=spf1 include:a.example -all", res) <= 11


# ---------------------------------------------------------------------------
# DMARC
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("record,expected,sev", [
    (None, "Poczta: brak rekordu DMARC", "ŚREDNIE"),
    ("v=DMARC1; p=none; rua=mailto:d@firma.pl", "Poczta: DMARC tylko monitoruje (p=none)", "NISKIE"),
    ("v=DMARC1; p=reject; pct=20", "Poczta: DMARC obejmuje tylko część wiadomości (pct)", "NISKIE"),
    ("v=DMARC1; p=reject; sp=none", "Poczta: DMARC nie chroni subdomen (sp=none)", "NISKIE"),
    ("v=DMARC1; rua=mailto:d@firma.pl", "Poczta: błędny rekord DMARC", "ŚREDNIE"),
    ("v=DMARC1; p=blokuj", "Poczta: błędny rekord DMARC", "ŚREDNIE"),
])
def test_dmarc_problems(record, expected, sev):
    res = FakeRes({("_dmarc.firma.pl", "TXT"): [record] if record else []})
    f = by_title(md.check_dmarc("firma.pl", res), expected)
    assert f["sev"] == sev
    assert f["verify"] == ["dig +short TXT _dmarc.firma.pl"]


def test_dmarc_reject_is_fine_and_duplicates_are_reported():
    ok = FakeRes({("_dmarc.firma.pl", "TXT"): ["v=DMARC1; p=reject; rua=mailto:d@firma.pl"]})
    assert md.check_dmarc("firma.pl", ok) == []
    dup = FakeRes({("_dmarc.firma.pl", "TXT"): ["v=DMARC1; p=reject", "v=DMARC1; p=none"]})
    assert titles(md.check_dmarc("firma.pl", dup)) == {"Poczta: kilka rekordów DMARC"}


def test_dmarc_subdomain_uses_parent_policy():
    parent_reject = FakeRes({("_dmarc.firma.pl", "TXT"): ["v=DMARC1; p=reject"]})
    assert md.check_dmarc("mail.firma.pl", parent_reject) == []
    parent_sp_none = FakeRes({("_dmarc.firma.pl", "TXT"): ["v=DMARC1; p=reject; sp=none"]})
    f = by_title(md.check_dmarc("mail.firma.pl", parent_sp_none), "Poczta: DMARC tylko monitoruje")
    assert "firma.pl" in f["detail"]


# ---------------------------------------------------------------------------
# DKIM
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("bits", [512, 1024, 2048, 4096])
def test_rsa_bits_spki_and_pkcs1(bits):
    assert md.rsa_bits(rsa_spki(bits)) == bits
    assert md.rsa_bits(rsa_spki(bits, pkcs1=True)) == bits
    assert md.rsa_bits(b"\x30\x03garbage") is None


def test_dkim_key_parsing():
    assert md.dkim_key(dkim_txt(2048)) == ("rsa", 2048, False)
    assert md.dkim_key("v=DKIM1; k=rsa; p=") == ("rsa", None, True)
    assert md.dkim_key("v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=")[0] == "ed25519"
    assert md.dkim_key("v=spf1 -all") is None


def test_dkim_weak_keys_and_selector_from_profile():
    res = FakeRes({("selector1._domainkey.firma.pl", "TXT"): [dkim_txt(1024)],
                   ("s2024._domainkey.firma.pl", "TXT"): [dkim_txt(512)],
                   ("google._domainkey.firma.pl", "TXT"): [dkim_txt(2048)]})
    fs, found = md.check_dkim("firma.pl", res, extra_selectors=["s2024"])
    assert {s for s, *_ in found} == {"selector1", "s2024", "google"}
    sevs = {f["title"]: f["sev"] for f in fs}
    assert sevs == {"Poczta: słaby klucz DKIM (RSA 1024 bitów)": "NISKIE",
                    "Poczta: słaby klucz DKIM (RSA 512 bitów)": "WYSOKIE"}


def test_dkim_not_found_is_info_not_a_problem():
    fs, found = md.check_dkim("firma.pl", FakeRes({}))
    assert found == [] and [f["sev"] for f in fs] == ["INFO"]
    assert fs[0]["title"] == "Poczta: nie znaleziono klucza DKIM pod typowymi selektorami"


def test_dkim_wildcard_is_detected_instead_of_reporting_keys():
    class Wild(FakeRes):
        def lookup(self, name, qtype):
            return [dkim_txt(512)] if name.endswith("._domainkey.firma.pl") else []
    fs, found = md.check_dkim("firma.pl", Wild({}))
    assert found == [] and fs[0]["title"].startswith("Poczta: DKIM – nie da się") and fs[0]["sev"] == "INFO"


# ---------------------------------------------------------------------------
# fake servers on 127.0.0.1
# ---------------------------------------------------------------------------
class _TCP(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


@pytest.fixture
def serve():
    servers = []

    def start(handler, udp=False):
        cls = socketserver.ThreadingUDPServer if udp else _TCP
        srv = cls(("127.0.0.1", 0), handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
        return srv.server_address[1]
    yield start
    for s in servers:
        s.shutdown()
        s.server_close()


def smtp_handler(mode, log):
    class H(socketserver.StreamRequestHandler):
        def handle(self):
            w = lambda s: self.wfile.write(s.encode() + b"\r\n")   # noqa: E731
            w("220 mx.firma.pl ESMTP")
            while True:
                line = self.rfile.readline().decode().strip()
                if not line:
                    return
                log.append(line)
                verb = line.split(":")[0].split()[0].upper()
                if verb == "EHLO":
                    w("250-mx.firma.pl")
                    w("250 SIZE 10240000")
                elif verb == "RCPT":
                    w({"open": "250 2.1.5 Ok", "own": "250 Ok" if "firma.pl" in log[-2] else "554 5.7.1 Relay denied",
                       "closed": "554 5.7.1 Relay access denied", "grey": "450 4.7.1 Try later"}[mode])
                elif verb == "QUIT":
                    w("221 Bye")
                    return
                elif verb == "DATA":
                    w("354 go ahead")
                else:
                    w("250 Ok")
    return H


@pytest.mark.parametrize("mode,status,accepted", [("open", "open", 2), ("own", "open", 1),
                                                   ("closed", "closed", 0), ("grey", "inconclusive", 0)])
def test_smtp_relay_test_never_sends_data(serve, mode, status, accepted):
    log = []
    port = serve(smtp_handler(mode, log))
    r = md.smtp_relay_test("127.0.0.1", "firma.pl", port=port, timeout=3)
    assert r["status"] == status and len(r["accepted"]) == accepted
    assert not any(x.upper().startswith("DATA") for x in log)
    assert log[-1] == "QUIT" and "RSET" in log
    assert any(x.startswith("RCPT TO:<netaudit-relay-test@example.com>") for x in log)
    assert r["transcript"][0] == "S: 220 mx.firma.pl ESMTP"


def test_smtp_relay_unreachable():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()                       # nothing listens there
    assert md.smtp_relay_test("127.0.0.1", "firma.pl", port=port, timeout=2)["status"] == "unreachable"


def axfr_handler(allow):
    soa = dns.rrset.from_text("firma.pl.", 300, "IN", "SOA", "ns1.firma.pl. admin.firma.pl. 2026121801 3600 600 86400 300")

    class H(socketserver.StreamRequestHandler):
        def handle(self):
            n = struct.unpack(">H", self.rfile.read(2))[0]
            q = dns.message.from_wire(self.rfile.read(n))
            if allow:
                p1 = dns.message.make_response(q)
                p1.answer += [soa, dns.rrset.from_text("vpn.firma.pl.", 300, "IN", "A", "192.0.2.10")]
                p2 = dns.message.make_response(q)
                p2.answer += [dns.rrset.from_text("test-old.firma.pl.", 300, "IN", "A", "192.0.2.11"), soa]
                msgs = [p1, p2]
            else:
                r = dns.message.make_response(q)
                r.set_rcode(dns.rcode.REFUSED)
                msgs = [r]
            for m in msgs:
                w = m.to_wire()
                self.wfile.write(struct.pack(">H", len(w)) + w)
    return H


def test_axfr_allowed_and_refused(serve):
    r = md.axfr_test("127.0.0.1", "firma.pl", port=serve(axfr_handler(True)), timeout=3)
    assert r["status"] == "allowed" and r["count"] == 4
    assert r["names"] == ["firma.pl", "test-old.firma.pl", "vpn.firma.pl"]
    r = md.axfr_test("127.0.0.1", "firma.pl", port=serve(axfr_handler(False)), timeout=3)
    assert r["status"] == "refused" and r["rcode"] == "REFUSED"


def resolver_handler(open_):
    class H(socketserver.BaseRequestHandler):
        def handle(self):
            data, sock = self.request
            q = dns.message.from_wire(data)
            if open_:
                m = zone_answer(q, {("example.com", "A"): ["96.7.128.198"]})
            else:
                m = dns.message.make_response(q)
                m.flags &= ~dns.flags.RA
                m.set_rcode(dns.rcode.REFUSED)
            sock.sendto(m.to_wire(), self.client_address)
    return H


def test_resolver_test_open_and_refused(serve):
    r = md.resolver_test("127.0.0.1", port=serve(resolver_handler(True), udp=True), timeout=2)
    assert r == {"status": "open", "rcode": "NOERROR", "ra": True, "answers": ["96.7.128.198"]}
    r = md.resolver_test("127.0.0.1", port=serve(resolver_handler(False), udp=True), timeout=2)
    assert r["status"] == "closed" and r["rcode"] == "REFUSED"


# ---------------------------------------------------------------------------
# whole domain: weights depend on exposure, every host is tested once
# ---------------------------------------------------------------------------
DOMAIN = {
    ("firma.pl", "MX"): [(10, "mx.firma.pl")],
    ("firma.pl", "NS"): ["ns1.firma.pl", "ns2.firma.pl"],
    ("firma.pl", "TXT"): ["v=spf1 mx -all"],
    ("_dmarc.firma.pl", "TXT"): ["v=DMARC1; p=reject"],
    ("mx.firma.pl", "A"): ["203.0.113.25"],
    ("ns1.firma.pl", "A"): ["203.0.113.53"],
    ("ns2.firma.pl", "A"): ["192.168.1.53"],
    ("drugafirma.pl", "MX"): [(10, "mx.firma.pl")],
    ("drugafirma.pl", "NS"): ["ns1.firma.pl"],
}


def fakes(calls, relay="open", axfr="allowed", resolver="open"):
    def smtp(ip, domain):
        calls.append(("smtp", ip))
        return {"status": relay, "transcript": ["S: 220 hi", "C: RCPT TO:<x>", "S: 250 ok"],
                "accepted": [(md.RELAY_PROBE_FROM, md.RELAY_PROBE_RCPT)] if relay == "open" else []}

    def ax(ip, zone):
        calls.append(("axfr", ip, zone))
        return {"status": axfr, "count": 3, "names": ["firma.pl", "vpn.firma.pl"], "rcode": "NOERROR"}

    def rt(ip):
        calls.append(("resolver", ip))
        return {"status": resolver, "rcode": "NOERROR", "ra": True, "answers": ["96.7.128.198"]}
    # The simulated servers use TEST-NET and a LAN address. Authorize only those fixtures.
    scope = md.net.ScanScope(["203.0.113.0/24", "192.168.1.53"])
    return {"smtp_test": smtp, "axfr": ax, "res_test": rt, "scope": scope}


def test_check_domains_weights_by_exposure_and_dedup():
    calls = []
    is_pub = lambda ip: not ip.startswith("192.168.")          # noqa: E731
    fs = md.check_domains(["firma.pl", "drugafirma.pl"], FakeRes(DOMAIN), relay=True, exposed=is_pub,
                          log=lambda *_: None, **fakes(calls))
    relay = [f for f in fs if f["title"].startswith("Poczta: serwer jest otwartym")]
    assert len(relay) == 1 and relay[0]["sev"] == "KRYTYCZNE" and relay[0]["port"] == "25/tcp"
    assert relay[0]["hostname"] == "mx.firma.pl" and "--quit-after RCPT" in relay[0]["verify"][0]
    axfr = {f["ip"]: f["sev"] for f in fs if f["title"].startswith("DNS: serwer udostępnia")}
    assert axfr == {"203.0.113.53": "ŚREDNIE", "192.168.1.53": "NISKIE"}       # firma.pl; drugafirma.pl too:
    assert sum(1 for f in fs if f["title"].startswith("DNS: serwer udostępnia")) == 3
    resolv = [f for f in fs if f["title"].startswith("DNS: otwarty resolver")]
    assert [f["ip"] for f in resolv] == ["203.0.113.53"]          # LAN resolver is normal – not reported
    assert calls.count(("smtp", "203.0.113.25")) == 1             # shared MX talked to once
    assert ("resolver", "192.168.1.53") not in calls
    assert sum(1 for f in fs if f["title"] == "Poczta: rekordy SPF, DMARC i DKIM domeny") == 2


def test_relay_not_tested_unless_switched_on_and_lan_relay_is_medium():
    calls = []
    md.check_domains(["firma.pl"], FakeRes(DOMAIN), relay=False, log=lambda *_: None, **fakes(calls))
    assert not any(c[0] == "smtp" for c in calls)
    fs = md.check_domains(["firma.pl"], FakeRes(DOMAIN), relay=True, exposed=lambda ip: False,
                          log=lambda *_: None, **fakes([]))
    f = by_title(fs, "Poczta: serwer jest otwartym")
    assert f["sev"] == "ŚREDNIE" and "sieci wewnętrznej" in f["detail"]


def test_closed_services_give_only_domain_findings():
    fs = md.check_domains(["firma.pl"], FakeRes(DOMAIN), relay=True, log=lambda *_: None,
                          **fakes([], relay="closed", axfr="refused", resolver="closed"))
    assert {f["sev"] for f in fs} == {"INFO"}          # good SPF/DMARC, no DKIM under common selectors


def test_nxdomain_and_dns_errors_skip_without_crash():
    class NX(FakeRes):
        def lookup(self, name, qtype):
            self.nx.add(name)
            return []
    logs = []
    assert md.check_domains(["nie-ma-takiej.pl"], NX({}), log=logs.append, **fakes([])) == []
    assert any("NXDOMAIN" in x for x in logs)
    assert md.check_domains(["firma.pl"], FakeRes({}, fail=[("firma.pl", "MX")]), log=logs.append,
                            **fakes([])) == []


def test_scanned_dns_hosts_are_checked_for_open_resolver():
    calls = []
    fs = md.check_domains([], FakeRes({}), dns_hosts=[("203.0.113.9", "dns.firma.pl"), ("10.0.0.53", "")],
                          exposed=lambda ip: ip.startswith("203."), log=lambda *_: None, **fakes(calls))
    assert [f["ip"] for f in fs] == ["203.0.113.9"] and fs[0]["port"] == "53/udp"
    assert calls == [("resolver", "203.0.113.9")]


def test_domain_skipped_when_dns_server_does_not_confirm_it():
    """A filtering resolver answering "nothing" for everything must not produce "no SPF/DMARC" findings."""
    res = FakeRes({})
    res.zone = False
    logs = []
    assert md.check_domains(["firma.pl"], res, log=logs.append, **fakes([])) == []
    assert any("brak SOA" in x for x in logs)


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.2", "169.254.1.1", "192.168.1.53", "::1", "fc00::1"])
def test_dns_answers_are_not_authorization(ip):
    import netaudit_subdomains as sd

    res = FakeRes(DOMAIN)
    res.a = lambda host: [ip]
    calls = []
    transports = fakes(calls)
    transports.pop("scope")
    md.check_domains([next(k[0] for k in DOMAIN if k[1] == "MX")], res, relay=True, log=lambda *_: None, **transports)
    sd.names_from_axfr(next(k[0] for k in DOMAIN if k[1] == "MX"), res, lambda *_: None, transports["axfr"])
    assert calls == []
    scope = md.net.ScanScope([ip], [ip])
    md.check_domains([next(k[0] for k in DOMAIN if k[1] == "MX")], res, relay=True, log=lambda *_: None, scope=scope, **transports)
    assert calls == []
    assert md.net.ScanScope([ip]).allows_dns(ip)


def test_exclusions_include_subnets_names_and_ranges():
    scope = md.net.ScanScope(["192.0.2.0/24"], ["192.0.2.10-20", "192.0.2.32/28", "a.example.com"])
    assert not scope.allows_dns("192.0.2.17")
    assert not scope.allows_dns("192.0.2.34")
    assert not scope.allows_dns("192.0.2.9", "A.example.com.")
    assert scope.allows_dns("192.0.2.9")


def test_private_mapped_and_site_local_destinations():
    scope = md.net.ScanScope(["192.0.2.0/24"], ["192.0.2.1"])
    assert not scope.allows_dns("::ffff:192.0.2.1")
    assert not scope.allows_dns("::ffff:127.0.0.1")
    assert not scope.allows_dns("fec0::1")
    assert not scope.allows_dns("ff02::1")
    assert scope.allows_dns("::ffff:192.0.2.2")


def test_skipped_nameservers_do_not_report_success():
    import netaudit_subdomains as sd

    res = FakeRes(DOMAIN)
    res.a = lambda host: ["127.0.0.1"]
    logs = []
    calls = []
    sd.names_from_axfr(next(k[0] for k in DOMAIN if k[1] == "MX"), res, logs.append, fakes(calls)["axfr"])
    assert not calls and any("spoza zakresu" in s for s in logs)
    assert not any("tak powinno być" in s for s in logs)
