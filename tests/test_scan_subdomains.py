"""Scanning names from the subdomain list: full tests for chosen names, watched domains, abandoned names."""
import json
import os
import re

import pytest

import netaudit as na
import netaudit_core as core
import netaudit_external as ext
import netaudit_i18n as i18n
import netaudit_report as rep
import netaudit_server as srv
import netaudit_subdomains as sd

D = "example.com"
POLISH = re.compile("[ąćęłńóśźżĄĆĘŁŃÓŚŹŻ]")


def host(name="www.example.com", ip="192.0.2.10"):
    port = {"port": 443, "proto": "tcp", "name": "https", "product": "", "version": "", "tunnel": "ssl",
            "scripts": {"ssl-enum-ciphers": "x", "ssl-cert": "y"}}
    return {"ip": ip, "mac": None, "vendor": None, "hostname": name, "target_name": name, "os": [], "ports": [port],
            "hostscripts": {}}


def job(tmp_path, monkeypatch, **params):
    for name, sub in (("DATA_DIR", ""), ("RAW_DIR", "raw"), ("SCAN_DIR", "scans"), ("SETTINGS", "settings.json")):
        monkeypatch.setattr(core, name, str(tmp_path / sub))
    p = dict(srv.BASE_PARAMS, name="x", targets=["www.example.com"], **params)
    return core.ScanJob(p, False, lambda line: None, lambda *a: None, lambda *a: None)


# --- full tests ------------------------------------------------------------
def test_full_tests_only_for_chosen_names():
    h = host()
    site = na.new_site(h, "shop.example.com", h["ports"])
    assert core.wants_full_tests({}, h) and core.wants_full_tests({"full_names": None}, site)      # as before
    p = {"full_names": ["Shop.example.com"]}
    assert core.wants_full_tests(p, site) and not core.wants_full_tests(p, h)
    by_ip = {"full_names": ["192.0.2.10"]}
    assert core.wants_full_tests(by_ip, h) and not core.wants_full_tests(by_ip, site)
    assert not core.wants_full_tests({"full_names": []}, h)


@pytest.mark.parametrize("full, targets, unknown", [
    (None, ["a.example.com"], []), (["A.example.com"], ["a.example.com"], []),
    (["b.example.com"], ["a.example.com"], ["b.example.com"]), (["192.0.2.7"], ["192.0.2.0/24"], []),
    (["192.0.2.7"], ["192.0.2.8"], ["192.0.2.7"])])
def test_full_test_names_must_be_targets(full, targets, unknown):
    assert core.unknown_full_names({"full_names": full, "targets": targets}) == unknown


def test_basic_tls_test_for_the_other_names(tmp_path, monkeypatch):
    def scripts(**p):
        cmd = job(tmp_path, monkeypatch, **p)._tcp_cmd("x.xml")
        return cmd[cmd.index("--script") + 1]
    assert "ssl-enum-ciphers" not in scripts(tls="testssl")
    assert "ssl-enum-ciphers" in scripts(tls="testssl", full_names=["www.example.com"])


def test_testssl_replaces_basic_results_only_when_it_ran(tmp_path):
    h = host()
    ext.drop_basic_tls(h, str(tmp_path), na.NSE_TLS)
    assert "ssl-enum-ciphers" in h["ports"][0]["scripts"]
    (tmp_path / os.path.basename(ext.testssl_file(h, 443, str(tmp_path)))).write_text("[]")
    ext.drop_basic_tls(h, str(tmp_path), na.NSE_TLS)
    assert h["ports"][0]["scripts"] == {"ssl-cert": "y"}


def test_estimated_time():
    assert core.estimate_minutes(4, 18, 3) == 42              # the example from the design
    assert core.estimate_minutes(4, 18, 3, nuclei=False) == 27
    assert core.fmt_minutes(42) == "42 min" and core.fmt_minutes(125) == "2 h 05 min"


# --- watched domains -------------------------------------------------------
def row(name, status="own", addrs=("192.0.2.10",), cnames=()):
    return {"name": name, "status": status, "addrs": list(addrs), "cnames": list(cnames), "note": "", "sources": []}


def watch(tmp_path, monkeypatch, rows, **params):
    j = job(tmp_path, monkeypatch, subdomains=[D], **params)
    asked = {}

    def discover(domain, own, sources, *a, **k):
        asked["sources"] = sources
        if isinstance(rows, Exception):
            raise rows
        return {"domain": domain, "rows": rows}
    monkeypatch.setattr(core.md, "HAVE_DNS", True)
    monkeypatch.setattr(core.sd, "discover", discover)
    out, findings = j._watch_subdomains()
    return out, findings, asked


def remember(out, n):
    core.save_scan({"id": f"s{n}", "started": f"2026-01-0{n}T10:00:00", "target_key": "www.example.com",
                    "targets": ["www.example.com"], "findings": [], "hosts": [], "subdomains": out})


def new(out):
    return [n["name"] for n in core.new_subdomains({"subdomains": out})]


def test_new_subdomain_is_reported_once_and_not_added(tmp_path, monkeypatch):
    first, _, asked = watch(tmp_path, monkeypatch, [row("www.example.com"), row("a.example.com")])
    assert new(first) == [] and "ct" not in asked["sources"]
    remember(first, 1)
    rows = [row("www.example.com"), row("b.example.com"), row("old.example.com", "gone", []),
            row("err.example.com", "error", [])]
    second, _, _ = watch(tmp_path, monkeypatch, rows)
    assert new(second) == ["b.example.com"]                    # neither dead names nor DNS errors
    remember(second, 2)
    third, _, _ = watch(tmp_path, monkeypatch, [*rows, row("a.example.com")])
    assert new(third) == []                                    # "a" was missing once, but it is not new


def test_failed_search_does_not_break_the_scan_or_the_history(tmp_path, monkeypatch):
    first, _, _ = watch(tmp_path, monkeypatch, [row("a.example.com")])
    remember(first, 1)
    failed, findings, _ = watch(tmp_path, monkeypatch, ValueError("DNS"))
    assert failed == {} and findings == []
    remember(failed, 2)
    third, _, _ = watch(tmp_path, monkeypatch, [row("a.example.com"), row("b.example.com")])
    assert new(third) == ["b.example.com"]


def test_certificate_logs_only_when_enabled(tmp_path, monkeypatch):
    assert "ct" in watch(tmp_path, monkeypatch, [], subdomains_ct=True)[2]["sources"]


def test_abandoned_name_is_a_finding_with_evidence():
    fs = sd.dangling_findings(D, [
        row("promo.example.com", "dangling", [], ["gone.example.net"]),
        row("x.example.com", "dangling", [], ["y.example.com"]), row("www.example.com")])
    assert [(f["ip"], f["sev"]) for f in fs] == [("promo.example.com", "ŚREDNIE"), ("x.example.com", "NISKIE")]
    f = fs[0]
    assert "gone.example.net: NXDOMAIN" in f["evidence"][0]["snippet"]
    assert rep.verify_for(f, {}) == ["dig +noall +comments +answer promo.example.com A"]
    assert all(rep.fix_for(f["title"]))


def scan(**kw):
    return dict({"id": "2", "name": "x", "date": "2026-01-02 10:00", "started": "2026-01-02T10:00:00", "duration": 5,
                 "targets": ["www.example.com"], "target_key": "www.example.com", "params": {}, "hosts": [],
                 "findings": [dict(f, new=True) for f in sd.dangling_findings(
                     D, [row("promo.example.com", "dangling", [], ["gone.example.net"])])],
                 "resolved": [], "compared_to": {"id": "1", "date": "2026-01-01 10:00"},
                 "subdomains": {D: {"names": [], "known": [], "new": [
                     {"name": "b.example.com", "addrs": ["192.0.2.10"], "status": "own"}]}}}, **kw)


@pytest.mark.parametrize("lang", ["pl", "en"])
def test_new_subdomains_in_summary_and_report(tmp_path, lang):
    before = i18n.lang()
    i18n.set_lang(lang)
    try:
        s = scan(findings=[])
        ch = srv.changes(s, {"id": "1", "findings": [], "hosts": []})
        assert srv.has_changes(ch)                             # so the notification hook runs
        text = i18n.T(srv.summary_text(s, ch, ["r.html"]))
        assert "b.example.com 192.0.2.10" in text
        path = tmp_path / "r.html"
        s = scan()
        na.write_html(str(path), s["findings"], {}, core.report_meta(s, []))
        html = path.read_text(encoding="utf-8")
        assert "b.example.com" in html and "gone.example.net" in html
        if lang == "en":
            assert not POLISH.search(text), text
            body = re.sub(r"<(script|style).*?</\1>", "", html, flags=re.S)
            assert not POLISH.search(body), POLISH.search(body)
    finally:
        i18n.set_lang(before)


def test_saved_profile(tmp_path, monkeypatch):
    monkeypatch.setattr(core, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(core, "PROFILES", str(tmp_path / "profiles.json"))

    class A:
        save_profile, full_tests, ct, dns_server = "Sites", ["www.example.com"], False, None
    res = {"domain": D, "rows": [row("www.example.com"), row("other.example.com", "check")]}
    srv.save_domain_profile(A, res)
    p = json.loads((tmp_path / "profiles.json").read_text())[0]["params"]
    assert p["targets"] == ["www.example.com"] and p["subdomains"] == [D] and p["subdomains_ct"] is False
    assert p["full_names"] == ["www.example.com"] and p["tls"] == "testssl"
    assert set(p) <= set(core.PROFILE_KEYS)
    with pytest.raises(ValueError, match="już istnieje"):
        srv.save_domain_profile(A, res)
    A.save_profile, A.full_tests = "Other", ["typo.example.com"]
    with pytest.raises(ValueError, match="typo.example.com"):
        srv.save_domain_profile(A, res)
