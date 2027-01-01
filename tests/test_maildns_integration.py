"""Mail/DNS module wired into the scan job, profiles, server CLI, report and English translation."""
import json
import os

import pytest

import netaudit_core as core
import netaudit_i18n as i18n
import netaudit_maildns as md
import netaudit_report as rep
import netaudit_server as srv

ALL_TITLES = [
    "Poczta: brak rekordu SPF", "Poczta: kilka rekordów SPF", "Poczta: SPF przepuszcza każdego nadawcę (+all)",
    "Poczta: SPF nie blokuje obcych serwerów (?all lub brak all)", "Poczta: SPF przekracza limit 10 zapytań DNS",
    "Poczta: brak rekordu DMARC", "Poczta: kilka rekordów DMARC", "Poczta: błędny rekord DMARC",
    "Poczta: DMARC tylko monitoruje (p=none)", "Poczta: DMARC obejmuje tylko część wiadomości (pct)",
    "Poczta: DMARC nie chroni subdomen (sp=none)", "Poczta: słaby klucz DKIM (RSA 1024 bitów)",
    "Poczta: nie znaleziono klucza DKIM pod typowymi selektorami",
    "Poczta: DKIM – nie da się sprawdzić selektorów (rekord wieloznaczny)",
    "Poczta: rekordy SPF, DMARC i DKIM domeny", "Poczta: serwer jest otwartym przekaźnikiem (open relay)",
    "DNS: serwer udostępnia całą strefę (AXFR)", "DNS: otwarty resolver dostępny z internetu",
]


def test_every_title_in_module_is_listed_here():
    src = open(md.__file__, encoding="utf-8").read()
    for t in ALL_TITLES:
        stem = t.split(" (RSA")[0]
        assert stem in src, t


@pytest.mark.parametrize("title", ALL_TITLES)
def test_every_finding_has_why_and_fix(title):
    why, fix = rep.fix_for(title)
    assert why and fix


@pytest.fixture
def english():
    i18n.set_lang("en")
    yield
    i18n.set_lang("pl")


@pytest.mark.parametrize("title", ALL_TITLES)
def test_titles_and_advice_translated(english, title):
    en = i18n.T(title)
    assert en != title and not any(ch in en for ch in "ąćęłńóśźż"), en
    why, fix = rep.fix_for(title)
    for text in (why, fix):
        out = i18n.T(text)
        assert not any(ch in out for ch in "ąćęłńóśźżĄĆĘŁŃÓŚŹŻ"), out[:200]


def test_mail_domains_and_target_key():
    assert core.mail_domains({"mail": False, "mail_domains": ["firma.pl"]}) == []
    assert core.mail_domains({"mail": True, "mail_domains": [], "targets": ["10.0.0.0/24", "firma.pl"]}) == ["firma.pl"]
    assert core.target_key({"targets": ["10.0.0.2", "10.0.0.1"]}) == "10.0.0.1 10.0.0.2"      # unchanged without mail
    assert core.target_key({"targets": [], "mail": True, "mail_domains": ["firma.pl"]}) == "mail:firma.pl"
    for k in ("mail", "mail_domains", "mail_relay", "dkim_selectors", "redact"):
        assert k in core.PROFILE_KEYS


def test_mail_only_scan_runs_without_nmap(tmp_path, monkeypatch):
    monkeypatch.setattr(core, "RAW_DIR", str(tmp_path / "raw"))
    monkeypatch.setattr(core, "SCAN_DIR", str(tmp_path / "scans"))
    monkeypatch.setattr(core.cdb, "info", lambda: None)
    seen = {}

    def fake_check(domains, **kw):
        seen.update(domains=domains, **kw)
        return [{"ip": "firma.pl", "hostname": "", "port": "DNS", "sev": "ŚREDNIE",
                 "title": "Poczta: brak rekordu DMARC", "detail": "x", "evidence": [], "verify": []}]
    monkeypatch.setattr(core.md, "check_domains", fake_check)
    monkeypatch.setattr(core.ScanJob, "_exec", lambda *a: pytest.fail("nmap must not run"))
    done = {}
    p = dict(srv.BASE_PARAMS, name="poczta", targets=[], mail=True, mail_domains=["firma.pl"], mail_relay=True,
             dns="server", dns_server="192.0.2.1,192.0.2.2", dkim_selectors=["s2024"])
    job = core.ScanJob(p, False, lambda l: None, lambda *a: None, lambda scan, err: done.update(scan=scan, err=err))
    job.run()
    assert done["err"] is None, done["err"]
    scan = done["scan"]
    assert scan["targets"] == ["mail:firma.pl"] and scan["target_key"] == "mail:firma.pl"
    assert [f["title"] for f in scan["findings"]] == ["Poczta: brak rekordu DMARC"]
    assert seen["domains"] == ["firma.pl"] and seen["relay"] is True
    assert seen["servers"] == ["192.0.2.1", "192.0.2.2"] and seen["extra_selectors"] == ["s2024"]
    assert os.path.exists(tmp_path / "scans" / (scan["id"] + ".json"))


def test_mail_module_off_by_default_everywhere():
    assert srv.BASE_PARAMS["mail"] is False and srv.BASE_PARAMS["mail_relay"] is False


def test_server_check_params_mail():
    p, _w = srv.check_params({"targets": [], "mail": True, "mail_domains": ["Firma.PL"], "cve_source": "none"})
    assert p["mail_domains"] == ["firma.pl"]
    with pytest.raises(ValueError):
        srv.check_params({"targets": [], "mail": False, "cve_source": "none"})
    with pytest.raises(ValueError):
        srv.check_params({"targets": [], "mail": True, "mail_domains": ["zła domena"], "cve_source": "none"})
    with pytest.raises(ValueError):
        srv.check_params({"targets": ["10.0.0.1"], "mail": True, "cve_source": "none"})   # no domain anywhere
    with pytest.raises(ValueError):
        srv.check_params({"targets": [], "mail": True, "mail_domains": ["firma.pl"], "dkim_selectors": ["a b"],
                          "cve_source": "none"})


def test_finding_details_fully_translated(english):
    """Details are built from fixed Polish fragments + data; every fragment must have an English version."""
    from test_maildns import DOMAIN, FakeRes, dkim_txt, fakes
    scenarios = [
        dict(DOMAIN),
        {("firma.pl", "MX"): [(10, "mx.firma.pl")], ("firma.pl", "TXT"): ["v=spf1 mx", "v=spf1 a"],
         ("_dmarc.firma.pl", "TXT"): ["v=DMARC1; p=x"]},
        {("firma.pl", "TXT"): ["v=spf1 +all"], ("_dmarc.firma.pl", "TXT"): ["v=DMARC1; p=reject; pct=5; sp=none"],
         ("s1._domainkey.firma.pl", "TXT"): [dkim_txt(512)], ("k1._domainkey.firma.pl", "TXT"): [dkim_txt(1024)]},
        {("firma.pl", "TXT"): ["v=spf1 ?all"], ("_dmarc.firma.pl", "TXT"): ["v=DMARC1; p=none", "v=DMARC1; p=none"]},
        {("firma.pl", "TXT"): ["v=spf1 mx"]},
        {},
    ]
    seen = set()
    for recs in scenarios:
        for exposed in (lambda ip: True, lambda ip: False):
            for f in md.check_domains(["firma.pl"], FakeRes(recs), relay=True, exposed=exposed,
                                      log=lambda *_: None, **fakes([])):
                seen.add(f["title"].split(" (RSA")[0])
                notes = [e["snippet"] for e in f["evidence"] if e["snippet"].startswith("(")]
                for text in [f["title"], f["detail"]] + notes:
                    out = i18n.T(text)
                    assert not any(ch in out for ch in "ąćęłńóśźżĄĆĘŁŃÓŚŹŻ"), out
    assert len(seen) >= 15


def test_report_renders_dns_evidence_without_link():
    f = {"ip": "firma.pl", "hostname": "", "port": "DNS", "sev": "ŚREDNIE", "title": "Poczta: brak rekordu DMARC",
         "detail": "d", "evidence": [md._ev("TXT _dmarc.firma.pl", "(brak rekordu v=DMARC1)")],
         "verify": ["dig +short TXT _dmarc.firma.pl"]}
    html = rep.evidence_html(f, {})
    assert "TXT _dmarc.firma.pl" in html and "HTTP" not in html and "<a href" not in html
    assert "dig +short TXT _dmarc.firma.pl" in html
    doc = rep.build_html([f], {}, {"date": "2026-12-18 10:00", "targets": ["mail:firma.pl"], "name": "poczta"})
    assert "Dlaczego to ważne" in doc and "_dmarc" in doc


def test_lang_file_is_valid_json_without_duplicates():
    path = os.path.join(os.path.dirname(md.__file__), "lang_en.json")
    pairs = json.load(open(path, encoding="utf-8"), object_pairs_hook=lambda kv: kv)
    keys = [k for k, _ in pairs]
    assert len(keys) == len(set(keys))


def test_mail_job_saves_other_domains_after_invalid_data(tmp_path, monkeypatch, english):
    from pathlib import Path
    from test_maildns import FakeRes

    for key, path in (("DATA_DIR", ""), ("RAW_DIR", "raw"), ("SCAN_DIR", "scans")):
        monkeypatch.setattr(core, key, str(tmp_path / path))
    monkeypatch.setattr(core.cdb, "info", lambda: None)

    class Answers(FakeRes):
        def mx(self, domain):
            if domain == "broken.example.com":
                raise ValueError("private diagnostic")
            return []

    res = Answers({("_dmarc.first.example.com", "TXT"): ["v=DMARC1; p=reject; pct=²"]})
    monkeypatch.setattr(md, "Resolver", lambda servers: res)
    params = dict(srv.BASE_PARAMS, targets=[], mail=True, name="local",
                  mail_domains=["first.example.com", "broken.example.com", "last.example.com"])
    result, log = {}, []
    job = core.ScanJob(params, False, log.append, lambda *_: None,
                       lambda scan, err: result.update(scan=scan, err=err))
    job.run()
    assert result["err"] is None
    scan = next(s for s in core.list_scans() if s["id"] == result["scan"]["id"])
    assert {f["ip"] for f in scan["findings"]} == {"first.example.com", "last.example.com"}
    assert "private diagnostic" not in "".join(log)
    expected = "[mail/DNS] broken.example.com: error processing domain (ValueError) – skipping the domain"
    assert [i18n.T(line).strip() for line in log].count(expected) == 1
    assert scan["incomplete"] is True
    monkeypatch.setitem(srv.CFG, "langs", ["en", "pl"])
    _, paths, _, summary = srv.write_reports(scan, [scan], dest=str(tmp_path / "out"))
    assert "Incomplete scan" in Path(paths[0]).read_text()
    assert "Skan niepełny" in Path(paths[1]).read_text()
    assert "Incomplete scan" in Path(summary).read_text()
    doc = rep.build_html([], {}, core.report_meta(scan, [scan]))
    assert "Niepełne wyniki" in doc and "Nie wykryto problemów" not in doc
    entry = dict(scan, hosts=[{"ip": "192.0.2.1", "ports": []}], findings=[])
    assert "Niepełne wyniki" in rep.build_host_html(core.build_host_index([entry])["192.0.2.1"])


def test_incomplete_results_neither_close_old_findings_nor_replace_the_baseline(monkeypatch):
    issue = {"ip": "example.com", "port": "DNS", "title": "test"}
    old = {"id": "old", "date": "2026-01-01", "target_key": "test", "findings": [issue]}
    part = dict(old, id="partial", findings=[], incomplete=True)
    monkeypatch.setattr(core, "list_scans", lambda: [part, old])
    core.compare_with_previous(part)
    assert part["resolved"] == []
    current = dict(old, id="current", findings=[])
    core.compare_with_previous(current)
    assert current["compared_to"]["id"] == old["id"]
    assert current["resolved"][0]["title"] == "test"
