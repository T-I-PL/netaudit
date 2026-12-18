"""Masking can be switched off on purpose (scan option "redact": False) – default stays on, report warns."""
import netaudit_exposure as exq
import netaudit_report as rep

MASK = "••••••"
AWS = "AKIAIOSFODNN7EXAMPLE"


def test_redact_mask_false_returns_text_unchanged():
    text = "DB_PASSWORD=Sup3rS3cret!\n$db['default']['password'] = 'two words';\nadmin:$apr1$Wq9r8pZb$Gk2uZ5mXbLwq1yF0Hn7aU/"
    assert exq.redact(text, mask=False) == text
    assert "Sup3rS3cret" not in exq.redact(text)          # default unchanged: masked


def _resp(body):
    return {"status": 200, "ctype": "text/plain", "data": body.encode(), "body": body, "headers": {}}


def test_evidence_masks_by_default_and_not_when_disabled():
    body = "DB_USER=app\nDB_PASSWORD=leaky-value-42\n"
    assert "leaky-value-42" not in exq.evidence("https://x.test/.env", _resp(body))["snippet"]
    assert "leaky-value-42" in exq.evidence("https://x.test/.env", _resp(body), mask=False)["snippet"]


def test_client_code_secret_shown_in_full_when_masking_disabled(monkeypatch):
    monkeypatch.setattr(exq, "fetch", lambda *a, **k: None)
    html = f'<html><script>var awsKey = "{AWS}";</script></html>'
    masked, _e, _n = exq.scan_client_code("https://app.test", html)
    plain, _e, _n = exq.scan_client_code("https://app.test", html, mask=False)

    def snippets(fs):
        return " ".join(e["snippet"] for f in fs for e in f["evidence"])
    assert AWS not in snippets(masked)
    assert AWS in snippets(plain)


def test_check_hosts_passes_mask_to_check(monkeypatch):
    seen = []
    monkeypatch.setattr(exq, "check", lambda urls, prods, pub, diag, mask=True: seen.append(mask) or [])
    hosts = {"10.0.0.1": {"ip": "10.0.0.1", "ports": []}}
    endpoints = lambda h: [(80, ["http://10.0.0.1"])]   # noqa: E731
    exq.check_hosts(hosts, {}, endpoints, lambda ip: False)
    exq.check_hosts(hosts, {}, endpoints, lambda ip: False, mask=False)
    assert seen == [True, False]


META = {"date": "2026-12-18 10:00", "targets": ["10.0.0.1"], "name": "test"}


def test_report_warns_only_when_masking_disabled():
    assert "Raport bez maskowania haseł" not in rep.build_html([], {}, META)
    assert "Raport bez maskowania haseł" not in rep.build_html([], {}, dict(META, redact=True))
    assert "Raport bez maskowania haseł" in rep.build_html([], {}, dict(META, redact=False))


def test_report_warning_is_translated(monkeypatch):
    import netaudit_i18n as i18n
    monkeypatch.setattr(i18n, "_lang", "en")
    doc = rep.T_html(rep.build_html([], {}, dict(META, redact=False)))
    assert "Report without password masking." in doc
    assert "plain text" in doc


def test_report_meta_carries_redact_flag():
    import netaudit_core as core
    scan = {"date": "d", "targets": []}
    assert core.report_meta(scan)["redact"] is True
    assert core.report_meta(dict(scan, params={"redact": False}))["redact"] is False


def test_server_defaults_to_masking_and_summary_warns_when_off():
    import netaudit_server as srv
    params, _warn = srv.check_params({"targets": ["10.0.0.1"]})
    assert params["redact"] is True
    scan = {"targets": ["10.0.0.1"], "date": "d", "duration": 1, "hosts": {}, "findings": [],
            "params": {"redact": False}}
    ch = {"first": True}
    assert "bez maskowania haseł" in srv.summary_text(scan, ch, [])
    assert "bez maskowania haseł" not in srv.summary_text(dict(scan, params={}), ch, [])
