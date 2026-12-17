"""Secrets hardcoded in code sent to the browser (HTML/JS) – detection, masking, no false alarms."""
import pytest

import netaudit_exposure as exq

BASE = "https://app.example.test"
AWS = "AKIAIOSFODNN7EXAMPLE"
NAMED = "k9Xq2Lm8Pz4Rt7Vw1Yb3"
QUERY = "cch_4f8a9b2c7d1e6f30a5b4"


@pytest.fixture
def no_network(monkeypatch):
    """scan_client_code fetches the page's own JS files – serve them from a dict instead of the network."""
    files = {}

    def fake_fetch(url, *a, **kw):
        body = files.get(url)
        return {"status": 200, "body": body} if body is not None else None

    monkeypatch.setattr(exq, "fetch", fake_fetch)
    return files


def _titles(findings):
    return [f["title"] for f in findings if f["title"] != "__jslib__"]


def test_known_key_formats_in_linked_js_are_found_and_masked(no_network):
    no_network[BASE + "/js/app.js"] = f'const cfg = {{ awsKey: "{AWS}" }};'
    html = '<html><script src="/js/app.js"></script></html>'
    findings, _eps, n_req = exq.scan_client_code(BASE, html)
    assert n_req == 1
    [f] = [f for f in findings if f["title"] == "Klucz lub token dostępowy w kodzie strony"]
    assert f["sev"] == "WYSOKIE"
    assert "/js/app.js" in f["detail"]
    snippet = f["evidence"][0]["snippet"]
    assert AWS not in snippet and AWS[:4] in snippet      # masked, but recognisable


def test_named_assignment_and_key_in_request_url(no_network):
    html = (f'<script>var api_key = "{NAMED}";'
            f'fetch("/api.php?action=load&key={QUERY}");</script>')
    findings, endpoints, _ = exq.scan_client_code(BASE, html)
    [f] = [f for f in findings if f["sev"] == "WYSOKIE"]
    all_snippets = " ".join(e["snippet"] for e in f["evidence"])
    assert NAMED not in all_snippets and QUERY not in all_snippets
    assert len(f["evidence"]) == 2
    assert endpoints == {"/api.php": {"load"}}


def test_private_key_is_critical(no_network):
    html = "<script>const k = `-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8w\n-----END PRIVATE KEY-----`;</script>"
    findings, _, _ = exq.scan_client_code(BASE, html)
    [f] = [f for f in findings if f["sev"] == "KRYTYCZNE"]
    assert f["title"] == "Klucz prywatny w kodzie strony"
    assert "MIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8w" not in f["evidence"][0]["snippet"]


def test_endpoints_are_listed_as_info_only(no_network):
    html = '<form action="/ajax.php?action=save_ticket"></form><a href="tickets.php?id=1&action=view">x</a>'
    findings, endpoints, _ = exq.scan_client_code(BASE, html)
    assert endpoints == {"/ajax.php": {"save_ticket"}, "/tickets.php": {"view"}}
    [f] = [f for f in findings if f["title"].startswith("Endpointy backendu")]
    assert f["sev"] == "INFO"


@pytest.mark.parametrize("value", [
    "your_api_key", "changeme", "YOUR_API_KEY_HERE", "{{ api_key }}", "${API_KEY}",
    "xxxxxxxxxxxxxxxx", "placeholder-value", "abcdefghijklmnop",
])
def test_placeholders_are_not_reported(no_network, value):
    html = f'<script>var apiKey = "{value}"; var u = "/x?token={value}";</script>'
    findings, _, _ = exq.scan_client_code(BASE, html)
    assert _titles(findings) == []


def test_third_party_scripts_are_not_fetched(no_network):
    html = ('<script src="https://cdn.example.org/lib.js"></script>'
            '<script src="/local.js"></script><script src="/local.js"></script>')
    assert exq._script_srcs(html, BASE) == [BASE + "/local.js"]


def test_same_secret_reported_once(no_network):
    no_network[BASE + "/a.js"] = f'x="{AWS}"'
    html = f'<script src="/a.js"></script><script>y="{AWS}"</script>'
    findings, _, _ = exq.scan_client_code(BASE, html)
    [f] = [f for f in findings if f["sev"] == "WYSOKIE"]
    assert len(f["evidence"]) == 1


def test_mask_secret():
    assert exq._mask_secret("abcdefgh12345") == "abcd…••••••"
    assert exq._mask_secret("short") == "••••••"
