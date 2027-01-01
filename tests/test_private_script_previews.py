import netaudit_exposure as exq


def test_client_code_keeps_no_secret_context():
    example = "Ab7cDe9fGh2iJk4l" * 5
    body = '/* neighboring data */ api_key = "' + example + '";'
    findings, _, _ = exq.scan_client_code("https://example.com", body)
    assert findings and example[:8] not in str(findings)
    assert "neighboring data" not in str(findings)
    plain, _, _ = exq.scan_client_code("https://example.com", body, mask=False)
    assert example[:8] in str(plain)


def test_script_url_does_not_keep_query(monkeypatch):
    example = "Ab7cDe9fGh2iJk4l" * 3
    monkeypatch.setattr(exq, "fetch", lambda url: {"body": 'api_key = "' + example + '"'})
    findings, _, _ = exq.scan_client_code("https://example.com", '<script src="/app.js?item=example-detail"></script>')
    assert "/app.js" in str(findings)
    assert "example-detail" not in str(findings)
