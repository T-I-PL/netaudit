from types import SimpleNamespace

import pytest

import netaudit_fingerprint as fp


@pytest.mark.parametrize("label, encoding", [
    ("utf-8", "utf-8"), ("idna", "utf-8"), ("not-a-charset", "utf-8"),
    ("base64", "utf-8"), ('"Windows-1250"', "cp1250"),
])
def test_page_decoding(monkeypatch, label, encoding):
    url = "https://example.com/"
    data = "Zażółć".encode(encoding)
    reply = SimpleNamespace(status=200, headers={"Content-Type": f"text/html; charset={label}"},
                            read=lambda n: data[:n], geturl=lambda: url)
    monkeypatch.setattr(fp._OPENER, "open", lambda *a, **k: reply)
    result = fp.fetch(url)
    assert result["body"] == "Zażółć"
    assert result["status"] == 200 and result["url"] == url
