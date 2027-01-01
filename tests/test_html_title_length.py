from types import SimpleNamespace

import pytest

import netaudit_fingerprint as fp


@pytest.mark.parametrize("body, expected", [
    ("<TITLE lang='pl'>  Dwa\n słowa </TITLE>", "Dwa słowa"),
    ("<title>" + "x" * 4096 + "</title>", "x" * 4096),
    ("<title>" + "x" * 4097 + "</title>", ""),
    ("<title>" * 25, ""), ("<titlecase>abc</title>", ""),
])
def test_page_title(monkeypatch, body, expected):
    url = "https://example.com/"
    reply = SimpleNamespace(status=200, headers={}, read=lambda n: body.encode()[:n], geturl=lambda: url)
    monkeypatch.setattr(fp._OPENER, "open", lambda *a, **k: reply)
    result = fp.fetch(url)
    assert result["title"] == expected
    assert result["body"] == body
