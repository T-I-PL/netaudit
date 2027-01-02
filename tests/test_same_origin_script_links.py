import netaudit_exposure as ex

BASE = "https://example.com"


def test_only_same_origin_scripts_are_considered(monkeypatch):
    seen = []
    monkeypatch.setattr(ex, "fetch", lambda url: seen.append(url))
    refs = ["//cdn.example.com/a.js", "http://example.com/a.js", "https://example.com:8443/a.js",
            "file:///example.js", "https://[", "/a.js", "/a.js#part", "https://example.com:443/a.js"]
    page = "".join(f'<script src="{s}"></script>' for s in refs)
    ex.scan_client_code(BASE, page)
    assert seen == [BASE + "/a.js"]


def test_script_limit_counts_distinct_links():
    page = "".join(f'<script src="/{s}.js"></script>' for s in ("a", "a", "b", "c"))
    assert ex._script_srcs(page, BASE, 0) == []
    assert ex._script_srcs(page, BASE, 2) == [BASE + "/a.js", BASE + "/b.js"]
