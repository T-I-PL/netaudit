import pytest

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


@pytest.mark.parametrize("src, path", [
    (" /a.js\n", "/a.js"), ("/my file.js", "/my%20file.js"), ("/ż.js", "/%C5%BC.js"), ("/a%20b.js", "/a%20b.js"),
    ("/a.js?x=1&amp;y=2", "/a.js?x=1&y=2"),
])
def test_script_links_are_read_like_in_a_browser(src, path):
    assert ex._script_srcs(f'<script src="{src}"></script>', BASE) == [BASE + path]


@pytest.mark.parametrize("src", ["https:&#47;&#47;cdn.example.com/a.js", "&#102;ile:///example.js", "//exa mple.com/a.js",
                                 "https://example.com&#64;cdn.example.com/a.js", "/&#92;cdn.example.com/a.js"])
def test_encoded_links_to_other_origins_are_skipped(src):
    assert ex._script_srcs(f'<script src="{src}"></script>', BASE) == []
