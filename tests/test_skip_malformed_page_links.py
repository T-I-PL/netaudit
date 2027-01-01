import netaudit_exposure as ex

BASE = "https://example.com"


def test_skip_one_incomplete_link():
    refs = ["/one/a", "https://[", "/two/b"]
    page = "".join(f'<a href="{ref}">x</a>' for ref in refs)
    assert ex._dirs_from_page(page, BASE) == ["one", "two"]
    scripts = "".join(f'<script src="{ref}"></script>' for ref in refs)
    assert ex._script_srcs(scripts, BASE) == [BASE + "/one/a", BASE + "/two/b"]


def test_incomplete_listing_link(monkeypatch):
    body = '<title>Index of /</title><a href="https://[">x</a><a href="a.txt">y</a>'
    monkeypatch.setattr(ex, "raw", lambda *a, **k: {"status": 200, "body": body})
    assert ex.walk_listing(BASE, ["/"]) == (["/a.txt"], ["/"], False)
