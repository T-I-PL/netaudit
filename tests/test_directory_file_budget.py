import netaudit_exposure as ex


def test_file_budget_is_shared_across_directories(monkeypatch):
    def listing(url, **kwargs):
        body = '<title>Index of /</title><a href="sub/">more</a>'
        body += "".join(f'<a href="{i}.txt">x</a>' * 2 for i in range(3))
        return {"status": 200, "body": body}

    monkeypatch.setattr(ex, "raw", listing)
    monkeypatch.setattr(ex, "WALK_MAX_FILES", 5)
    files, dirs, truncated = ex.walk_listing("https://example.com", ["/"])
    assert files == ["/0.txt", "/1.txt", "/2.txt", "/sub/0.txt", "/sub/1.txt"]
    assert truncated and dirs == ["/", "/sub/"]


def test_long_paths_are_skipped(monkeypatch):
    body = '<title>Index of /</title><a href="long.txt">one</a><a href="a">two</a>'
    monkeypatch.setattr(ex, "raw", lambda *a, **k: {"status": 200, "body": body})
    monkeypatch.setattr(ex, "WALK_MAX_PATH", 4)
    assert ex.walk_listing("https://example.com", ["/"]) == (["/a"], ["/"], True)
