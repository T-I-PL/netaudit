import netaudit_exposure as ex


def test_unique_directories_keep_input_order(monkeypatch):
    monkeypatch.setattr(ex, "MAX_DIRS", 2)
    page = '<a href="/one/a">x</a><a href="/one/two/b">y</a><a href="/three/c">z</a>'
    assert ex._dirs_from_page(page, "https://example.com") == ["one", "one/two"]


def test_stop_at_default_directory_budget():
    page = "".join(f'<a href="/{i}/b"></a>' for i in range(50))
    assert ex._dirs_from_page(page, "https://example.com") == [str(i) for i in range(ex.MAX_DIRS)]
