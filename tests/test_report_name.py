"""HTML report file names end with the language of the report."""
import os
import re

import pytest

import netaudit_i18n as i18n
import netaudit_server as srv

SCAN = {"id": "1", "name": "Office", "targets": ["192.0.2.10"], "target_key": "192.0.2.10", "date": "2026-01-02 03:00",
        "started": "2026-01-02T03:00:00", "duration": 5, "hosts": [], "findings": [], "params": {}}


@pytest.fixture(autouse=True)
def language():
    before = i18n.lang()
    yield
    i18n.set_lang(before)


@pytest.mark.parametrize("code", ["pl", "en"])
def test_name_ends_with_language(code):
    i18n.set_lang(code)
    assert i18n.html_name("Office_2026-01-02_0300") == f"Office_2026-01-02_0300_{code}.html"


@pytest.mark.parametrize("langs", [["pl"], ["en"], ["pl", "en"]])
def test_server_reports(tmp_path, monkeypatch, langs):
    monkeypatch.setitem(srv.CFG, "langs", langs)
    i18n.set_lang(langs[0])
    _base, paths, _ch, summary = srv.write_reports(SCAN, [SCAN], dest=str(tmp_path / "out"))
    assert [os.path.basename(p) for p in paths] == [f"Office_2026-01-02_0300_{lg}.html" for lg in langs]
    for lg, path in zip(langs, paths):
        with open(path, encoding="utf-8") as fh:
            assert re.search(rf"<html[^>]* lang=['\"]?{lg}\b", fh.read())
    with open(summary, encoding="utf-8") as fh:
        assert paths[0] in fh.read()
