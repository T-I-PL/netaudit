"""Feed sizes are checked independently of HTTP headers and gzip ratios."""
import gzip
import io
import json
import sqlite3

import pytest

import netaudit_cvedb as db


class Response(io.BytesIO):
    def __init__(self, data, size=None):
        super().__init__(data)
        self.headers = {} if size is None else {"Content-Length": str(size)}
        self.requested = []

    def read(self, n=-1):
        assert n > 0
        self.requested.append(n)
        return super().read(n)


@pytest.mark.parametrize("size", [None, 0, 1, 200])
def test_download_enforces_actual_bytes(tmp_path, monkeypatch, size):
    response = Response(b"a" * 200, size)
    monkeypatch.setattr(db.urllib.request, "urlopen", lambda *a, **k: response)
    monkeypatch.setattr(db, "MAX_DOWNLOAD", 100)
    dest = tmp_path / "feed"
    with pytest.raises(ValueError, match="limit"):
        db._download("https://example.com/data", dest, lambda *a: None, "test", lambda: False)
    assert not dest.exists() or dest.stat().st_size <= 100
    assert response.requested == ([] if size == 200 else [101])


def test_small_feed_and_bounds(tmp_path, monkeypatch):
    path = tmp_path / "feed.gz"
    data = {"vulnerabilities": [{"cve": {"id": "test", "description": "ą" * 20}}]}
    raw = json.dumps(data, ensure_ascii=False).encode()
    path.write_bytes(gzip.compress(raw))
    monkeypatch.setattr(db, "MIB", 7)
    assert list(db.iter_feed(path)) == data["vulnerabilities"]
    monkeypatch.setattr(db, "MAX_NVD", len(raw) - 1)
    with pytest.raises(ValueError, match="limit"):
        list(db.iter_feed(path))


@pytest.mark.parametrize("value", ['{"padding":"' + "a" * 100, '{"vulnerabilities":[{"data":"' + "b" * 100])
def test_unterminated_header_or_entry_cannot_grow(tmp_path, monkeypatch, value):
    path = tmp_path / "feed.gz"
    path.write_bytes(gzip.compress(value.encode()))
    monkeypatch.setattr(db, "MAX_HEADER", 32)
    monkeypatch.setattr(db, "MAX_ENTRY", 32)
    with pytest.raises(ValueError, match="limit"):
        list(db.iter_feed(path))


def test_optional_feed_size_failure_preserves_previous_data(tmp_path, monkeypatch):
    con = sqlite3.connect(":memory:")
    con.executescript(db.SCHEMA)
    con.executescript("""
    INSERT INTO epss VALUES ('old',0,0);
    INSERT INTO kev VALUES ('old','','','');
    INSERT INTO eol VALUES ('example','old','','');
    """)
    epss = b"cve,epss,percentile\n" + b"test,0,0\n" * 50
    responses = iter([gzip.compress(epss), b" " * 128 + b'{"vulnerabilities":[]}', b" " * 128 + b"[]"])
    monkeypatch.setattr(db.urllib.request, "urlopen", lambda *a, **kw: Response(next(responses)))
    monkeypatch.setattr(db, "EPSS_URLS", ["https://example.com/epss"])
    monkeypatch.setattr(db, "EOL_SLUGS", ["example"])
    for key in ["MAX_EPSS", "MAX_KEV", "MAX_EOL"]:
        monkeypatch.setattr(db, key, 64)
    for importer in [db._import_epss, db._import_kev, db._import_eol]:
        importer(con, tmp_path, lambda *a: None, lambda: False, lambda s: None)
    for query in ["SELECT cve FROM epss", "SELECT cve FROM kev", "SELECT cycle FROM eol"]:
        assert con.execute(query).fetchall() == [("old",)]
    con.close()


@pytest.fixture
def database(tmp_path, monkeypatch):
    folder = tmp_path / "netaudit"
    path = folder / "cve.sqlite"
    year = db.dt.datetime.now(db.dt.timezone.utc).year
    monkeypatch.setattr(db, "DATA_DIR", str(folder))
    monkeypatch.setattr(db, "DB_PATH", str(path))
    monkeypatch.setattr(db, "FIRST_YEAR", year)
    monkeypatch.setattr(db, "EPSS_URLS", ["https://example.com/epss"])
    monkeypatch.setattr(db, "KEV_URLS", ["https://example.com/kev"])
    monkeypatch.setattr(db, "EOL_SLUGS", ["example"])
    monkeypatch.setattr(db, "EOL_BASE", "https://example.com/eol")
    monkeypatch.setattr(db, "FEED_BASE", "https://example.com/nvd")
    feeds = {
        f"nvdcve-2.0-{year}.json.gz": gzip.compress(b'{"vulnerabilities":[{"cve":{"id":"first"}}]}'),
        "nvdcve-2.0-modified.json.gz": gzip.compress(b'{"vulnerabilities":[{"cve":{"id":"second"}}]}'),
        "epss": gzip.compress(b"# example\ncve,epss,percentile\nfirst,0.2,0.5\n"),
        "kev": b'{"vulnerabilities":[{"cveID":"first"}]}',
        "example.json": b'[{"cycle":"1.0", "eol":true}]',
    }

    def get(req, **kw):
        assert req.full_url.startswith("https://example.com/")
        return Response(feeds[req.full_url.rsplit("/", 1)[1]])

    monkeypatch.setattr(db.urllib.request, "urlopen", get)
    return path, feeds


def test_full_then_incremental_update(database):
    import stat
    from contextlib import closing

    path, feeds = database
    info = db.update()
    assert info["cves"] == 2 and info["kev"] == 1 and info["schema_ok"]
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    feeds["nvdcve-2.0-modified.json.gz"] = gzip.compress(b'{"vulnerabilities":[{"cve":{"id":"third"}}]}')
    feeds["epss"] = gzip.compress(b"cve,epss,percentile\nsecond,0.1,0.2\nbad,no,no\n")
    assert db.update()["cves"] == 3
    with closing(sqlite3.connect(path)) as con:
        assert con.execute("SELECT cve FROM epss").fetchall() == [("first",)]
        assert con.execute("SELECT cycle FROM eol").fetchall() == [("1.0",)]
    assert list(path.parent.iterdir()) == [path]


@pytest.mark.parametrize("full", [True, False])
def test_bad_update_preserves_database_and_discards_partial_rows(database, monkeypatch, full):
    path, feeds = database
    db.update(full=True)
    monkeypatch.setattr(db, "MIB", 16)
    monkeypatch.setattr(db, "MAX_NVD", 128)
    feeds["nvdcve-2.0-modified.json.gz"] = gzip.compress(
        b'{"vulnerabilities":[{"cve":{"id":"third"}}]}' + b" " * 200)
    with pytest.raises(ValueError, match="limit"):
        db.update(full=full)
    assert db.info()["cves"] == 2
    assert list(path.parent.iterdir()) == [path]


def test_database_update_rejects_symlink(database):
    path, feeds = database
    path.parent.mkdir()
    original = path.parent.parent / "other"
    original.write_text("unchanged")
    path.symlink_to(original)
    with pytest.raises(OSError):
        db.update(full=False)
    assert original.read_text() == "unchanged"
