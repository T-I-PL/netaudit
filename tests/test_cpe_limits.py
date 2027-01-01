"""CPE data stays bounded at import and when using a previous database."""
import sqlite3

import pytest

import netaudit_cvedb as cdb


FIELDS = ["versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding"]


def entry(vendor="example", product="demo", version="1.0", update="*", **extra):
    return {"criteria": f"cpe:2.3:a:{vendor}:{product}:{version}:{update}:*:*:*:*:*:*",
            "vulnerable": True, **extra}


def imported(*matches):
    conf = {"nodes": [{"cpeMatch": list(matches)}]}
    with sqlite3.connect(":memory:") as con:
        con.executescript(cdb.SCHEMA)
        cdb._import_cve(con, {"cve": {"id": "CVE-2000-0001", "configurations": [conf]}})
        return con.execute("SELECT vendor,product,version,upd,vsi,vee FROM cpe_match").fetchall()


@pytest.mark.parametrize("bad", [
    entry(vendor="v" * 257), entry(product="p" * 257), entry(version="1" * 129),
    entry(update="u" * 129), entry(product=""), entry(version="\ud800"),
    dict(entry(), criteria=[]), dict(entry(), criteria=42), None,
    *[entry(**{key: value}) for key in FIELDS for value in ("1" * 129, 2, ["1"])],
])
def test_bad_entry_does_not_replace_valid_sibling(bad):
    good = entry(product="valid", version="*", versionStartIncluding="1", versionEndExcluding="2")
    assert imported(bad, good) == [("example", "valid", "*", "*", "1", "2")]


def test_criteria_limit_precedes_split(monkeypatch):
    monkeypatch.setattr(cdb, "_split_cpe23", lambda value: pytest.fail("unexpected split"))
    assert imported(dict(entry(), criteria="a" * 4097)) == []


@pytest.mark.parametrize("index", range(6))
@pytest.mark.parametrize("bad", ["1" * 129, 1, b"1"])
def test_invalid_stored_fields_are_ignored_before_comparison(index, bad, monkeypatch):
    row = ["1.0", "*", None, None, None, None]
    row[index] = bad
    monkeypatch.setattr(cdb, "_tok", lambda value: pytest.fail("unexpected tokenization"))
    assert not cdb.version_matches("1.0", *row)


def test_tokenizer_is_bounded_and_normal_ranges_still_work():
    assert len(cdb._tok("a1" * 300)) <= 256
    assert cdb._tok(1) == []
    assert cdb.version_matches("1.2", "*", "*", "1", None, None, "2")
    assert cdb.version_matches("1.0rc1", "1.0", "rc1", None, None, None, None)
    assert not cdb.version_matches("2", "*", "*", "1", None, None, "2")
