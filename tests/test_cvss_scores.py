"""Unrated records remain usable when a data source omits a valid score."""
import sqlite3

import pytest

import netaudit as na
import netaudit_cvedb as cdb


@pytest.mark.parametrize("value", [True, False, "7.0", "pending", {}, [], None, -1, 10.1, 10**400,
                                   float("nan"), float("inf"), float("-inf")])
def test_import_stores_unknown_score_without_losing_record(value):
    with sqlite3.connect(":memory:") as con:
        con.executescript(cdb.SCHEMA)
        metrics = {"cvssMetricV31": [{"cvssData": {"baseScore": value, "version": "3.1"}}]}
        cdb._import_cve(con, {"cve": {"id": "CVE-2000-0001", "metrics": metrics}})
        assert con.execute("SELECT score, cvss_ver FROM cve").fetchone() == (None, "3.1")


@pytest.mark.parametrize("value", [0, 0.1, 9.9, 10])
def test_valid_scores_unchanged(value):
    data = {"baseScore": value, "version": "4.0"}
    assert cdb._cvss({"cvssMetricV40": [{"cvssData": data}]}) == (value, "4.0")


@pytest.mark.parametrize("metrics", [1, {"cvssMetricV31": ["unknown"]},
                                     {"cvssMetricV31": [{"cvssData": None}]}])
def test_incomplete_metric(metrics):
    assert cdb._cvss(metrics) == (None, None)


def test_old_database_values_are_filtered_on_read(tmp_path):
    path = tmp_path / "db"
    with sqlite3.connect(path) as con:
        con.executescript(cdb.SCHEMA + cdb.INDEXES)
        con.execute("INSERT INTO cve(id,score) VALUES ('CVE-2000-0001', 'pending')")
        con.execute("INSERT INTO cpe_match(cve,vendor,product,version) VALUES ('CVE-2000-0001','example','demo','1.0')")
        con.execute("INSERT INTO kev(cve,added) VALUES ('CVE-2000-0001','2025-01-01')")
    db = cdb.CveDB(path)
    try:
        [match] = db.lookup_product("demo", "1.0")
        [known] = db.kev_for_product(products=["demo"])
        assert match["score"] is known["score"] is None
    finally:
        db.con.close()


@pytest.mark.parametrize("render", [na.add_local_cve_findings, na.jslib_findings])
def test_invalid_scores_cannot_interrupt_ranking(render):
    hits = [{"id": "CVE-2000-0001", "kev": True, "score": "pending", "ransomware": False},
            {"id": "CVE-2000-0002", "kev": False, "score": 7.5},
            {"id": "CVE-2000-0003", "kev": False, "score": "pending"}]
    saved = []
    render(lambda *args, cves: saved.extend(cves), "443/tcp", "demo", hits, 7)
    assert [row["score"] for row in saved] == [None, 7.5]
    assert [row["score"] for row in cdb.cve_rows(hits)] == [None, 7.5, None]
    assert hits[0]["score"] == "pending"


@pytest.mark.parametrize("render", [na.add_local_cve_findings, na.jslib_findings])
@pytest.mark.parametrize("value,display", [(0, "0"), ("pending", "?")])
def test_zero_is_distinct_from_unknown(render, value, display):
    lines = []
    render(lambda *args, **kw: lines.append(args[-1]), "443/tcp", "demo",
           [{"id": "CVE-2000-0001", "kev": False, "score": value}], 0)
    assert f"max CVSS {display}" in lines[0]
    assert f"(CVSS {display})" in lines[0]
