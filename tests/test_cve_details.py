"""Lista CVE przy znaleziskach: opis, produkt, CVSS, link do NVD (raport) – także bez lokalnej bazy."""
import sqlite3

import netaudit_cvedb as cdb
import netaudit_fingerprint as fp
import netaudit_report as rep

HOST = {"ip": "203.0.113.5", "hostname": "", "ports": []}


def make_db(tmp_path):
    path = tmp_path / "cve.sqlite"
    con = sqlite3.connect(path)
    con.executescript(cdb.SCHEMA + cdb.INDEXES)
    con.executemany("INSERT INTO cve VALUES (?,?,?,?,?)", [
        ("CVE-2011-1176", 4.3, "2.0", "2011-03-29", "Apache HTTP Server mpm-itk privilege issue."),
        ("CVE-2012-4001", 9.8, "3.1", "2012-09-01", "Remote code execution in Example Server."),
    ])
    con.executemany("INSERT INTO cpe_match VALUES (?,?,?,?,?,?,?,?,?)", [
        ("CVE-2011-1176", "apache", "http_server", "2.2.17", "*", None, None, None, None),
        ("CVE-2012-4001", "example", "example_server", "*", "*", None, None, None, None),
    ])
    con.execute("INSERT INTO kev VALUES ('CVE-2011-1176', '2022-01-01', 'Known', 'x')")
    con.commit()
    con.close()
    return cdb.CveDB(str(path))


def test_shodan_cves_described_from_local_db(tmp_path):
    db = make_db(tmp_path)
    data = {"ports": [80], "cpes": [], "tags": [], "vulns": ["CVE-2012-4001", "CVE-2011-1176", "CVE-2099-0001"]}
    out = fp.shodan_findings(HOST, data, db)
    f = next(x for x in out if x["title"] == "Shodan przypisuje temu adresowi podatności")
    ids = [c["id"] for c in f["cves"]]
    assert ids == ["CVE-2011-1176", "CVE-2012-4001", "CVE-2099-0001"]   # KEV, potem CVSS, potem nieznane
    first = f["cves"][0]
    assert first["product"] == "apache http server"
    assert first["kev"] and first["ransomware"]
    assert "mpm-itk" in first["summary"]
    assert f["cves"][1]["product"] == "example server"
    assert f["cves"][2]["summary"] == "" and f["cves"][2]["score"] is None
    kev = next(x for x in out if "CISA KEV" in x["title"])
    assert [c["id"] for c in kev["cves"]] == ["CVE-2011-1176"]


def test_shodan_cves_without_db_keep_ids():
    data = {"ports": [], "cpes": [], "tags": [], "vulns": ["CVE-2012-4001", "CVE-2011-1176"]}
    out = fp.shodan_findings(HOST, data, None)
    f = next(x for x in out if x.get("cves"))
    assert {c["id"] for c in f["cves"]} == {"CVE-2012-4001", "CVE-2011-1176"}


def test_cve_rows_fills_from_db_and_sorts(tmp_path):
    db = make_db(tmp_path)
    rows = cdb.cve_rows([{"id": "CVE-2012-4001", "score": 9.8}, {"id": "CVE-2011-1176", "score": 4.3}], db)
    assert [r["id"] for r in rows] == ["CVE-2011-1176", "CVE-2012-4001"]
    assert rows[1]["summary"].startswith("Remote code execution")


def test_report_has_cve_table_with_links():
    f = {"ip": "203.0.113.5", "hostname": "", "port": "-", "sev": "KRYTYCZNE",
         "title": "Shodan przypisuje temu adresowi podatności", "detail": "2 CVE",
         "cves": [{"id": "CVE-2012-4001", "score": 9.8, "product": "example server",
                   "summary": "Remote <code> execution", "kev": False, "ransomware": False, "epss": 0.42},
                  {"id": "CVE-2099-0001", "score": None, "product": "", "summary": "", "kev": False,
                   "ransomware": False, "epss": None}]}
    doc = rep.build_html([f], {"203.0.113.5": {"ip": "203.0.113.5", "hostname": "", "ports": []}},
                         {"targets": ["203.0.113.5"]})
    assert "Lista CVE – czego dotyczą (2)" in doc
    assert "https://nvd.nist.gov/vuln/detail/CVE-2012-4001" in doc
    assert "Remote &lt;code&gt; execution" in doc
    assert "EPSS 42%" in doc
    assert "brak opisu w lokalnej bazie CVE" in doc


def test_report_without_cves_unchanged():
    f = {"ip": "10.0.0.1", "hostname": "", "port": "22/tcp", "sev": "NISKIE", "title": "x", "detail": "y"}
    doc = rep.build_html([f], {"10.0.0.1": {"ip": "10.0.0.1", "hostname": "", "ports": []}}, {"targets": []})
    assert "<details class='ev cves'>" not in doc
