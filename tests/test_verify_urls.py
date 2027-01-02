"""Suggested commands must preserve the URL as one string. Nothing is executed."""
import re
import shlex

import netaudit_exposure as exposure


def test_listing_url_round_trips_as_one_argument(monkeypatch):
    base = "https://example.com"
    path = "/O'Brien annual report.sql"
    listing = {"body": "<title>Index of /</title>"}
    file = {"body": "sample", "status": 200, "ctype": "text/plain", "data": b"sample"}
    monkeypatch.setattr(exposure, "fetch", lambda *_: listing)
    monkeypatch.setattr(exposure, "walk_listing", lambda *_: ([path], [], False))
    monkeypatch.setattr(exposure, "raw", lambda url, **kw: file if url == base + path else None)
    findings = exposure.check(base)
    command, = [c for f in findings for c in f["verify"] if "annual report.sql" in c]
    assert shlex.split(command)[4:6] == [base + path, "|"]


def test_script_url_round_trips_as_one_argument(monkeypatch):
    base = "https://example.com"
    url = base + "/O'Brien.js"
    monkeypatch.setattr(exposure, "_script_srcs", lambda *_: [url])
    monkeypatch.setattr(exposure, "SECRET_KNOWN", [("przykład", re.compile("(example)"), "WYSOKIE")])
    monkeypatch.setattr(exposure, "fetch", lambda *_: {"body": "example"})
    findings, _, _ = exposure.scan_client_code(base, "")
    command, = [c for f in findings for c in f["verify"]]
    assert shlex.split(command)[2:4] == [url, "|"]
