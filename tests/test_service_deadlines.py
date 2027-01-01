"""Total request budgets and explicit cancellation, exercised on loopback."""
import sqlite3
import time

import pytest

import netaudit_cvedb as db
import netaudit_fingerprint as fp


@pytest.mark.parametrize("slow_service", ["http", "https"], indirect=True)
@pytest.mark.parametrize("phase", ["headers", "body"])
def test_optional_lookup_has_one_budget_for_headers_and_body(slow_service, monkeypatch, phase):
    url, started = slow_service
    monkeypatch.setattr(fp, "INTERNETDB", f"{url}/{phase}/")
    before = time.monotonic()
    assert "_error" in fp.shodan_lookup("192.0.2.1", timeout=.25)
    assert started.is_set() and time.monotonic() - before < 1.5


@pytest.mark.parametrize("slow_service", ["http", "https"], indirect=True)
def test_complete_responses_still_work(slow_service, monkeypatch, tmp_path):
    url, _ = slow_service
    monkeypatch.setattr(fp, "INTERNETDB", url + "/ok/")
    assert fp.shodan_lookup("192.0.2.1") == {}
    dest = tmp_path / "feed"
    db._download(url + "/ok", dest, lambda *a: None, "test", lambda: False)
    assert dest.read_bytes() == b"{}"


@pytest.mark.parametrize("source", ["feed", "eol", "lookup"])
def test_cancellation_interrupts_response_reads(slow_service, tmp_path, monkeypatch, source):
    url, started = slow_service
    before = time.monotonic()

    def cancelled():
        return started.is_set() and time.monotonic() - before > .2

    if source == "feed":
        with pytest.raises(db.Cancelled):
            db._download(url, tmp_path / "feed", lambda *a: None, "test", cancelled)
    elif source == "eol":
        monkeypatch.setattr(db, "EOL_BASE", url)
        monkeypatch.setattr(db, "EOL_SLUGS", ["test"])
        with sqlite3.connect(":memory:") as con, pytest.raises(db.Cancelled):
            db._import_eol(con, tmp_path, lambda *a: None, cancelled, lambda *a: None)
    else:
        monkeypatch.setattr(fp, "INTERNETDB", url + "/")
        assert "_error" in fp.shodan_lookup("192.0.2.1", cancelled=cancelled)
    assert started.is_set() and time.monotonic() - before < 1.5


def test_already_cancelled_feed_does_not_open_connection(tmp_path, slow_service):
    url, started = slow_service
    with pytest.raises(db.Cancelled):
        db._download(url, tmp_path / "feed", lambda *a: None, "test", lambda: True)
    assert not started.is_set() and not (tmp_path / "feed").exists()
