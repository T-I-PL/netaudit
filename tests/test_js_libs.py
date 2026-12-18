"""Outdated JavaScript library detection (0.19) and the severity of the resulting finding."""
import pytest

import netaudit
import netaudit_exposure as exq


def _found(sources):
    return {(d["name"], d["version"]) for d in exq.detect_js_libs(sources)}


@pytest.mark.parametrize("src, expected", [
    ("/js/jquery-1.12.4.min.js", ("jQuery", "1.12.4")),
    ("/assets/jquery-3.5.1.slim.min.js", ("jQuery", "3.5.1")),
    ("/js/jquery-ui-1.12.1.custom.min.js", ("jQuery UI", "1.12.1")),
    ("/css/bootstrap-3.3.7.min.css", ("Bootstrap", "3.3.7")),
    ("/js/angular-1.5.8.min.js", ("AngularJS", "1.5.8")),
    ("/js/vue-2.6.10.min.js", ("Vue.js", "2.6.10")),
    ("/js/lodash-4.17.15.min.js", ("Lodash", "4.17.15")),
    ("/js/moment-2.29.1.min.js", ("Moment.js", "2.29.1")),
    ("/js/handlebars-4.0.11.min.js", ("Handlebars", "4.0.11")),
    ("/js/purify-2.0.7.min.js", ("DOMPurify", "2.0.7")),
    ("/js/axios-0.21.0.min.js", ("Axios", "0.21.0")),
    ("/js/underscore-1.12.0.min.js", ("Underscore.js", "1.12.0")),
    ("https://code.jquery.com/jquery-2.2.4.min.js", ("jQuery", "2.2.4")),   # CDN – version from the URL
])
def test_version_from_file_name(src, expected):
    assert _found([(src, "")]) == {expected}


@pytest.mark.parametrize("body, expected", [
    ("/*! jQuery v1.11.3 | (c) 2005, 2015 jQuery Foundation */", ("jQuery", "1.11.3")),
    ("/*! jQuery UI - v1.11.4 - 2015-03-11 */", ("jQuery UI", "1.11.4")),
    ("/*!\n * Bootstrap v4.1.3 (https://getbootstrap.com/)\n */", ("Bootstrap", "4.1.3")),
    ("/** @license AngularJS v1.7.9 (c) 2010-2018 Google */", ("AngularJS", "1.7.9")),
    ("/*!\n * Vue.js v2.5.16\n */", ("Vue.js", "2.5.16")),
    ("/** @license lodash 4.17.11 */", ("Lodash", "4.17.11")),
    ("//! version : 2.18.1\n//! authors : Tim Wood", ("Moment.js", "2.18.1")),
])
def test_version_from_banner(body, expected):
    assert _found([("/js/bundle.min.js", body)]) == {expected}


def test_file_name_wins_over_banner():
    assert _found([("/js/jquery-3.6.0.min.js", "/*! jQuery v1.4.2 */")]) == {("jQuery", "3.6.0")}


def test_duplicates_are_reported_once():
    out = exq.detect_js_libs([("/a/jquery-1.12.4.js", ""), ("/b/jquery-1.12.4.min.js", ""),
                              ("/c.js", "/*! jQuery v1.12.4 */")])
    assert [(d["name"], d["version"]) for d in out] == [("jQuery", "1.12.4")]
    assert out[0]["loc"] == "/a/jquery-1.12.4.js"
    assert out[0]["products"] == ["jquery"]


@pytest.mark.parametrize("src, body", [
    ("/js/app.js", "console.log('hello')"),
    ("/js/jquery.min.js", ""),                       # no version in the name and no banner
    ("/js/jquery.plugin-1.2.3.js", ""),              # a plugin, not jQuery itself
    ("/", "<html>jQuery is great, version 3</html>"),
])
def test_no_false_positives(src, body):
    assert _found([(src, body)]) == set()


def test_cdn_link_is_reported_as_marker_without_fetching(monkeypatch):
    calls = []
    monkeypatch.setattr(exq, "fetch", lambda url, *a, **kw: calls.append(url))
    html = '<link href="https://cdn.example.org/bootstrap-3.3.7.min.css" rel="stylesheet">'
    findings, _, n_req = exq.scan_client_code("https://site.example.test", html)
    assert calls == [] and n_req == 0
    [m] = [f for f in findings if f["title"] == "__jslib__"]
    assert (m["lib"]["name"], m["lib"]["version"]) == ("Bootstrap", "3.3.7")
    assert m["lib"]["loc"] == "https://cdn.example.org/bootstrap-3.3.7.min.css"


def _hit(cve, score, kev=False, epss=None):
    return {"id": cve, "score": score, "kev": kev, "epss": epss}


@pytest.mark.parametrize("hits, expected", [
    ([_hit("CVE-2020-11022", 6.1)], "ŚREDNIE"),
    ([_hit("CVE-2019-10744", 9.1)], "KRYTYCZNE"),
    ([_hit("CVE-2021-23337", 7.2)], "WYSOKIE"),
    ([_hit("CVE-2020-0001", 3.1)], "NISKIE"),
    ([_hit("CVE-2020-0002", 5.0, kev=True)], "KRYTYCZNE"),    # KEV → critical regardless of CVSS
])
def test_jslib_severity_like_services(hits, expected):
    out = []
    cves = []
    netaudit.jslib_findings(lambda *a, **k: (out.append(a), cves.append(k.get("cves"))),
                            "443/tcp", "jQuery 1.12.4", hits, 0.0)
    [(sev, pid, title, detail)] = out
    assert sev == expected
    assert [c["id"] for c in cves[0]] and len(cves[0]) == len(hits)
    assert title == "Przestarzała biblioteka JS z podatnościami"
    assert "jQuery 1.12.4" in detail


def test_jslib_below_min_cvss_is_not_reported():
    out = []
    netaudit.jslib_findings(lambda *a, **k: out.append(a), "443/tcp", "jQuery 3.4.0", [_hit("CVE-X", 4.0)], 7.0)
    assert out == []
