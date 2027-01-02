"""Suggested commands must preserve the URL as one string."""
import re
import shlex
import subprocess
from urllib.parse import unquote

import pytest

import netaudit_exposure as exposure
import netaudit_fingerprint as fp
import netaudit_report as rep


def test_listing_url_round_trips_as_one_argument(monkeypatch):
    base = "https://example.com"
    path = "/O'Brien annual report.sql"
    listing = {"body": "<title>Index of /</title>"}
    file = {"body": "sample", "status": 200, "ctype": "text/plain", "data": b"sample"}
    monkeypatch.setattr(exposure, "fetch", lambda *_: listing)
    monkeypatch.setattr(exposure, "walk_listing", lambda *_: ([path], [], False))
    monkeypatch.setattr(exposure, "raw", lambda url, **kw: file if url == base + path else None)
    findings = exposure.check(base)
    command, = [c for f in findings for c in f["verify"] if "Brien" in c]
    assert shlex.split(command)[4:6] == [base + "/O%27Brien%20annual%20report.sql", "|"]


def test_script_url_round_trips_as_one_argument(monkeypatch):
    base = "https://example.com"
    url = base + "/O'Brien.js"
    monkeypatch.setattr(exposure, "_script_srcs", lambda *_: [url])
    monkeypatch.setattr(exposure, "SECRET_KNOWN", [("przykład", re.compile("(example)"), "WYSOKIE")])
    monkeypatch.setattr(exposure, "fetch", lambda *_: {"body": "example"})
    findings, _, _ = exposure.scan_client_code(base, "")
    command, = [c for f in findings for c in f["verify"]]
    assert shlex.split(command)[2:4] == [base + "/O%27Brien.js", "|"]


def test_commands_do_not_expand_brackets_in_the_url(monkeypatch):
    """curl would turn [1-9999] or {a,b} in a file name into many requests; -g switches that off."""
    page = {"body": "<title>Index of /</title>", "status": 200, "ctype": "text/html", "data": b""}
    monkeypatch.setattr(exposure, "fetch", lambda *_: page)
    monkeypatch.setattr(exposure, "walk_listing", lambda *_: (["/a[1-9999].sql"], [], False))
    monkeypatch.setattr(exposure, "raw", lambda *_, **kw: None)
    commands = [c for f in exposure.check("https://example.com") for c in f["verify"]]
    assert commands and all(shlex.split(c)[:2] == ["curl", "-gsk"] for c in commands)


HOSTILE = ["/a';echo INJECTED;'.sql", "/b$(echo INJECTED).sql", "/c`echo INJECTED`.sql", "/d\\';echo INJECTED;#.sql",
           '/e";echo INJECTED;".sql', "/f\necho INJECTED\n.sql", "/g' | head -30;echo INJECTED;'.sql"]


@pytest.mark.parametrize("path", HOSTILE)
@pytest.mark.parametrize("before, after", [("curl -sk -D- -o- ", " | head -30"),
                                           ("curl -sk ", " | grep -nE 'api[_-]?key|token|secret|[?&]key='")])
def test_command_saved_by_an_older_version_is_rebuilt(path, before, after):
    saved = f"{before}'https://example.com{path}'{after}"
    command, = rep.verify_for({"verify": [saved]}, {})
    words = shlex.split(command)
    url = words[words.index("|") - 1]
    assert url.startswith("https://example.com/") and not set(url) & set("'\"`\\ \n")
    assert command.replace("-gsk", "-sk") == before + fp.shell_url("https://example.com" + path) + after
    assert rep.verify_for({"verify": [command]}, {}) == [command]         # new commands stay as they are


def test_other_saved_commands_are_not_changed():
    commands = ["dig +short TXT example.com", "curl -gsk -D- -o- https://example.com/ | head -30"]
    assert rep.verify_for({"verify": commands}, {}) == commands


@pytest.mark.parametrize("path", HOSTILE)
def test_shell_reads_a_hostile_address_as_text(path):
    out = subprocess.run(["sh", "-c", "printf %s " + fp.shell_url("https://example.com" + path)],
                         capture_output=True, text=True, check=True).stdout
    assert unquote(out) == "https://example.com" + path
