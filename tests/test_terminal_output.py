"""Console diagnostics occupy a single line even with non-printing text."""
import pytest

import netaudit_server as server


@pytest.mark.parametrize("err", [True, False])
@pytest.mark.parametrize("part", ["\x00", "\b", "\r", "\n", "\t", "\x1b", "\x7f", "\x85",
                                  "\x9b", "\u2028", "\u202e", "\ud800"])
def test_console_diagnostics_are_one_printable_line(capsys, part, err):
    server.out(server.V("Witryna Łódź – " + part + "ABC"), err=err)
    capture = capsys.readouterr()
    line = capture.err if err else capture.out
    assert line == "Witryna Łódź – " + ascii(part)[1:-1] + "ABC\n"
    assert line[:-1].isprintable()


def test_escape_after_translation(monkeypatch, capsys):
    monkeypatch.setattr(server, "T", lambda msg: "Result\r" + msg)
    server.out("OK")
    assert capsys.readouterr().out == "Result\\rOK\n"


def test_summary_keeps_layout_without_adding_rows_or_altering_scan():
    name = "Łódź\r\nDemo\x1b"
    scan = dict(name=name, targets=[], date="2026-01-02", duration=1, hosts=[], findings=[])
    text = server.T(server.summary_text(scan, {"first": True}, ["demo.html"]))
    assert text.splitlines()[0].endswith("Łódź\\r\\nDemo\\x1b")
    assert text.endswith("demo.html\n") and "\n\n" in text
    assert scan["name"] == name
