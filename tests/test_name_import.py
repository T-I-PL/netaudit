"""Both front ends share the bounded file reader and line-local detection."""
import pytest

import netaudit_subdomains as sd


@pytest.mark.parametrize("line", ["$ORIGIN example.com.", "\t$ttl 3600"])
def test_detection_starts_on_directive_line(line):
    blanks = "\r\n \t\n" * 20
    match = sd.ZONE_RX.search(blanks + line)
    assert match.start() == len(blanks)
    assert not sd.ZONE_RX.search("record IN\nA 192.0.2.1")


def test_bounded_file_keeps_exact_limit_and_normalizes_newlines(tmp_path, monkeypatch):
    path = tmp_path / "list"
    data = b"www\r\nmail\r"
    monkeypatch.setattr(sd, "MAX_IMPORT_BYTES", len(data))
    path.write_bytes(data)
    assert sd.read_import(path) == "www\nmail\n"
    path.write_bytes(data + b"x")
    with pytest.raises(ValueError, match="5 MiB"):
        sd.read_import(path)


def test_direct_input_and_multibyte_text_are_limited(tmp_path, monkeypatch):
    path = tmp_path / "list"
    monkeypatch.setattr(sd, "MAX_IMPORT_BYTES", 5)
    path.write_text("ąąą", encoding="utf-8")
    with pytest.raises(ValueError):
        sd.read_import(path)
    with pytest.raises(ValueError):
        sd.parse_import("123456", "example.com")


def test_blank_lines_comments_and_duplicates():
    text = "\n \t\n" * 250 + "www, mail  # example\nwww"
    assert sd.parse_import(text, "example.com") == ["mail.example.com", "www.example.com"]
