"""Use small limits and synthetic zone files with no network calls."""
import pytest

import netaudit_subdomains as sd

pytest.importorskip("dns")


@pytest.mark.parametrize("directive", ["$GENERATE", "$generate", " \t$Generate", "$INCLUDE"])
@pytest.mark.parametrize("preamble", ["", "$TTL 3600\n"])
def test_unsupported_directives_are_rejected_before_parsing(directive, preamble, monkeypatch):
    monkeypatch.setattr(sd.dns.zone, "from_text", lambda *a, **k: pytest.fail("unexpected parsing"))
    with pytest.raises(ValueError, match="GENERATE"):
        sd.parse_import(preamble + directive + " \n", "example.com")


@pytest.mark.parametrize("legacy", [False, True])
def test_limit_is_enforced_during_parsing_even_with_non_host_records(monkeypatch, legacy):
    if legacy:
        monkeypatch.delattr(sd.dns.transaction, "TransactionLimiter", raising=False)
    monkeypatch.setattr(sd, "MAX_NAMES", 2)
    zone = '$ORIGIN example.com.\n$TTL 300\nwww IN A 192.0.2.1\ninfo IN TXT "text"\n'
    assert sd.parse_import(zone, "example.com") == ["www.example.com"]
    with pytest.raises(ValueError, match="pliku strefy"):
        sd.parse_import(zone + 'info IN TXT "more"\n', "example.com")


def test_plain_list_limit_counts_distinct_valid_names(monkeypatch):
    monkeypatch.setattr(sd, "MAX_NAMES", 2)
    assert sd.parse_import("a b a outside.example.org", "example.com") == ["a.example.com", "b.example.com"]
    with pytest.raises(ValueError):
        sd.parse_import("a b a c", "example.com")
