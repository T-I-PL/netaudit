"""Exclusions have priority over permitted networks and address aliases."""
import socket

import pytest

import netaudit_net as net


@pytest.mark.parametrize("value,inside,outside", [
    ("10-11.0.2.1", "11.0.2.1", "12.0.2.1"),
    ("10.0-2.2.1", "10.1.2.1", "10.1.3.1"),
    ("10.0-1.2-3.1-9", "10.1.2.9", "10.0.3.10"),
    ("10.0.0-255.5", "10.0.110.5", "10.0.110.6"),
])
def test_octet_intervals_are_independent(value, inside, outside):
    scope = net.ScanScope(["10.0.0.0/8", "11.0.0.0/8", "12.0.0.0/8"], [value])
    assert scope.excluded(inside)
    assert not scope.allows_dns("::ffff:" + inside)
    assert scope.allows_dns(outside)


def test_name_denies_each_address_for_any_alias_and_uses_one_snapshot(monkeypatch):
    lookups = []

    def answers(name, *args, **kwargs):
        lookups.append(name)
        return [(socket.AF_INET, 1, 0, "", ("192.0.2.1", 0)),
                (socket.AF_INET, 1, 0, "", ("192.0.2.2", 0)),
                (socket.AF_INET6, 1, 0, "", ("2001:db8::1", 0, 0, 0))]

    monkeypatch.setattr(socket, "getaddrinfo", answers)
    scope = net.ScanScope(["192.0.2.0/24", "2001:db8::/32"], ["skip.example.com"])
    assert lookups == []
    for ip in ("192.0.2.1", "192.0.2.2", "::ffff:192.0.2.1", "2001:db8::1"):
        assert scope.excluded(ip, "alias.example.com")
        assert not scope.allows_dns(ip)
    assert scope.allows_dns("192.0.2.3")
    assert not scope.allows_dns("192.0.2.3", "SKIP.example.com.")
    assert lookups == ["skip.example.com"]


@pytest.mark.parametrize("value", ["missing.example.com", "10.4-1.2.3", "10.1-999.2.3", "missing.example/24"])
def test_unenforceable_exclusions_stop_followups(monkeypatch, value):
    def unavailable(*a, **k):
        raise socket.gaierror()

    monkeypatch.setattr(socket, "getaddrinfo", unavailable)
    scope = net.ScanScope(["192.0.2.0/24"], [value])
    assert not scope.allows_dns("192.0.2.10", "alternate.example.com")


def test_no_name_resolution_for_numeric_input(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: pytest.fail("unexpected resolution"))
    scope = net.ScanScope(["192.0.2.0/24"], ["192.0.2.0-5", "192.0.2.32/28", "2001:db8::1"])
    assert scope.allows_dns("192.0.2.20")
    assert not scope.allows_dns("192.0.2.3")
