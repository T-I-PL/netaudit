"""Use a fake connection factory to assert no out-of-scope connection is attempted."""
import socket

import pytest

import netaudit_exposure as exposure
import netaudit_fingerprint as fingerprint


@pytest.mark.parametrize("scheme", ["http", "https"])
@pytest.mark.parametrize("fetch", [fingerprint.fetch, exposure.raw])
def test_pinned_request_declines_proxy_transport(monkeypatch, scheme, fetch):
    attempts = []

    def offline(address, *args, **kwargs):
        attempts.append(address)
        raise OSError("offline")

    monkeypatch.setattr(socket, "create_connection", offline)
    monkeypatch.setenv(scheme + "_proxy", "http://proxy.example.com:8000")
    monkeypatch.setenv("no_proxy", "")
    monkeypatch.delenv("NO_PROXY", raising=False)
    token = fingerprint._web_ip.set("192.0.2.1")
    try:
        assert fetch(scheme + "://example.com/") is None
        assert attempts == []
    finally:
        fingerprint._web_ip.reset(token)


def test_task_restores_request_context(monkeypatch):
    seen = []
    monkeypatch.setattr(fingerprint, "fingerprint_url",
                        lambda *a: seen.append(fingerprint._web_ip.get()) or [])
    hosts = {"one": {"ip": "192.0.2.1", "ports": []}}
    fingerprint.fingerprint_hosts(hosts, lambda _: [(443, ["https://example.com/"])])
    assert seen == ["192.0.2.1"]
    assert fingerprint._web_ip.get() is None


def test_direct_transport_keeps_the_selected_address(monkeypatch):
    seen = []

    def offline(address, *args, **kwargs):
        seen.append(address)
        raise OSError("offline")

    monkeypatch.setattr(socket, "create_connection", offline)
    monkeypatch.setenv("no_proxy", "*")
    token = fingerprint._web_ip.set("192.0.2.1")
    try:
        assert fingerprint.fetch("https://example.com/") is None
    finally:
        fingerprint._web_ip.reset(token)
    assert seen == [("192.0.2.1", 443)]
