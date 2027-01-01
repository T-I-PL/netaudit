"""Use in-memory data and the loopback HTTP fixture only."""
import io
import json
import time

import pytest

import netaudit_subdomains as sd


class Pieces(io.BytesIO):
    def __init__(self, value, size=7):
        super().__init__(value)
        self.size = size
        self.calls = []

    def read(self, n=-1):
        self.calls.append(n)
        return super().read(min(n, self.size))


def parse(data, **kw):
    return sd.names_from_ct("example.com", opener=lambda *a, **k: io.BytesIO(data), **kw)


def test_streaming_and_json_escapes_across_chunks():
    rows = [{"name_value": "one.example.com\n*.example.com", "issuer_name": 'a "b" {x}]\\ Ł'},
            {"common_name": "two.example.com", "name_value": None}]
    data = json.dumps(rows, ensure_ascii=False).encode()
    stream = Pieces(data, 1)
    assert sd.names_from_ct("example.com", opener=lambda *a, **k: stream) == {
        "one.example.com", "two.example.com", "*.example.com"}
    assert stream.closed and max(stream.calls) <= 65536
    assert parse(b" [ ] \t") == set()
    assert len(parse(data, limit=len(data))) == 3
    with pytest.raises(ValueError):
        parse(data + b" ", limit=len(data))


@pytest.mark.parametrize("data", [
    b"{}", b"[1]", b"[] []", b"[{}]", b'[{"name_value":1}]', b'[{"common_name":[]}]',
    b'[{"name_value":"a","other":{}}]', b'[{"name_value":"a"},]', b'[{"name_value":"a"}',
    b'[{"name_value":"\xff"}]', b'[{"common_name":"x" "name_value":"y"}]',
])
def test_malformed_rows_and_containers_are_rejected(data):
    with pytest.raises(ValueError):
        parse(data)


@pytest.mark.parametrize("key,cap,rows", [
    ("CT_MAX_ROWS", 1, [{"name_value": "a"}] * 2),
    ("CT_MAX_FIELDS", 1, [{"name_value": "a", "common_name": "b"}]),
    ("CT_MAX_NAMES", 1, [{"name_value": "a\nb"}]),
    ("CT_MAX_ROW", 20, [{"name_value": "abc.example.com"}]),
])
def test_limits_are_independent(monkeypatch, key, cap, rows):
    monkeypatch.setattr(sd, key, cap)
    with pytest.raises(ValueError):
        parse(json.dumps(rows).encode())


def test_rejects_nested_data_before_constructing_containers(monkeypatch):
    monkeypatch.setattr(sd.json, "loads", lambda *a, **kw: pytest.fail("unexpected decoding"))
    with pytest.raises(ValueError):
        parse(b'[{"common_name":"x","extra":[0]}]')


def test_stop_before_contact_and_between_reads():
    with pytest.raises(sd.Cancelled):
        sd.names_from_ct("example.com", opener=lambda *a, **kw: pytest.fail("unexpected request"),
                         cancelled=lambda: True)
    stream = Pieces(b" " * 120)
    with pytest.raises(sd.Cancelled):
        sd.names_from_ct("example.com", opener=lambda *a, **kw: stream, cancelled=lambda: len(stream.calls) >= 2)
    assert stream.closed and len(stream.calls) == 2


@pytest.mark.parametrize("stop", [False, True])
def test_budget_and_cancellation_stop_active_read(monkeypatch, slow_service, stop):
    url, started = slow_service
    monkeypatch.setattr(sd, "CRTSH", url + "/body")
    before = time.monotonic()
    with pytest.raises(sd.Cancelled if stop else TimeoutError):
        sd.names_from_ct("example.com", timeout=5 if stop else .25,
                         cancelled=lambda: stop and started.is_set() and time.monotonic() - before > .2)
    assert started.is_set() and time.monotonic() - before < 1.5
