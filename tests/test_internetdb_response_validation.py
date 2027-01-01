import io

import pytest

import netaudit_fingerprint as fp

HOST = {"ip": "192.0.2.1", "hostname": "example.com", "ports": []}


@pytest.mark.parametrize("data", [
    [], [1], {"ports": [1, "a"]}, {"ports": [True]}, {"ports": [65536]}, {"cpes": 2},
    {"tags": "tag"}, {"vulns": [{}]}, {"cpes": ["\ud800"]}, {"_error": {"x": 1}},
])
def test_invalid_metadata_is_unavailable(data):
    [finding] = fp.shodan_findings(HOST, data, None)
    assert finding["title"] == "Shodan: brak odpowiedzi"
    assert isinstance(finding["detail"], str)


def test_lookup_does_not_read_unbounded_data(monkeypatch):
    monkeypatch.setattr(fp, "INTERNETDB_LIMIT", 15)
    stream = io.BytesIO(b'{"ports":[80]}  ' + b" " * 100)
    monkeypatch.setattr(fp.urllib.request, "urlopen", lambda *a, **k: stream)
    assert "_error" in fp.shodan_lookup(HOST["ip"])
    assert stream.closed


def test_port_boundaries():
    assert fp._valid_internetdb({"ports": [1, 65535]})
    assert not fp._valid_internetdb({"ports": [0]})
