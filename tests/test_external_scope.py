"""The optional external planner only accepts in-scope numeric endpoints."""
from pathlib import Path

import pytest

import netaudit_external as external
from netaudit_net import ScanScope


def host(address, name=None, port=443):
    return {"ip": address, "target_name": name,
            "ports": [{"proto": "tcp", "name": "https", "port": port}]}


@pytest.mark.parametrize("record", [
    host("192.0.2.1", "demo.example"),
    host("192.0.2.1", "192.0.2.2"),
    host("demo.example"),
    host("fe80::1%eth0"),
    host("192.0.2.1", port="443"),
    host("192.0.2.1", port=65536),
    host("192.0.2.1", port=True),
])
def test_unpinned_or_invalid_destinations_do_not_create_files(tmp_path, record):
    assert external.plan_nuclei({"demo": record}, str(tmp_path), "unused") == []
    assert not list(tmp_path.iterdir())


def test_exclusions_checked_at_planning_boundary(tmp_path):
    scope = ScanScope(exclude=["192.0.2.0/24", "2001:db8::/32"])
    hosts = {ip: host(ip) for ip in ("192.0.2.1", "::ffff:192.0.2.1", "2001:db8::2")}
    assert external.plan_nuclei(hosts, str(tmp_path), "unused", scope=scope) == []
    assert not list(tmp_path.iterdir())


def test_only_literal_allowed_endpoints_are_written_and_skips_are_visible(tmp_path):
    hosts = {"a": host("192.0.2.1"), "b": host("2001:db8::1"), "c": host("192.0.2.2", "demo.example")}
    messages = []
    jobs = external.plan_nuclei(hosts, str(tmp_path), "unused", log=messages.append)
    paths = [Path(cmd[cmd.index("-l") + 1]) for _, cmd, _ in jobs]
    assert len(set(paths)) == 2
    assert [path.read_text() for path in paths] == ["https://192.0.2.1:443\n", "https://[2001:db8::1]:443\n"]
    assert len(messages) == 1 and "demo.example" in messages[0]
