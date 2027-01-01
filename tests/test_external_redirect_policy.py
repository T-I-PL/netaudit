import pytest

import netaudit_external as external


def host(address, name=None, port=443):
    return {"ip": address, "target_name": name,
            "ports": [{"proto": "tcp", "name": "https", "port": port}]}


@pytest.mark.parametrize("profile", ["quick", "full"])
def test_redirects_disabled_for_every_external_web_job(tmp_path, profile):
    hosts = {"v4": host("192.0.2.1"), "v6": host("2001:db8::1")}
    jobs = external.plan_nuclei(hosts, str(tmp_path), "unused", profile=profile)
    assert len(jobs) == 2
    for _, cmd, _ in jobs:
        assert cmd.count("-dr") == 1
        assert not {"-fr", "-follow-redirects", "-fhr", "-follow-host-redirects"}.intersection(cmd)
