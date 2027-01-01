"""Stored history can contain both numbers and text labels."""
import pytest

import netaudit_report as report


@pytest.mark.parametrize("port,shown", [(443, "443"), ("A <B> & C", "A &lt;B&gt; &amp; C")])
def test_host_port_is_plain_text(port, shown):
    ip = "192.0.2.1"
    host = {"ip": ip, "ports": [{"port": port, "proto": "tcp"}]}
    html = report.build_html([], {ip: host}, {"targets": [ip]})
    assert f">{shown}/tcp</td>" in html


@pytest.mark.parametrize("value,shown", [(200, "200"), ("<unknown> & ?", "&lt;unknown&gt; &amp; ?")])
def test_evidence_metadata_is_plain_text(value, shown):
    entry = {"url": "https://example.com/", "status": value, "size": value, "ctype": "text/plain"}
    html = report.evidence_html({"ip": "192.0.2.1", "evidence": [entry]}, {})
    assert f"HTTP {shown}, text/plain, {shown} B" in html
