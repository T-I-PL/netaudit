"""Severity model: scan context (auto / internet / lan), escalation and LAN softening (0.18)."""
import copy
import os

import pytest

import netaudit as na
from conftest import FIXTURES

PUBLIC_IP = "8.8.8.8"
PRIVATE_IP = "192.168.10.20"


def f(title, sev, detail=""):
    return {"ip": PRIVATE_IP, "hostname": "", "port": "-", "sev": sev, "title": title, "detail": detail}


@pytest.fixture(scope="module")
def host():
    hosts = {}
    na.parse_nmap_xml(os.path.join(FIXTURES, "nmap_context.xml"), hosts)
    return hosts


def sev_by_port(findings):
    out = {}
    for x in findings:
        out.setdefault(x["port"], []).append((x["title"].split(" ")[0], x["sev"]))
    return out


# --- host_exposed / is_public ---------------------------------------------------------------

@pytest.mark.parametrize("ip, context, public, expected", [
    (PUBLIC_IP, "auto", True, True),
    (PRIVATE_IP, "auto", True, False),
    (PUBLIC_IP, "auto", False, False),       # profile switch "public" off
    (PRIVATE_IP, "internet", True, True),
    (PRIVATE_IP, "internet", False, True),
    (PUBLIC_IP, "lan", True, False),
    ("10.0.0.1", "auto", True, False),
    ("100.64.0.1", "auto", True, False),    # CGNAT is not "the internet"
    ("not-an-ip", "auto", True, False),
])
def test_host_exposed(ip, context, public, expected):
    assert na.host_exposed(ip, context, public) is expected


# --- parsing of the fixture -----------------------------------------------------------------

def test_fixture_parsing_keeps_only_open_ports_and_up_hosts(host):
    assert list(host) == [PRIVATE_IP]
    ports = [(p["port"], p["proto"]) for p in host[PRIVATE_IP]["ports"]]
    assert ports == [(21, "tcp"), (445, "tcp"), (3306, "tcp"), (3389, "tcp"), (6379, "tcp"), (2375, "tcp")]


# --- soften_lan ------------------------------------------------------------------------------

@pytest.mark.parametrize("title, before, after", [
    ("RDP – upewnij się, że jest NLA i dostęp tylko z wybranych podsieci", "WYSOKIE", "ŚREDNIE"),
    ("MySQL/MariaDB dostępny z sieci", "KRYTYCZNE", "WYSOKIE"),
    ("Telnet – nieszyfrowany zdalny dostęp", "WYSOKIE", "ŚREDNIE"),
    ("VNC – często słabe lub brak hasła, ruch nieszyfrowany", "WYSOKIE", "ŚREDNIE"),
    ("FTP – protokół nieszyfrowany, hasła przesyłane otwartym tekstem", "ŚREDNIE", "NISKIE"),
    ("SNMP odpowiada na domyślną community 'public'", "WYSOKIE", "ŚREDNIE"),
    ("IPMI/BMC dostępny w sieci", "ŚREDNIE", "NISKIE"),
    ("memcached – brak uwierzytelniania", "ŚREDNIE", "NISKIE"),
    ("RDP – upewnij się, że jest NLA i dostęp tylko z wybranych podsieci", "NISKIE", "NISKIE"),  # floor
    ("RDP – upewnij się, że jest NLA i dostęp tylko z wybranych podsieci", "INFO", "INFO"),
])
def test_soften_lan_lowers_exposure_dependent_findings(title, before, after):
    [x] = na.soften_lan([f(title, before)])
    assert x["sev"] == after
    assert ("sieć wewnętrzna" in x["detail"]) is (before != after)


@pytest.mark.parametrize("title, sev", [
    ("Redis – domyślnie bez uwierzytelniania", "WYSOKIE"),
    ("MongoDB – sprawdź, czy wymaga uwierzytelniania", "WYSOKIE"),
    ("Elasticsearch – często bez uwierzytelniania", "WYSOKIE"),
    ("Docker API bez TLS – pozwala przejąć hosta", "KRYTYCZNE"),
    ("SMBv1 włączony", "WYSOKIE"),
    ("Znane podatności dla wykrytej wersji", "KRYTYCZNE"),
    ("Plik .env dostępny z sieci", "KRYTYCZNE"),          # "z sieci" but a real leak – never softened
    ("Klucz lub token dostępowy w kodzie strony", "WYSOKIE"),
    ("Przestarzała biblioteka JS z podatnościami", "WYSOKIE"),
])
def test_soften_lan_keeps_dangerous_everywhere(title, sev):
    [x] = na.soften_lan([f(title, sev)])
    assert x["sev"] == sev and x["detail"] == ""


# --- apply_context_escalate -----------------------------------------------------------------

def test_escalate_only_when_exposed(host):
    h = host[PRIVATE_IP]
    base = [f("RDP – upewnij się, że jest NLA i dostęp tylko z wybranych podsieci", "ŚREDNIE")]
    assert na.apply_context_escalate(h, copy.deepcopy(base), exposed=False) == base
    out = na.apply_context_escalate(h, copy.deepcopy(base), exposed=True)
    rdp = [x for x in out if x["title"].startswith("RDP")][0]
    assert rdp["sev"] == "WYSOKIE"
    assert "wystawione do internetu" in rdp["detail"]
    # PUBLIC_PORTS: SMB on 445 added as a separate critical finding
    assert any(x["port"] == "445/tcp" and x["sev"] == "KRYTYCZNE" and "SMB" in x["title"] for x in out)


def test_escalate_never_lowers():
    h = {"ip": PUBLIC_IP, "hostname": "", "ports": []}
    out = na.apply_context_escalate(h, [f("RDP – x", "KRYTYCZNE")], exposed=True)
    assert out[0]["sev"] == "KRYTYCZNE" and out[0]["detail"] == ""


# --- analyze(): the same host in each context ------------------------------------------------

def run(host, context, ip=None):
    h = copy.deepcopy(host[PRIVATE_IP])
    if ip:
        h["ip"] = ip
    out = na.analyze(h, 0.0, None, context=context)
    if context == "lan":
        na.soften_lan(out)
    return sev_by_port(out)


def test_analyze_auto_private_address_uses_base_severities(host):
    s = run(host, "auto")
    assert s["21/tcp"] == [("FTP", "ŚREDNIE")]
    assert s["3306/tcp"] == [("MySQL/MariaDB", "ŚREDNIE")]
    assert s["3389/tcp"] == [("RDP", "ŚREDNIE")]
    assert s["6379/tcp"] == [("Redis", "WYSOKIE")]
    assert s["2375/tcp"] == [("Docker", "KRYTYCZNE")]
    assert s["445/tcp"] == [("SMBv1", "WYSOKIE")]


def test_analyze_internet_context_escalates(host):
    s = run(host, "internet")
    assert s["21/tcp"] == [("FTP", "WYSOKIE")]
    assert s["3306/tcp"] == [("MySQL/MariaDB", "KRYTYCZNE")]
    assert s["3389/tcp"] == [("RDP", "WYSOKIE")]
    assert s["6379/tcp"] == [("Redis", "KRYTYCZNE")]
    assert s["2375/tcp"] == [("Docker", "KRYTYCZNE")]
    assert ("SMBv1", "KRYTYCZNE") in s["445/tcp"]
    assert ("SMB/NetBIOS", "KRYTYCZNE") in s["445/tcp"]


def test_analyze_auto_public_address_equals_internet(host):
    assert run(host, "auto", ip=PUBLIC_IP) == run(host, "internet", ip=PUBLIC_IP)


def test_analyze_lan_context_softens_but_keeps_dangerous(host):
    s = run(host, "lan", ip=PUBLIC_IP)              # lan wins even for a public address
    assert s["21/tcp"] == [("FTP", "NISKIE")]
    assert s["3306/tcp"] == [("MySQL/MariaDB", "NISKIE")]
    assert s["3389/tcp"] == [("RDP", "NISKIE")]
    assert s["6379/tcp"] == [("Redis", "WYSOKIE")]          # unchanged
    assert s["2375/tcp"] == [("Docker", "KRYTYCZNE")]       # unchanged
    assert s["445/tcp"] == [("SMBv1", "WYSOKIE")]           # unchanged, no SMB exposure finding


def test_legacy_public_mode_false_disables_escalation(host):
    h = copy.deepcopy(host[PRIVATE_IP])
    h["ip"] = PUBLIC_IP
    s = sev_by_port(na.analyze(h, 0.0, None, context="auto", public_mode=False))
    assert s["3389/tcp"] == [("RDP", "ŚREDNIE")]
