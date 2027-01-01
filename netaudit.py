#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
netaudit.py — prosty skaner bezpieczeństwa sieci lokalnej (nakładka na nmap).

Co robi:
  1. Wykrywa hosty i otwarte porty, rozpoznaje wersje usług (nmap -sV).
  2. Sprawdza typowe ryzykowne konfiguracje: SMBv1, niewymuszone podpisywanie SMB,
     anonimowe FTP, Telnet, wystawione bazy danych, Docker API, Redis, VNC itd.
  3. Flaguje przestarzałe oprogramowanie i systemy bez wsparcia (EOL).
  4. Opcjonalnie dopasowuje CVE z lokalnej bazy (NVD + CISA KEV + EPSS) – bez odpytywania API.
  5. Zapisuje raport HTML + JSON.

Wymagania: Python 3.9+, nmap 7.80+ w PATH.
Uruchamiaj jako root / Administrator, żeby działało wykrywanie OS i skan UDP.

Przykłady:
  sudo python3 netaudit.py 192.168.1.0/24
  python3 netaudit.py --update-cve-db          # raz, potem np. co tydzień
  sudo python3 netaudit.py 10.0.0.0/24 10.0.1.0/24 --cve --udp
  python3 netaudit.py 192.168.1.10-50 -p 21,22,23,80,443,445,3389

UWAGA: skanuj wyłącznie sieci, do których masz uprawnienia.
"""
import argparse
import datetime as dt
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

from netaudit_cvedb import cve_rows

# ---------------------------------------------------------------------------
# Reguły
# ---------------------------------------------------------------------------
def _read_version():
    try:
        with open(os.path.join(os.path.dirname(os.path.realpath(__file__)), "VERSION"), encoding="utf-8") as fh:
            return fh.read().strip() or "nieznana"
    except OSError:
        return "nieznana"


VERSION = _read_version()

SEV = ["KRYTYCZNE", "WYSOKIE", "ŚREDNIE", "NISKIE", "INFO"]
SEV_RANK = {s: i for i, s in enumerate(SEV)}

# Porty TCP, których samo otwarcie w LAN jest podejrzane
RISKY_PORTS = {
    21:    ("ŚREDNIE",   "FTP – protokół nieszyfrowany, hasła przesyłane otwartym tekstem"),
    23:    ("WYSOKIE",   "Telnet – nieszyfrowany zdalny dostęp"),
    512:   ("WYSOKIE",   "rexec – przestarzała usługa zdalnego wykonywania"),
    513:   ("WYSOKIE",   "rlogin – przestarzała usługa zdalnego logowania"),
    514:   ("WYSOKIE",   "rsh – przestarzała usługa zdalnej powłoki"),
    1433:  ("ŚREDNIE",   "MS SQL dostępny z sieci – ogranicz do serwerów aplikacji"),
    1521:  ("ŚREDNIE",   "Oracle DB dostępny z sieci"),
    2375:  ("KRYTYCZNE", "Docker API bez TLS – pozwala przejąć hosta"),
    3306:  ("ŚREDNIE",   "MySQL/MariaDB dostępny z sieci"),
    3389:  ("ŚREDNIE",   "RDP – upewnij się, że jest NLA i dostęp tylko z wybranych podsieci"),
    5432:  ("ŚREDNIE",   "PostgreSQL dostępny z sieci"),
    5900:  ("WYSOKIE",   "VNC – często słabe lub brak hasła, ruch nieszyfrowany"),
    5901:  ("WYSOKIE",   "VNC – często słabe lub brak hasła, ruch nieszyfrowany"),
    5902:  ("WYSOKIE",   "VNC – często słabe lub brak hasła, ruch nieszyfrowany"),
    6379:  ("WYSOKIE",   "Redis – domyślnie bez uwierzytelniania"),
    9200:  ("WYSOKIE",   "Elasticsearch – często bez uwierzytelniania"),
    11211: ("ŚREDNIE",   "memcached – brak uwierzytelniania"),
    27017: ("WYSOKIE",   "MongoDB – sprawdź, czy wymaga uwierzytelniania"),
}

# (regex na nazwę produktu, minimalna wersja, waga, opis, regex wykluczający)
OUTDATED_PRODUCTS = [
    (r"^OpenSSH",              "7.4",  "WYSOKIE", "Bardzo stary OpenSSH – zwykle system bez wsparcia", None),
    (r"Apache httpd",          "2.4",  "WYSOKIE", "Apache 2.2 lub starszy – EOL od 2017", None),
    (r"^nginx",                "1.20", "ŚREDNIE", "Stary nginx", None),
    (r"Microsoft IIS",         "10.0", "WYSOKIE", "IIS < 10 → Windows Server 2012 R2 lub starszy (EOL)", None),
    (r"^MySQL",                "8.0",  "WYSOKIE", "MySQL 5.x – koniec wsparcia", r"MariaDB"),
    (r"PostgreSQL",            "14",   "WYSOKIE", "PostgreSQL < 14 – koniec wsparcia", None),
    (r"Microsoft SQL Server",  "13",   "WYSOKIE", "SQL Server 2014 lub starszy – koniec wsparcia", None),
    (r"ProFTPD",               "1.3.6", "ŚREDNIE", "Stary ProFTPD", None),
]

# Wersje komponentów wyciągane z banerów (np. "Apache/2.4.6 (CentOS) OpenSSL/1.0.2k PHP/7.4")
EMBEDDED = [
    (r"OpenSSL/(\d[\w.]*)", "3.0", "WYSOKIE", "OpenSSL < 3.0 (1.1.1 bez wsparcia od 09.2023)"),
    (r"PHP/(\d[\d.]*)",     "8.2", "WYSOKIE", "PHP < 8.2 – brak poprawek bezpieczeństwa"),
]

# Konkretne, znane złe wersje
KNOWN_BAD = [
    (r"vsftpd", r"^2\.3\.4", "KRYTYCZNE", "vsftpd 2.3.4 – wersja z backdoorem"),
]

# Systemy bez wsparcia (dopasowanie do wyniku fingerprintu OS / smb-os-discovery)
EOL_OS = [
    (r"Windows (XP|Vista|7|8(\.1)?)\b",           "WYSOKIE", "Windows bez wsparcia producenta"),
    (r"Windows Server (2000|2003|2008|2012)\b",   "WYSOKIE", "Windows Server bez wsparcia producenta"),
    (r"Windows 10\b",                             "ŚREDNIE", "Windows 10 – wsparcie zakończone 14.10.2025 (chyba że wykupiono ESU)"),
]

NSE_TCP = ["ftp-anon", "smb-protocols", "smb2-security-mode", "smb-os-discovery", "ssl-cert"]
NSE_UDP = ["snmp-sysdescr", "ipmi-version"]
# Opcjonalne testy serwerów WWW (wbudowane skrypty nmapa, bez zewnętrznych usług)
NSE_TLS = ["ssl-enum-ciphers", "ssl-heartbleed"]
NSE_HTTP = ["http-security-headers", "http-git", "http-config-backup", "http-methods", "http-enum",
            "http-open-proxy", "http-title"]
NSE_WP = ["http-generator", "http-wordpress-enum", "http-wordpress-users"]

# Dodatkowe reguły dla adresów publicznych (internet)
PUBLIC_PORTS = {
    135:  ("WYSOKIE",   "MS RPC wystawione do internetu"),
    139:  ("KRYTYCZNE", "SMB/NetBIOS wystawione do internetu"),
    445:  ("KRYTYCZNE", "SMB/NetBIOS wystawione do internetu"),
    111:  ("WYSOKIE",   "rpcbind/NFS wystawione do internetu"),
    2049: ("WYSOKIE",   "rpcbind/NFS wystawione do internetu"),
    5985: ("WYSOKIE",   "WinRM wystawiony do internetu"),
    5986: ("WYSOKIE",   "WinRM wystawiony do internetu"),
    8006: ("ŚREDNIE",   "Panel zarządzania serwerem wystawiony do internetu"),
    9090: ("ŚREDNIE",   "Panel zarządzania serwerem wystawiony do internetu"),
    10000: ("WYSOKIE",  "Panel zarządzania serwerem wystawiony do internetu"),
    8291: ("WYSOKIE",   "Zarządzanie MikroTik (Winbox/API) wystawione do internetu"),
    8728: ("WYSOKIE",   "Zarządzanie MikroTik (Winbox/API) wystawione do internetu"),
    8729: ("WYSOKIE",   "Zarządzanie MikroTik (Winbox/API) wystawione do internetu"),
}
# Podniesienie wagi znanych znalezisk, gdy host ma adres publiczny (pierwsze dopasowanie wygrywa)
PUBLIC_ESCALATE = [
    (r"panel administracyjny|statusu serwera", "WYSOKIE"),
    (r"^(VNC|Telnet)|rexec|rlogin|rsh", "KRYTYCZNE"),
    (r"dostępny z sieci|^Redis|^Elasticsearch|^MongoDB|^memcached", "KRYTYCZNE"),
    (r"^RDP", "WYSOKIE"),
    (r"^FTP", "WYSOKIE"),
    (r"SMBv1|Podpisywanie SMB", "KRYTYCZNE"),
    (r"IPMI|SNMP", "KRYTYCZNE"),
]


def top_ports(n, proto="tcp"):
    """Lista n najczęstszych portów wg bazy nmapa (tak samo jak --top-ports), albo None."""
    for path in ("/usr/share/nmap/nmap-services", "/usr/local/share/nmap/nmap-services"):
        try:
            rows = []
            with open(path, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if line.startswith("#"):
                        continue
                    parts = line.split("\t")
                    if len(parts) >= 3 and parts[1].endswith("/" + proto):
                        rows.append((-float(parts[2]), int(parts[1].split("/")[0])))
            rows.sort()                 # jak nmap: malejąco wg częstości, przy remisie rosnąco wg numeru
            return [p for _, p in rows[:n]]
        except (OSError, ValueError):
            continue
    return None


def is_public(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


# Znaleziska, których waga zależy głównie od tego, KTO może się dostać (ekspozycja),
# a nie od samej luki – w sieci wewnętrznej obniżamy je o jeden stopień.
# Celowo NIE ma tu rzeczy groźnych niezależnie od miejsca: Redis/Mongo/Elasticsearch bez
# uwierzytelniania, Docker API, SMBv1, backdoory, znane CVE, wystawione pliki/sekrety.
LAN_SOFTEN = re.compile(
    r"^(MS SQL|Oracle DB|MySQL/MariaDB|PostgreSQL) .*dostępny z sieci|"
    r"^RDP|^Telnet|^VNC|^memcached|^FTP – protokół nieszyfrowany|"
    r"^IPMI/BMC|^SNMP odpowiada na domyślną|"
    r"panel administracyjny lub logowania|strona statusu serwera", re.I)


def host_exposed(ip, context="auto", public=True):
    """Czy host traktujemy jak wystawiony do internetu. context: auto|internet|lan."""
    if context == "internet":
        return True
    if context == "lan":
        return False
    return bool(public) and is_public(ip)          # auto – decyduje adres


def apply_context_escalate(host, findings, exposed):
    """Host wystawiony do internetu: dodatkowe reguły portów i podniesienie wag."""
    if not exposed:
        return findings
    for p in host["ports"]:
        if p["proto"] == "tcp" and p["port"] in PUBLIC_PORTS:
            sev, title = PUBLIC_PORTS[p["port"]]
            findings.append({"ip": host["ip"], "hostname": host["hostname"], "port": f"{p['port']}/tcp",
                             "sev": sev, "title": title,
                             "detail": " ".join(x for x in (p["product"], p["version"]) if x) or p["name"]})
    for f in findings:
        for rx, sev in PUBLIC_ESCALATE:
            if re.search(rx, f["title"], re.I):
                if SEV_RANK[sev] < SEV_RANK[f["sev"]]:
                    f["sev"] = sev
                    f["detail"] = (f["detail"] + " · " if f["detail"] else "") + \
                        "wystawione do internetu – waga podniesiona"
                break
    return findings


def soften_lan(findings):
    """Sieć wewnętrzna: znaleziska zależne od ekspozycji obniżamy o jeden stopień (nie niżej niż NISKIE).
    Woła się raz na całej liście (po scaleniu), gdy kontekst skanu to „sieć wewnętrzna”."""
    floor = SEV_RANK["NISKIE"]
    for f in findings:
        if LAN_SOFTEN.search(f["title"]):
            cur = SEV_RANK[f["sev"]]
            if cur < floor:
                f["sev"] = SEV[cur + 1]
                f["detail"] = (f["detail"] + " · " if f["detail"] else "") + \
                    "sieć wewnętrzna – waga obniżona (zależy od modelu zagrożeń)"
    return findings

# ---------------------------------------------------------------------------
# Pomocnicze
# ---------------------------------------------------------------------------
def vtuple(s):
    nums = re.findall(r"\d+", s or "")
    return tuple(int(n) for n in nums[:3]) if nums else None


def older_than(version, threshold):
    v, t = vtuple(version), vtuple(threshold)
    return v is not None and t is not None and v < t


def is_admin():
    if os.name == "nt":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def run_nmap(cmd):
    print("\n[*] " + " ".join(cmd) + "\n")
    try:
        rc = subprocess.run(cmd).returncode
    except KeyboardInterrupt:
        sys.exit("\n[!] Przerwano.")
    if rc != 0:
        sys.exit(f"[!] nmap zakończył się kodem {rc}")


# ---------------------------------------------------------------------------
# Parsowanie XML z nmapa
# ---------------------------------------------------------------------------
def new_site(host, name, ports=()):
    """Another scanned name on the address of `host` (virtual hosts, reverse proxy). Findings about the address
    itself stay with the host; a site only carries what depends on the name: web pages and certificates."""
    site = {"ip": host["ip"], "mac": host["mac"], "vendor": host["vendor"], "hostname": name, "target_name": name,
            "site_of": host["ip"], "os": [], "ports": list(ports), "hostscripts": {}}
    host.setdefault("sites", {})[name] = site
    host["names"] = [host["target_name"], *host["sites"]]
    return site


def web_views(hosts):
    """Everything the web and TLS tests should visit: {ip: host} plus {"ip|name": site} for additional names."""
    out = {}
    for ip, h in hosts.items():
        out[ip] = h
        for name, site in (h.get("sites") or {}).items():
            out[f"{ip}|{name}"] = site
    return out


def host_label(host):
    """Name(s) of a host for lists and reports."""
    return ", ".join(host.get("names") or []) or host.get("hostname") or ""


def parse_nmap_xml(path, hosts, scope=None):
    root = ET.parse(path).getroot()
    for h in root.findall("host"):
        st = h.find("status")
        if st is not None and st.get("state") != "up":
            continue
        ip = mac = vendor = None
        for a in h.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                ip = a.get("addr")
            elif a.get("addrtype") == "mac":
                mac, vendor = a.get("addr"), a.get("vendor")
        if not ip:
            continue
        user = next((hn.get("name", "") for hn in h.findall("hostnames/hostname") if hn.get("type") == "user"), "")
        # Sprawdź każdy rekord przed połączeniem portów i nazw na wspólnym adresie.
        if scope is not None and (scope.excluded(ip, user) or any(
                hn.get("name", "").lower().rstrip(".") in scope.names for hn in h.findall("hostnames/hostname"))):
            continue
        host = hosts.setdefault(ip, {"ip": ip, "mac": None, "vendor": None, "hostname": "",
                                     "os": [], "ports": [], "hostscripts": {}})
        # the same address scanned earlier without a name: results obtained with a name are more precise
        prefer_new = bool(user) and not host.get("target_name")
        if user and host.get("target_name") and host["target_name"] != user:
            host = (host.get("sites") or {}).get(user) or new_site(host, user)
        seen = {(p["port"], p["proto"]): i for i, p in enumerate(host["ports"])}
        host["mac"] = host["mac"] or mac
        host["vendor"] = host["vendor"] or vendor
        for hn in h.findall("hostnames/hostname"):
            if not host["hostname"]:
                host["hostname"] = hn.get("name", "")
        if user and not host.get("target_name"):
            host["target_name"] = user
        for om in h.findall("os/osmatch"):
            match = (om.get("name", ""), int(om.get("accuracy", "0")))
            if match not in host["os"]:
                host["os"].append(match)
        for sc in h.findall("hostscript/script"):
            host["hostscripts"][sc.get("id")] = sc
        for p in h.findall("ports/port"):
            state = p.find("state")
            # tylko "open": stan "open|filtered" (typowy dla UDP za zaporą) znaczy "brak odpowiedzi", nie "otwarty"
            if state is None or state.get("state", "") != "open":
                continue
            svc = p.find("service")
            g = (lambda k: svc.get(k, "") if svc is not None else "")
            entry = {
                "port": int(p.get("portid")),
                "proto": p.get("protocol"),
                "state": state.get("state"),
                "name": g("name"), "product": g("product"), "version": g("version"),
                "extrainfo": g("extrainfo"), "ostype": g("ostype"), "tunnel": g("tunnel"),
                "cpe": [c.text for c in svc.findall("cpe")] if svc is not None else [],
                "scripts": {s.get("id"): s for s in p.findall("script")},
            }
            i = seen.get((entry["port"], entry["proto"]))
            if i is None:
                host["ports"].append(entry)
            elif prefer_new:
                host["ports"][i] = entry
    return hosts


# ---------------------------------------------------------------------------
# Analiza
# ---------------------------------------------------------------------------
def cert_findings(sc, pid, add):
    """Findings from the certificate (nmap script ssl-cert)."""
    if "ssl-cert" not in sc:
        return
    cert = sc["ssl-cert"]
    na = cert.find(".//table[@key='validity']/elem[@key='notAfter']")
    if na is not None and na.text:
        try:
            exp = dt.datetime.fromisoformat(na.text[:19])
            if exp < dt.datetime.now():
                add("ŚREDNIE", pid, "Certyfikat TLS wygasł", f"ważny do {exp:%Y-%m-%d}")
        except ValueError:
            pass
    bits = cert.find(".//table[@key='pubkey']/elem[@key='bits']")
    ktype = cert.find(".//table[@key='pubkey']/elem[@key='type']")
    if bits is not None and ktype is not None and (ktype.text or "").lower() == "rsa":
        if int(bits.text or 0) < 2048:
            add("ŚREDNIE", pid, f"Słaby klucz RSA ({bits.text} bit)", "")


def analyze(host, min_cvss, cvedb=None, context="auto", public=True, public_mode=None):
    out = []

    def add(sev, port, title, detail="", cves=None):
        f = {"ip": host["ip"], "hostname": host["hostname"], "port": port,
             "sev": sev, "title": title, "detail": detail}
        if cves:
            f["cves"] = cves
        out.append(f)

    if host.get("site_of"):         # another name on the same address: only what depends on the name
        for p in host["ports"]:
            pid = f"{p['port']}/{p['proto']}"
            cert_findings(p["scripts"], pid, add)
            analyze_web(p, pid, p["scripts"], add, cvedb, min_cvss)
        return apply_context_escalate(dict(host, ports=[]), out, host_exposed(host["ip"], context, public))

    # --- system operacyjny ---
    os_texts = [(n, f"fingerprint OS, pewność {a}%") for n, a in host["os"][:2] if a >= 90]
    smbos = host["hostscripts"].get("smb-os-discovery")
    if smbos is not None:
        m = re.search(r"OS:\s*(.+)", smbos.get("output", ""))
        if m:
            os_texts.insert(0, (m.group(1).strip(), "smb-os-discovery"))
    for p in host["ports"]:
        if p["ostype"]:
            os_texts.append((p["ostype"], f"baner usługi {p['port']}"))
    for rx, sev, desc in EOL_OS:
        hit = next(((t, src) for t, src in os_texts if re.search(rx, t, re.I)), None)
        if hit:
            add(sev, "-", desc, f"{hit[0]} ({hit[1]})")
            break

    # --- skrypty na poziomie hosta (SMB) ---
    sp = host["hostscripts"].get("smb-protocols")
    if sp is not None and "SMBv1" in sp.get("output", ""):
        add("WYSOKIE", "445/tcp", "SMBv1 włączony",
            "Protokół podatny m.in. na EternalBlue/WannaCry – wyłącz SMB1")
    ss = host["hostscripts"].get("smb2-security-mode")
    if ss is not None and "not required" in ss.get("output", ""):
        add("ŚREDNIE", "445/tcp", "Podpisywanie SMB nie jest wymuszone",
            "Umożliwia ataki NTLM relay – wymuś podpisywanie (GPO), zwłaszcza na serwerach")

    # --- porty i usługi ---
    for p in host["ports"]:
        pid = f"{p['port']}/{p['proto']}"
        svc_str = " ".join(x for x in (p["product"], p["version"], p["extrainfo"]) if x)
        text_all = f"{p['product']} {p['version']} {p['extrainfo']}"

        if p["proto"] == "tcp" and p["port"] in RISKY_PORTS:
            sev, desc = RISKY_PORTS[p["port"]]
            add(sev, pid, desc, svc_str or p["name"])

        for prx, minv, sev, desc, excl in OUTDATED_PRODUCTS:
            if re.search(prx, p["product"], re.I) and older_than(p["version"], minv):
                if excl and re.search(excl, text_all, re.I):
                    continue
                add(sev, pid, desc, svc_str)

        for rx, minv, sev, desc in EMBEDDED:
            m = re.search(rx, text_all)
            if m and older_than(m.group(1), minv):
                add(sev, pid, desc, svc_str)

        for prx, vrx, sev, desc in KNOWN_BAD:
            if re.search(prx, p["product"], re.I) and re.search(vrx, p["version"]):
                add(sev, pid, desc, svc_str)

        sc = p["scripts"]
        if "ftp-anon" in sc and "Anonymous FTP login allowed" in sc["ftp-anon"].get("output", ""):
            add("WYSOKIE", pid, "Anonimowe logowanie FTP dozwolone", svc_str)

        cert_findings(sc, pid, add)

        if "snmp-sysdescr" in sc and sc["snmp-sysdescr"].get("output", "").strip() \
                and "ERROR" not in sc["snmp-sysdescr"].get("output", ""):
            add("WYSOKIE", pid, "SNMP odpowiada na domyślną community 'public'",
                sc["snmp-sysdescr"].get("output", "").strip()[:150])

        if "ipmi-version" in sc and sc["ipmi-version"].get("output", "").strip():
            add("ŚREDNIE", pid, "IPMI/BMC dostępny w sieci",
                "Interfejsy zarządzania (iLO/iDRAC/IPMI) powinny być w osobnym VLAN-ie")

        if "vulners" in sc:
            cves, exploit = [], False
            for t in sc["vulners"].iter("table"):
                e = {x.get("key"): x.text for x in t.findall("elem")}
                if "id" in e and "cvss" in e:
                    try:
                        score = float(e["cvss"])
                    except (TypeError, ValueError):
                        continue
                    if e.get("is_exploit") == "true":
                        exploit = True
                    if (e.get("type") or "").lower() == "cve" and score >= min_cvss:
                        cves.append((score, e["id"]))
            if cves:
                cves = sorted(set(cves), reverse=True)
                top = cves[0][0]
                sev = "KRYTYCZNE" if top >= 9 else "WYSOKIE" if top >= 7 else "ŚREDNIE" if top >= 4 else "NISKIE"
                detail = f"{svc_str} — {len(cves)} CVE, max CVSS {top}: " + \
                         ", ".join(f"{i} ({s})" for s, i in cves[:5])
                if exploit:
                    detail += " — istnieją publiczne exploity"
                add(sev, pid, "Znane podatności dla wykrytej wersji", detail,
                    cves=cve_rows([{"id": i, "score": s} for s, i in cves], cvedb))

        analyze_web(p, pid, sc, add, cvedb, min_cvss)

        if cvedb is not None and p.get("cpe"):
            try:
                hits = cvedb.lookup(p.get("cpe", []), p["version"])
            except Exception:  # noqa: BLE001
                hits = []
            add_local_cve_findings(add, pid, svc_str, hits, min_cvss)
    # public_mode=True – stary parametr (zgodność): znaczy „auto” (eskaluj gdzie adres publiczny)
    if public_mode is not None and context == "auto" and not public_mode:
        public = False
    apply_context_escalate(host, out, host_exposed(host["ip"], context, public))
    return out


ADMIN_RX = re.compile(r"admin|login|phpmyadmin|manager|webmin|jenkins|cpanel|plesk|console", re.I)
# zwykłe strony logowania/konta użytkownika (portal klienta) – nie panel administracyjny
LOGIN_PAGE_RX = re.compile(r"^/(login|logon|signin|sign-in|account|accounts|user|users|register|auth|"
                           r"profile|my-?account|open|tickets|view)(\.\w{2,5})?/?$", re.I)


def _out(el):
    return (el.get("output") or "").strip() if el is not None else ""


def analyze_web(p, pid, sc, add, cvedb, min_cvss):
    """Znaleziska ze skryptów TLS / HTTP / WordPress (o ile zostały uruchomione)."""
    # --- TLS
    el = sc.get("ssl-enum-ciphers")
    if el is not None:
        protos = [t.get("key") for t in el.findall("table") if (t.get("key") or "").startswith(("SSL", "TLS"))]
        ssl_old = [x for x in protos if x.startswith("SSL")]
        tls_old = [x for x in protos if x in ("TLSv1.0", "TLSv1.1")]
        if ssl_old:
            add("WYSOKIE", pid, "TLS: włączony przestarzały SSL", ", ".join(ssl_old))
        if tls_old:
            add("ŚREDNIE", pid, "TLS: włączone przestarzałe wersje TLS 1.0/1.1", ", ".join(tls_old))
        if protos and "TLSv1.3" not in protos:
            add("NISKIE", pid, "TLS: brak obsługi TLS 1.3", "obsługiwane: " + ", ".join(protos))
        least = el.find("elem[@key='least strength']")
        grade = (least.text or "").strip() if least is not None else ""
        if grade in ("C", "D", "E", "F"):
            warns = sorted({(w.text or "").strip() for t in el.iter("table") if t.get("key") == "warnings"
                            for w in t.findall("elem") if w.text})
            weak = []
            for t in el.iter("table"):
                n, st = t.find("elem[@key='name']"), t.find("elem[@key='strength']")
                if n is not None and st is not None and (st.text or "") >= "C":
                    weak.append(n.text)
            detail = "; ".join(warns)
            if weak:
                detail += (" — " if detail else "") + f"{len(weak)} słabych szyfrów, np. " + ", ".join(sorted(set(weak))[:3])
            add("ŚREDNIE" if grade == "C" else "WYSOKIE", pid, f"TLS: słabe szyfry (ocena {grade})", detail)
    hb = _out(sc.get("ssl-heartbleed"))
    if "VULNERABLE" in hb and "NOT VULNERABLE" not in hb:
        add("KRYTYCZNE", pid, "TLS: podatność Heartbleed", "serwer zwraca fragmenty pamięci (CVE-2014-0160)")

    # --- HTTP
    is_tls = p["tunnel"] == "ssl" or p["name"] in ("https", "https-alt") or "ssl-cert" in sc
    sh = sc.get("http-security-headers")
    if sh is not None and is_tls:
        present = {t.get("key") for t in sh.findall("table")}
        missing = []
        if "Strict_Transport_Security" not in present or "HSTS not configured" in _out(sh):
            missing.append("Strict-Transport-Security (HSTS)")
        for key, label in [("Content_Security_Policy", "Content-Security-Policy"),
                           ("X_Frame_Options", "X-Frame-Options"),
                           ("X_Content_Type_Options", "X-Content-Type-Options")]:
            if key not in present:
                missing.append(label)
        if missing:
            add("NISKIE", pid, "HTTP: brak nagłówków bezpieczeństwa", ", ".join(missing))
    title = _out(sc.get("http-title"))
    if title and not is_tls and "redirect to https" not in title.lower():
        add("NISKIE", pid, "HTTP: strona dostępna bez szyfrowania", f"tytuł: {title[:80]}")
    git = sc.get("http-git")
    if git is not None and _out(git) and not _out(git).startswith("ERROR"):
        add("WYSOKIE", pid, "HTTP: repozytorium .git dostępne z sieci",
            ", ".join(t.get("key") for t in git.findall("table")) or _out(git)[:120])
    cb = _out(sc.get("http-config-backup"))
    if cb and not cb.startswith("ERROR"):
        add("WYSOKIE", pid, "HTTP: kopie plików konfiguracyjnych dostępne z sieci", " ".join(cb.split())[:200])
    hm = sc.get("http-methods")
    if hm is not None:
        risky = hm.find("table[@key='Potentially risky methods']")
        names = [e.text for e in risky.findall("elem")] if risky is not None else []
        if names:
            add("ŚREDNIE", pid, "HTTP: niebezpieczne metody (PUT/DELETE/TRACE…)", ", ".join(names))
    if "Potentially OPEN proxy" in _out(sc.get("http-open-proxy")):
        add("WYSOKIE", pid, "HTTP: otwarte proxy", "serwer pośredniczy w ruchu do dowolnych adresów")
    enum = _out(sc.get("http-enum"))
    if enum:
        admin, status, backup, login = set(), set(), set(), set()
        for path, desc in re.findall(r"^\s*(/\S*): (.+)$", enum, re.M):
            low = (path + " " + desc).lower()
            if "traversal" in low or "%2e" in low or "wordpress version" in low or "git folder" in low:
                continue
            if "server-status" in low or "server-info" in low:
                status.add(path)
            elif re.search(r"backup|\.bak\b|\.old\b|\.sql\b", low):
                backup.add(f"{path} ({desc})")
            elif LOGIN_PAGE_RX.match(path):
                login.add(path)
            elif ADMIN_RX.search(low):
                admin.add(f"{path} ({desc.rstrip('.')})")
        if login:
            add("INFO", pid, "HTTP: strona logowania użytkowników",
                ", ".join(sorted(login)) + " – zwykła strona logowania/konta (np. portal klienta), nie panel "
                "administracyjny. W porządku, jeśli ma być publiczna.")
        if admin:
            add("ŚREDNIE", pid, "HTTP: panel administracyjny lub logowania dostępny z sieci", ", ".join(sorted(admin)))
        if status:
            add("ŚREDNIE", pid, "HTTP: strona statusu serwera dostępna", ", ".join(sorted(status)))
        if backup:
            add("WYSOKIE", pid, "HTTP: pliki kopii zapasowych dostępne z sieci", ", ".join(sorted(backup)))

    # --- WordPress
    wp_ver = None
    m = re.search(r"WordPress\s+([\d.]+)", _out(sc.get("http-generator"))) or \
        re.search(r"WordPress version: ([\d.]+)", enum)
    if m:
        wp_ver = m.group(1).rstrip(".")
        add("INFO", pid, "WordPress wykryty", f"wersja {wp_ver}")
        if cvedb is not None:
            try:
                hits = cvedb.lookup([f"cpe:/a:wordpress:wordpress:{wp_ver}"], wp_ver)
            except Exception:  # noqa: BLE001
                hits = []
            add_local_cve_findings(add, pid, f"WordPress {wp_ver}", hits, min_cvss)
    wpe = sc.get("http-wordpress-enum")
    if wpe is not None:
        items = []
        for t in wpe.findall("table"):
            name = t.findtext("elem[@key='name']") or t.get("key")
            ver = t.findtext("elem[@key='installation_version']") or ""
            cat = t.findtext("elem[@key='category']") or ""
            items.append((cat, name, ver.strip()))
        if items:
            add("INFO", pid, "WordPress: wykryte wtyczki i motywy",
                ", ".join(f"{n} {v}".strip() + (" (motyw)" if c == "themes" else "") for c, n, v in items))
        if cvedb is not None and hasattr(cvedb, "lookup_product"):
            for cat, name, ver in items:
                if not ver:
                    continue
                try:
                    hits = cvedb.lookup_product(name.replace("-", "_"), ver)
                except Exception:  # noqa: BLE001
                    hits = []
                kind = "motyw" if cat == "themes" else "wtyczka"
                add_local_cve_findings(add, pid, f"{kind} {name} {ver} (dopasowanie po nazwie)", hits, min_cvss)
    users = re.findall(r"Username found: (\S+)", _out(sc.get("http-wordpress-users")))
    if users:
        add("ŚREDNIE", pid, "WordPress: można wyliczyć nazwy użytkowników", ", ".join(users[:10]))


def add_local_cve_findings(add, pid, svc_str, hits, min_cvss):
    """Znaleziska z lokalnej bazy CVE (NVD + CISA KEV + EPSS)."""
    def ep(h):
        return f", EPSS {h['epss'] * 100:.0f}%" if h.get("epss") is not None else ""

    kev = sorted((h for h in hits if h["kev"]), key=lambda h: -(h["score"] or 0))
    rest = [h for h in hits if not h["kev"] and (h["score"] or 0) >= min_cvss]
    rest.sort(key=lambda h: (-(h.get("epss") or 0), -(h["score"] or 0)))
    if kev:
        rans = any(h["ransomware"] for h in kev)
        add("KRYTYCZNE", pid, "Podatność aktywnie wykorzystywana przez atakujących (CISA KEV)",
            f"{svc_str} — " + ", ".join(f"{h['id']} (CVSS {h['score'] or '?'}{ep(h)})" for h in kev[:5])
            + (" — używana w kampaniach ransomware" if rans else ""), cves=cve_rows(kev))
    if rest:
        top = max(h["score"] or 0 for h in rest)
        sev = "KRYTYCZNE" if top >= 9 else "WYSOKIE" if top >= 7 else "ŚREDNIE" if top >= 4 else "NISKIE"
        add(sev, pid, "Znane podatności dla wykrytej wersji",
            f"{svc_str} — {len(rest)} CVE, max CVSS {top}: "
            + ", ".join(f"{h['id']} (CVSS {h['score']}{ep(h)})" for h in rest[:5]), cves=cve_rows(rest))


def jslib_findings(add, pid, lib_str, hits, min_cvss):
    """Znalezisko dla przestarzałej biblioteki JS (CVE z lokalnej bazy, jak dla usług)."""
    def ep(h):
        return f", EPSS {h['epss'] * 100:.0f}%" if h.get("epss") is not None else ""

    kev = sorted((h for h in hits if h["kev"]), key=lambda h: -(h["score"] or 0))
    rest = [h for h in hits if not h["kev"] and (h["score"] or 0) >= min_cvss]
    rest.sort(key=lambda h: (-(h.get("epss") or 0), -(h["score"] or 0)))
    pool = kev + rest
    if not pool:
        return
    top = max(h["score"] or 0 for h in pool)
    sev = "KRYTYCZNE" if (kev or top >= 9) else "WYSOKIE" if top >= 7 else "ŚREDNIE" if top >= 4 else "NISKIE"
    tag = " — aktywnie wykorzystywana (CISA KEV)" if kev else ""
    add(sev, pid, "Przestarzała biblioteka JS z podatnościami",
        f"{lib_str} — {len(pool)} CVE, max CVSS {top}{tag}: "
        + ", ".join(f"{h['id']} (CVSS {h['score'] or '?'}{ep(h)})" for h in pool[:5]), cves=cve_rows(pool))



# ---------------------------------------------------------------------------
# Raporty
# ---------------------------------------------------------------------------
ANSI = {"KRYTYCZNE": "\033[1;35m", "WYSOKIE": "\033[1;31m", "ŚREDNIE": "\033[33m",
        "NISKIE": "\033[36m", "INFO": "\033[37m"}


def print_summary(findings, hosts):
    color = sys.stdout.isatty() and os.name != "nt"
    rst = "\033[0m" if color else ""
    print("\n" + "=" * 70)
    print(f" Hosty aktywne: {len(hosts)}   Znaleziska: {len(findings)}")
    for s in SEV:
        n = sum(1 for f in findings if f["sev"] == s)
        if n:
            print(f"   {(ANSI[s] if color else '')}{s:<10}{rst} {n}")
    print("=" * 70)
    for f in findings:
        if SEV_RANK[f["sev"]] <= 1:
            c = ANSI[f["sev"]] if color else ""
            print(f" {c}[{f['sev']}]{rst} {f['ip']:<15} {f['port']:<9} {f['title']}")


def write_html(path, findings, hosts, meta):
    from netaudit_report import write_html as _w
    _w(path, findings, hosts, meta)


def write_host_html(path, entry):
    from netaudit_report import write_host_html as _w
    entry = dict(entry, app_version=VERSION)
    _w(path, entry)


# ---------------------------------------------------------------------------
def main():
    import builtins
    import netaudit_i18n as i18n
    if "--lang" in sys.argv[:-1]:
        i18n.set_lang(sys.argv[sys.argv.index("--lang") + 1])
    T = i18n.T
    globals()["print"] = lambda *x, **k: builtins.print(*[T(v) if isinstance(v, str) else v for v in x], **k)
    ap = argparse.ArgumentParser(description=T("Prosty audyt bezpieczeństwa sieci LAN (nmap)."))
    _add = ap.add_argument

    def _add_tr(*a, **k):
        for key in ("help", "metavar"):
            if isinstance(k.get(key), str):
                k[key] = T(k[key])
        return _add(*a, **k)
    ap.add_argument = _add_tr
    ap.add_argument("--lang", choices=["pl", "en"], help="język / language")
    ap.add_argument("--version", action="version", version=f"NetAudit {VERSION}")
    ap.add_argument("targets", nargs="*", help="np. 192.168.1.0/24, 10.0.0.1-50, host.firma.local")
    ap.add_argument("-p", "--ports", help="lista portów TCP (domyślnie --top-ports)")
    ap.add_argument("--top-ports", type=int, default=1000, help="ile najpopularniejszych portów (domyślnie 1000)")
    ap.add_argument("--exclude", help="adresy do pominięcia, np. 192.168.1.1,192.168.1.5")
    ap.add_argument("--context", choices=["auto", "internet", "lan"], default="auto",
                    help="kontekst oceny wag: auto (wg adresu), internet (wszystko jak wystawione), "
                         "lan (sieć wewnętrzna – niższe wagi za samą ekspozycję)")
    ap.add_argument("--cve", action="store_true", help="dopasuj CVE z lokalnej bazy (offline, patrz --update-cve-db)")
    ap.add_argument("--update-cve-db", action="store_true", help="pobierz/zaktualizuj lokalną bazę CVE i zakończ")
    ap.add_argument("--vulners", action="store_true", help="(niezalecane) CVE przez API vulners.com – wysyła listę oprogramowania na zewnątrz")
    ap.add_argument("--min-cvss", type=float, default=7.0, help="próg CVSS dla vulners (domyślnie 7.0)")
    ap.add_argument("--udp", action="store_true", help="sprawdź też SNMP i IPMI po UDP (wymaga roota)")
    ap.add_argument("--no-os", action="store_true", help="pomiń wykrywanie systemu operacyjnego")
    ap.add_argument("-T", "--timing", default="4", choices=list("012345"), help="szybkość nmapa (domyślnie 4)")
    ap.add_argument("-o", "--output", help="prefiks plików raportu (domyślnie raport_RRRRMMDD_GGMM)")
    ap.add_argument("--from-xml", nargs="+", metavar="PLIK", help="nie skanuj, tylko przeanalizuj gotowe XML z nmapa")
    a = ap.parse_args()

    if a.update_cve_db:
        import netaudit_cvedb as cdb
        def prog(text, frac):
            print(f"\r  {text[:70]:<70}" + (f" {frac * 100:3.0f}%" if frac is not None else "    "), end="", flush=True)
        try:
            i = cdb.update(progress=prog, log=lambda m: print("\n[+] " + m))
        except KeyboardInterrupt:
            sys.exit("\n[!] Przerwano – poprzednia baza pozostała bez zmian.")
        print(f"\n[+] Baza CVE: {i['cves']} CVE, {i['kev']} w KEV, {i['size_mb']:.0f} MB")
        return
    if not a.targets and not a.from_xml:
        ap.error("podaj cel skanowania (np. 192.168.1.0/24) albo --from-xml")

    prefix = a.output or T("raport_") + dt.datetime.now().strftime("%Y%m%d_%H%M")
    hosts = {}

    if a.from_xml:
        for f in a.from_xml:
            parse_nmap_xml(f, hosts)
    else:
        if not shutil.which("nmap"):
            sys.exit("[!] Nie znaleziono nmap w PATH. Zainstaluj: apt install nmap / https://nmap.org/download")
        admin = is_admin()
        if not admin:
            print("[i] Brak uprawnień roota/Administratora – pomijam wykrywanie OS i UDP.")

        scripts = NSE_TCP + (["vulners"] if a.vulners else [])
        tmpdir = tempfile.mkdtemp(prefix="netaudit_")
        tcp_xml = os.path.join(tmpdir, "tcp.xml")
        cmd = ["nmap", "-sV", f"-T{a.timing}", "--open", "--stats-every", "60s",
               "--script", ",".join(scripts), "-oX", tcp_xml]
        if a.vulners:
            cmd += ["--script-args", f"mincvss={a.min_cvss}"]
        cmd += ["-p", a.ports] if a.ports else ["--top-ports", str(a.top_ports)]
        if admin and not a.no_os:
            cmd += ["-O", "--osscan-limit"]
        if a.exclude:
            cmd += ["--exclude", a.exclude]
        run_nmap(cmd + a.targets)
        parse_nmap_xml(tcp_xml, hosts)

        if a.udp and admin:
            udp_xml = os.path.join(tmpdir, "udp.xml")
            ucmd = ["nmap", "-sU", "-sV", "-p", "161,623", f"-T{a.timing}", "--open",
                    "--script", ",".join(NSE_UDP), "-oX", udp_xml]
            if a.exclude:
                ucmd += ["--exclude", a.exclude]
            run_nmap(ucmd + a.targets)
            parse_nmap_xml(udp_xml, hosts)
        print(f"[i] Surowe wyniki nmapa: {tmpdir}")

    cvedb = None
    if a.cve:
        import netaudit_cvedb as cdb
        if cdb.CveDB.available():
            cvedb = cdb.CveDB()
        else:
            print("[!] Brak lokalnej bazy CVE – uruchom najpierw: python3 netaudit.py --update-cve-db")
    findings = []
    ctx = getattr(a, "context", "auto")
    for h in web_views(hosts).values():
        findings += analyze(h, a.min_cvss, cvedb, context=ctx)
    if ctx == "lan":
        soften_lan(findings)
    findings.sort(key=lambda f: (SEV_RANK[f["sev"]], f["ip"], str(f["port"])))

    print_summary(findings, hosts)
    meta = {"date": dt.datetime.now().strftime("%Y-%m-%d %H:%M"), "targets": a.targets or a.from_xml,
            "app_version": VERSION}
    html = prefix + ".html" if a.output else i18n.html_name(prefix)      # a name given by the user stays as it is
    write_html(html, findings, hosts, meta)
    with open(prefix + ".json", "w", encoding="utf-8") as fh:
        json.dump({"meta": meta, "findings": findings,
                   "hosts": [{k: v for k, v in h.items() if k not in ("hostscripts", "sites")} |
                             {"ports": [{k: v for k, v in p.items() if k != "scripts"} for p in h["ports"]]}
                             for h in hosts.values()]},
                  fh, ensure_ascii=False, indent=2)
    print(f"\n[+] Raport: {html}  |  {prefix}.json")


if __name__ == "__main__":
    main()
