# -*- coding: utf-8 -*-
"""
Rozpoznawanie produktów tak, jak robią to atakujący.

Atakujący nie potrzebuje numeru wersji: rozpoznaje produkt (Synology DSM, FortiGate, Exchange…)
po stronie logowania, nagłówkach i charakterystycznych ścieżkach, a potem próbuje znanych exploitów.
Ten moduł robi to samo dla stron WWW wykrytych przez nmapa i ocenia:
  • czy produkt w ogóle powinien być widoczny z tego miejsca (panel NAS-a w internecie),
  • czy producent ma luki z katalogu CISA KEV (aktywnie wykorzystywane) – także bez znajomości wersji,
  • czy wersja (jeśli da się ją odczytać bez logowania) ma znane CVE albo jest po końcu wsparcia.

Na każdą stronę WWW wysyłane są 1–3 zapytania (strona główna + ewentualnie jedno pobranie wersji).
Opcjonalnie: dane Shodan InternetDB dla adresów publicznych – to, co widzą masowe skanery.
"""
import concurrent.futures as cf
import ipaddress
import json
import re
import shlex
import ssl
import string
import threading
import urllib.error
from urllib.parse import quote, urljoin, urlsplit, urlunsplit
import urllib.request

from netaudit_cvedb import cve_rows

UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"
I = re.I

# kind: nas / mgmt / vpn / mail / camera / app – decyduje o ocenie samego wystawienia do internetu
RULES = [
    dict(id="synology-dsm", name="Synology DiskStation Manager (DSM)", vendor="synology",
         products=["diskstation_manager"], part="o", kind="nas", eol="synology-dsm",
         match=[("body", r"\bwebman/|SYNO\.SDS\.|synoSDSjslib|Synology DiskStation|SYNO\.API\.Auth"),
                ("title", r"^Synology")],
         # publiczne API DSM odpowiada bez logowania – tak samo rozpoznają NAS-y skanery atakujących
         probe_detect=("/webapi/query.cgi?api=SYNO.API.Info&version=1&method=query&query=SYNO.API.Auth",
                       r'"SYNO\.API\.Auth"'),
         version=[("body", r'"(?:fullversion|version)"\s*:\s*"(\d+\.\d+(?:\.\d+)?-\d{5}(?:-\d+)?)"')]),
    dict(id="qnap", name="QNAP QTS / QuTS hero", vendor="qnap", products=["qts", "quts_hero"], part="o",
         kind="nas", eol="qnap-qts",
         match=[("title", r"QTS|QNAP|QuTS"), ("body", r"/cgi-bin/(?:QTS|login)\.cgi|qts_desktop|QNAP Turbo NAS")],
         probe=("/cgi-bin/authLogin.cgi", r"<version><!\[CDATA\[([\d.]+)\]\]></version>")),
    dict(id="mikrotik", name="MikroTik RouterOS", vendor="mikrotik", products=["routeros"], part="o",
         kind="mgmt", eol="mikrotik",
         match=[("body", r"RouterOS router configuration page|/webfig/|RouterOS v\d|mikrotik\.com/.*routeros"),
                ("title", r"RouterOS|MikroTik")],
         version=[("body", r"RouterOS v?(\d+\.\d+(?:\.\d+)?)")]),
    dict(id="fortinet", name="Fortinet FortiGate (FortiOS)", vendor="fortinet", products=["fortios"], part="o",
         kind="vpn", eol="fortios",
         match=[("body", r"/remote/login|fgt_lang|ftnt-fortinet|FortiGate|/remote/fgt"),
                ("server", r"^xxxxxxxx-xxxxx$")]),
    dict(id="ivanti", name="Ivanti Connect Secure (Pulse Secure)", vendor=None,
         products=["connect_secure", "pulse_connect_secure", "policy_secure"], part="a", kind="vpn",
         match=[("body", r"/dana-na/|Ivanti Connect Secure|Pulse Connect Secure|dana-cached")]),
    dict(id="citrix", name="Citrix NetScaler ADC / Gateway", vendor=None,
         products=["netscaler_application_delivery_controller", "netscaler_gateway",
                   "application_delivery_controller_firmware"], part="a", kind="vpn",
         match=[("body", r"/vpn/index\.html|NetScaler|Citrix Gateway|/logon/LogonPoint")]),
    dict(id="paloalto", name="Palo Alto GlobalProtect (PAN-OS)", vendor="paloaltonetworks",
         products=["pan-os"], part="o", kind="vpn", eol="panos",
         match=[("body", r"global-protect|GlobalProtect")]),
    dict(id="sonicwall", name="SonicWall", vendor="sonicwall", products=None, part="o", kind="vpn",
         match=[("body", r"SonicWall|sonicui|/cgi-bin/welcome"), ("server", r"SonicWALL")]),
    dict(id="cisco-asa", name="Cisco ASA / AnyConnect (WebVPN)", vendor=None,
         products=["adaptive_security_appliance_software", "firepower_threat_defense"], part="a", kind="vpn",
         match=[("body", r"/\+CSCOE\+/|CSCOE|webvpn")]),
    dict(id="checkpoint", name="Check Point (brama VPN)", vendor="checkpoint", products=None, part="o",
         kind="vpn", match=[("body", r"Check Point SSL|/sslvpn/|cp_portal|CheckPoint")]),
    dict(id="f5", name="F5 BIG-IP", vendor="f5", products=None, part="a", kind="mgmt",
         match=[("body", r"BIG-IP|/tmui/|F5 Networks")]),
    dict(id="exchange", name="Microsoft Exchange (Outlook Web App)", vendor=None, products=["exchange_server"],
         part="a", kind="mail", special="exchange", kev_always=True,
         discover=("server", r"Microsoft-IIS", "/owa/auth/logon.aspx"),
         match=[("hdr:x-owa-version", r"."), ("body", r"/owa/auth/|Outlook Web App|OwaPage")],
         version=[("hdr:x-owa-version", r"(\d+\.\d+\.\d+(?:\.\d+)?)"),
                  ("body", r"/owa/(?:auth/)?(\d{2}\.\d+\.\d+(?:\.\d+)?)/")]),
    dict(id="sharepoint", name="Microsoft SharePoint", vendor=None,
         products=["sharepoint_server", "sharepoint_enterprise_server"], part="a", kind="app", kev_always=True,
         match=[("hdr:microsoftsharepointteamservices", r".")],
         version=[("hdr:microsoftsharepointteamservices", r"([\d.]+)")]),
    dict(id="esxi", name="VMware ESXi", vendor="vmware", products=["esxi"], part="o", kind="mgmt", eol="esxi",
         match=[("body", r"VMware ESXi|ID_EESX_Welcome|esxUiApp")]),
    dict(id="vcenter", name="VMware vCenter Server", vendor="vmware", products=["vcenter_server"], part="a",
         kind="mgmt", eol="vcenter", match=[("body", r"vSphere Client|VMware vCenter|ID_VC_Welcome")]),
    dict(id="proxmox", name="Proxmox VE", vendor="proxmox", products=["virtual_environment"], part="a",
         kind="mgmt", eol="proxmox-ve", match=[("body", r"Proxmox Virtual Environment|pve-manager|proxmoxlib")]),
    dict(id="pfsense", name="pfSense", vendor="netgate", products=["pfsense"], part="a", kind="mgmt",
         eol="pfsense", match=[("body", r"pfSense")]),
    dict(id="opnsense", name="OPNsense", vendor="opnsense", products=["opnsense"], part="a", kind="mgmt",
         eol="opnsense", match=[("body", r"OPNsense")]),
    dict(id="webmin", name="Webmin", vendor="webmin", products=["webmin"], part="a", kind="mgmt",
         match=[("server", r"MiniServ"), ("title", r"Webmin")], version=[("server", r"MiniServ/([\d.]+)")]),
    dict(id="hikvision", name="Hikvision (kamera / rejestrator)", vendor="hikvision", products=None, part="o",
         kind="camera", match=[("body", r"Hikvision|/doc/page/login\.asp"), ("server", r"DNVRS-Webs|App-webs|Hikvision")]),
    dict(id="unifi", name="Ubiquiti UniFi", vendor="ui", products=["unifi_network_application"], part="a",
         kind="mgmt", match=[("title", r"UniFi"), ("body", r"UniFi Network|UniFi OS")]),
    dict(id="phpmyadmin", name="phpMyAdmin", vendor="phpmyadmin", products=["phpmyadmin"], part="a", kind="mgmt",
         eol="phpmyadmin", match=[("title", r"phpMyAdmin")], version=[("body", r"[?&]v=(\d+\.\d+\.\d+)")]),
    dict(id="nextcloud", name="Nextcloud", vendor="nextcloud", products=["nextcloud_server"], part="a", kind="app",
         eol="nextcloud", match=[("body", r"nextcloud")],
         probe=("/status.php", r'"versionstring"\s*:\s*"([\d.]+)"')),
    dict(id="owncloud", name="ownCloud", vendor="owncloud", products=["owncloud"], part="a", kind="app",
         match=[("body", r"owncloud")], probe=("/status.php", r'"versionstring"\s*:\s*"([\d.]+)"')),
    dict(id="confluence", name="Atlassian Confluence", vendor="atlassian",
         products=["confluence_server", "confluence_data_center", "confluence"], part="a", kind="app",
         eol="confluence", match=[("body", r'com-atlassian-confluence|confluence-base-url|Atlassian Confluence')],
         version=[("body", r'name="ajs-version-number" content="([\d.]+)"')]),
    dict(id="jira", name="Atlassian Jira", vendor="atlassian",
         products=["jira_server", "jira_data_center", "jira", "jira_software_data_center"], part="a", kind="app",
         eol="jira-software", match=[("body", r'content="JIRA"|Atlassian Jira|jira\.webresources')],
         version=[("body", r'name="ajs-version-number" content="([\d.]+)"')]),
    dict(id="grafana", name="Grafana", vendor="grafana", products=["grafana"], part="a", kind="app",
         eol="grafana", match=[("title", r"Grafana"), ("body", r"grafana-app|grafanaBootData")],
         probe=("/api/health", r'"version"\s*:\s*"([\d.]+)"')),
    dict(id="jenkins", name="Jenkins", vendor="jenkins", products=["jenkins"], part="a", kind="mgmt",
         eol="jenkins", match=[("hdr:x-jenkins", r"."), ("title", r"Jenkins")],
         version=[("hdr:x-jenkins", r"([\d.]+)")]),
    dict(id="gitlab", name="GitLab", vendor="gitlab", products=["gitlab"], part="a", kind="app", eol="gitlab",
         match=[("body", r"gitlab-logo|content=\"GitLab\"|gon\.gitlab_url")]),
    dict(id="gitea", name="Gitea", vendor="gitea", products=["gitea"], part="a", kind="app", eol="gitea",
         match=[("body", r"Powered by Gitea")], version=[("body", r"Gitea Version:\s*([\d.]+)")]),
    dict(id="roundcube", name="Roundcube Webmail", vendor="roundcube", products=["webmail"], part="a", kind="mail",
         eol="roundcube", match=[("body", r"roundcube|rcmail")],
         version=[("body", r'"rcversion"\s*:\s*(\d+)')], transform="rcversion"),
    dict(id="zimbra", name="Zimbra Collaboration", vendor=None,
         products=["zimbra_collaboration_suite", "zimbra_collaboration"], part="a", kind="mail",
         match=[("body", r"Zimbra Web Client|zimbraMail|Zimbra Collaboration")]),
    dict(id="tomcat", name="Apache Tomcat", vendor="apache", products=["tomcat"], part="a", kind="app",
         eol="tomcat", match=[("body", r"Apache Tomcat")], version=[("body", r"Apache Tomcat/(\d+\.\d+\.\d+)")]),
    dict(id="kibana", name="Kibana", vendor="elastic", products=["kibana"], part="a", kind="app", eol="kibana",
         match=[("hdr:kbn-version", r"."), ("title", r"Kibana")], version=[("hdr:kbn-version", r"([\d.]+)")]),
    dict(id="elasticsearch", name="Elasticsearch", vendor="elastic", products=["elasticsearch"], part="a",
         kind="app", eol="elasticsearch", match=[("body", r'"cluster_name"\s*:')],
         version=[("body", r'"number"\s*:\s*"([\d.]+)"')]),
    dict(id="solr", name="Apache Solr", vendor="apache", products=["solr"], part="a", kind="app", eol="solr",
         match=[("body", r"Solr Admin")],
         probe=("/solr/admin/info/system?wt=json", r'"solr-spec-version"\s*:\s*"([\d.]+)')),
    dict(id="zabbix", name="Zabbix", vendor="zabbix", products=["zabbix"], part="a", kind="mgmt", eol="zabbix",
         match=[("title", r"Zabbix")], version=[("body", r"Zabbix (\d+\.\d+\.\d+)")]),
    dict(id="moodle", name="Moodle", vendor="moodle", products=["moodle"], part="a", kind="app", eol="moodle",
         match=[("body", r"M\.cfg\s*=\s*\{|/theme/image\.php/|moodle-core")]),
    dict(id="drupal", name="Drupal", vendor="drupal", products=["drupal"], part="a", kind="app", eol="drupal",
         match=[("hdr:x-generator", r"Drupal"), ("body", r'content="Drupal')],
         version=[("hdr:x-generator", r"Drupal (\d+(?:\.\d+)*)")]),
    dict(id="osticket", name="osTicket", vendor="osticket", products=["osticket"], part="a", kind="app",
         match=[("hdr:set-cookie", r"OSTSESSID"), ("body", r"osTicket|/scp/login\.php|Support Ticket System")],
         version=[("body", r"osTicket\s+(?:v)?(\d+\.\d+(?:\.\d+)?)")]),
    dict(id="joomla", name="Joomla!", vendor="joomla", products=["joomla\\!"], part="a", kind="app", eol="joomla",
         match=[("body", r'content="Joomla!')]),
]
RULES_BY_ID = {r["id"]: r for r in RULES}

# Wbudowane daty końca wsparcia (zapas, gdy w bazie nie ma danych z endoflife.date)
FALLBACK_EOL = {
    "synology-dsm": [("6.2", "2024-10-01", ""), ("7.0", "true", ""), ("7.1", "2025-06-30", "7.1.1-42962-9")],
    "esxi": [("6.5", "2022-10-15", ""), ("6.7", "2022-10-15", ""), ("7.0", "2025-10-02", "")],
    "vcenter": [("6.5", "2022-10-15", ""), ("6.7", "2022-10-15", ""), ("7.0", "2025-10-02", "")],
}

KIND_EXPOSED = {
    "nas": ("WYSOKIE", "Panel NAS-a dostępny z internetu",
            "NAS-y są masowo skanowane i atakowane przez grupy ransomware; panel powinien być dostępny tylko przez VPN."),
    "mgmt": ("WYSOKIE", "Panel zarządzania dostępny z internetu",
             "Panele zarządzania (routery, wirtualizacja, firewalle) są stałym celem ataków; udostępniaj je tylko przez VPN."),
    "camera": ("WYSOKIE", "Kamera lub rejestrator dostępny z internetu",
               "Kamery i rejestratory mają długą historię krytycznych luk i rzadko dostają poprawki."),
    "vpn": ("ŚREDNIE", "Brama VPN dostępna z internetu",
            "Bramy VPN muszą być publiczne, ale to obecnie najczęściej atakowany typ urządzeń – aktualizuj je natychmiast "
            "po każdym biuletynie producenta."),
    "mail": ("ŚREDNIE", "Serwer poczty WWW dostępny z internetu",
             "Webmaile (Exchange, Zimbra, Roundcube) są regularnie celem exploitów – wymagają bieżących poprawek."),
}


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------
def _ctx():
    c = ssl.create_default_context()
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE
    try:
        c.set_ciphers("DEFAULT:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    try:
        c.minimum_version = ssl.TLSVersion.TLSv1
    except (ValueError, AttributeError):
        pass
    return c


REDIRECTS = (301, 302, 303, 307, 308)
MAX_REDIRECTS = 5        # po tylu przejściach oddajemy ostatnie przekierowanie, żeby dalsze testy strony się odbyły


def _origin(url):
    """Jeden punkt HTTP(S), bez danych logowania i niejednoznacznych postaci adresu."""
    if not url or len(url) > 8192 or "\\" in url or any(ord(c) <= 32 or ord(c) == 127 for c in url):
        return None
    try:
        u = urlsplit(url)
        if (u.scheme not in ("http", "https") or not u.hostname or not u.netloc.isascii()
                or "@" in u.netloc or "%" in u.netloc or u.port == 0):
            return None
        return u.scheme, u.hostname, u.port or (443 if u.scheme == "https" else 80)
    except ValueError:
        return None


def _local_url(base, ref):
    """Zasoby i przekierowania muszą zachować protokół, host i port strony."""
    if not ref or len(ref) > 4096:
        return None
    try:
        url = urljoin(base, ref)
        target = _origin(url)
        if not target or target != _origin(base):
            return None
        u = urlsplit(url)
        return urlunsplit((u.scheme, urlsplit(base).netloc, u.path or "/", u.query, ""))
    except ValueError:
        return None


def _host_name(name):
    """Nazwa lub adres IP w jednej postaci, albo None, gdy to nie jest poprawna nazwa hosta.
    Nazwa trafia do podpowiedzi „dodaj do celów”, więc nie może udawać zakresu adresów (np. 10.0.0.1-254)."""
    name = (name or "").lower().rstrip(".")
    try:
        return str(ipaddress.ip_address(name))
    except ValueError:
        ok = len(name) <= 253 and all(re.fullmatch(r"[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?", p) for p in name.split("."))
        last = name.rsplit(".", 1)[-1]
        ok = ok and re.search(r"[a-z]", last) and not re.fullmatch(r"0x[0-9a-f]*", last)
        return name if ok else None


def encode_url(ref, encoding="utf-8"):
    """Odnośnik bez spacji na brzegach; znaki spoza ASCII i spacje zakodowane tak, jak robi to przeglądarka."""
    return quote(re.sub(r"[\t\r\n]", "", ref).strip(" \f"), safe=string.punctuation, encoding=encoding, errors="replace")


def _location(headers):
    """Pierwszy nagłówek Location (http.client odczytuje nagłówki jako ISO-8859-1)."""
    return encode_url(headers.get("Location") or "", "iso-8859-1")


def redirect_target(resp):
    """Adres spoza strony, na który kieruje odpowiedź: (protokół, host, port) albo None.
    Nagłówek Location pochodzi od badanego serwera, więc ścieżka, parametry i dane logowania są pomijane."""
    ref = resp["headers"].get("location")
    if resp["status"] not in REDIRECTS or not ref:
        return None
    try:
        target = _origin(urljoin(resp["url"], ref))
    except ValueError:
        return None
    if not target or target == _origin(resp["url"]):
        return None
    host = _host_name(target[1])
    return (target[0], host, target[2]) if host else None


def _origin_text(target):
    scheme, host, port = target
    default = port == (443 if scheme == "https" else 80)
    return f"{scheme}://" + (f"[{host}]" if ":" in host else host) + ("" if default else f":{port}")


def shell_url(url):
    """Adres jako jeden argument polecenia do wklejenia w terminalu. Nazwę pliku ustala badany serwer, dlatego apostrofy,
    odwrotne ukośniki, spacje i znaki sterujące są też kodowane procentowo (fish inaczej niż bash czyta \\' w apostrofach)."""
    return shlex.quote(quote(url, safe=":/?#[]@!$&()*+,;=~%", errors="replace"))


class _Response(urllib.request.HTTPErrorProcessor):
    # Obsługujemy statusy i przekierowania sami. Domyślna obsługa przekierowania
    # w urllib odczytuje całe ciało odpowiedzi przed pobraniem nowego adresu.
    def http_response(self, request, response):
        return response

    https_response = http_response


_OPENER = urllib.request.build_opener(urllib.request.HTTPSHandler(context=_ctx()), _Response())


def fetch(url, timeout=6, limit=512 * 1024):
    if not _origin(url):
        return None
    try:
        for left in range(MAX_REDIRECTS, -1, -1):
            req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
            r = _OPENER.open(req, timeout=timeout)
            try:
                status, headers, final = r.status, r.headers, r.geturl()
                if status in REDIRECTS:
                    target = _local_url(url, _location(headers))
                    if target and left:
                        url = target
                        continue
                    raw = b""
                else:
                    raw = r.read(limit)
                break
            finally:
                r.close()
    except Exception:  # noqa: BLE001
        return None
    charset = "utf-8"
    m = re.search(r"charset=([\w-]+)", headers.get("Content-Type", "") or "")
    if m:
        charset = m.group(1)
    try:
        body = raw.decode(charset, errors="replace")
    except LookupError:
        body = raw.decode("utf-8", errors="replace")
    t = re.search(r"<title[^>]*>(.*?)</title>", body, re.S | re.I)
    fields = {k.lower(): v for k, v in headers.items()}
    if "location" in fields:
        fields["location"] = _location(headers)
    return {"status": status, "headers": fields, "body": body,
            "title": re.sub(r"\s+", " ", t.group(1)).strip() if t else "", "url": final}


def _field(resp, field):
    if field == "body":
        return resp["body"]
    if field == "title":
        return resp["title"]
    if field == "server":
        return resp["headers"].get("server", "")
    if field == "url":
        return resp["url"]
    if field.startswith("hdr:"):
        return resp["headers"].get(field[4:], "")
    return ""


def _match(rule, resp):
    for field, rx in rule["match"]:
        v = _field(resp, field)
        if v and re.search(rx, v, I):
            shown = v if field.startswith("hdr:") or field in ("server", "title") else re.search(rx, v, I).group(0)
            return f"{field.replace('hdr:', 'nagłówek ')}: {shown.strip()[:50]}"
    return None


def _version(rule, resp, base_url):
    for field, rx in rule.get("version", []):
        m = re.search(rx, _field(resp, field) or "", I)
        if m:
            return _transform(rule, m.group(1))
    if rule.get("probe"):
        path, rx = rule["probe"]
        r = fetch(base_url.rstrip("/") + path)
        if r:
            m = re.search(rx, r["body"], I)
            if m:
                return _transform(rule, m.group(1))
    return None


def _transform(rule, v):
    if rule.get("transform") == "rcversion" and v.isdigit():
        n = int(v)
        return f"{n // 10000}.{n // 100 % 100}.{n % 100}"
    return v


NON_HTTP = {"ssh", "ftp", "smtp", "submission", "domain", "mysql", "ms-sql-s", "postgresql", "ms-wbt-server",
            "microsoft-ds", "netbios-ssn", "msrpc", "ldap", "kerberos-sec", "imap", "pop3", "imaps", "pop3s",
            "smtps", "telnet", "vnc", "rpcbind", "nfs", "snmp", "sip", "redis", "mongodb", "ntp", "dns"}


def endpoints(host):
    """Adresy do sprawdzenia: strony WWW rozpoznane przez nmapa oraz porty, których nmap nie rozpoznał
    (atakujący i tak spróbuje tam HTTP/HTTPS). Zwraca [(port, [url, url_zapasowy…])]."""
    name = host.get("target_name") or host["ip"]
    hp = f"[{name}]" if ":" in name else name
    out = []
    for p in host["ports"]:
        if p["proto"] != "tcp":
            continue
        n = (p.get("name") or "").rstrip("?")
        tls = p.get("tunnel") == "ssl" or "ssl-cert" in p.get("scripts", {}) or n in ("https", "https-alt")
        web = "http" in n or p["port"] in (80, 443, 8080, 8443)
        unknown = not p.get("product") and n not in NON_HTTP
        if not (web or unknown):
            continue
        if tls:
            urls = [f"https://{hp}:{p['port']}"]
        elif web:
            urls = [f"http://{hp}:{p['port']}", f"https://{hp}:{p['port']}"]
        else:
            urls = [f"https://{hp}:{p['port']}", f"http://{hp}:{p['port']}"]
        out.append((p["port"], urls))
    return out


def fingerprint_url(url, diag=None, redirects=None):
    """Zwraca listę wykryć dla jednego adresu WWW (url może być listą alternatyw).
    diag – opcjonalna lista, do której trafia opis tego, co zobaczył skaner.
    redirects – opcjonalna lista, do której trafia obcy adres, na który kieruje strona (redirect_target)."""
    urls = url if isinstance(url, list) else [url]
    resp = None
    for u in urls:
        resp = fetch(u)
        if resp:
            url = u
            break
    if not resp:
        if diag is not None:
            diag.append(f"{' / '.join(urls)}: brak odpowiedzi HTTP/HTTPS")
        return []
    outside = redirect_target(resp)
    if outside and redirects is not None:
        redirects.append(outside)
    found = []
    for rule in RULES:
        r = resp
        if rule.get("discover"):
            field, rx, path = rule["discover"]
            if not _match(rule, resp) and re.search(rx, _field(resp, field) or "", I):
                r = fetch(url.rstrip("/") + path) or resp
        ev = _match(rule, r)
        if ev:
            found.append({"rule": rule["id"], "version": _version(rule, r, url), "evidence": ev, "url": url})
    # strona główna nic nie zdradziła – sprawdź charakterystyczne API (np. Synology DSM)
    if not found:
        for rule in RULES:
            if rule.get("probe_detect"):
                path, rx = rule["probe_detect"]
                r = fetch(url.rstrip("/") + path)
                if r and re.search(rx, r["body"], I):
                    found.append({"rule": rule["id"], "version": _version(rule, resp, url),
                                  "evidence": f"odpowiedź {path.split('?')[0]}", "url": url})
    # mniej ogólne reguły wygrywają: Jira/Confluence nie powinny dodatkowo dawać Tomcata itp.
    if len(found) > 1:
        found = [f for f in found if f["rule"] not in ("tomcat", "moodle", "nextcloud", "owncloud")] or found
    if diag is not None:
        srv = resp["headers"].get("server", "")
        seen = resp["url"].split("?")[0]             # parametry mogą zawierać tokeny
        diag.append(f"{url}: HTTP {resp['status']}"
                    + (f", przekierowanie na {_origin_text(outside)}" if outside
                       else ", przekierowanie pominięte (pętla albo nieprawidłowy adres)" if resp["status"] in REDIRECTS
                       else f", przekierowanie na {seen}" if seen.rstrip("/") != url.rstrip("/") else "")
                    + (f", tytuł „{resp['title'][:50]}”" if resp["title"] else ", bez tytułu")
                    + (f", serwer „{srv[:40]}”" if srv else "")
                    + (" → rozpoznano: " + ", ".join(RULES_BY_ID[f["rule"]]["name"] for f in found)
                       if found else " → nie rozpoznano produktu"))
    return found


def from_nmap(host):
    """Wykrycia na podstawie wyników nmapa (CPE, skrypt vmware-version)."""
    out = []
    for p in host["ports"]:
        pid = f"{p['port']}/{p['proto']}"
        vm = p.get("scripts", {}).get("vmware-version")
        if vm is not None:
            o = vm.get("output") or ""
            v = re.search(r"Server version:\s*([\d.]+)", o)
            rid = "vcenter" if "vCenter" in o else "esxi"
            out.append({"rule": rid, "version": v.group(1) if v else None, "evidence": "nmap vmware-version",
                        "port": pid})
        for c in p.get("cpe", []):
            m = re.match(r"cpe:/[aho]:([^:]+):([^:]+)", c or "")
            if not m:
                continue
            for rule in RULES:
                if rule["vendor"] == m.group(1) and (not rule["products"] or m.group(2) in rule["products"]):
                    ver = p.get("version", "").split()[0] if p.get("version") else None
                    out.append({"rule": rule["id"], "version": ver, "evidence": f"nmap: {c}", "port": pid})
    return out


PER_ADDRESS = 2          # sites tested at once on one address (many names may share one reverse proxy)


def fingerprint_hosts(hosts, endpoints_fn=None, cancelled=lambda: False, workers=12, log=None, redirects=None):
    """hosts: słownik z parse_nmap_xml albo web_views. Zwraca {klucz: [wykrycia]}.
    redirects – opcjonalny słownik, do którego trafia {klucz: [(port, obcy adres)]} (patrz redirect_findings)."""
    jobs = []
    for key, h in hosts.items():
        for port, url in (endpoints_fn or endpoints)(h):
            jobs.append((key, f"{port}/tcp", url))
    res = {key: [] if h.get("site_of") else from_nmap(h) for key, h in hosts.items()}
    limit = {h["ip"]: threading.Semaphore(PER_ADDRESS) for h in hosts.values()}

    def visit(key, pid, url, diag):
        outside = []
        with limit[hosts[key]["ip"]]:
            found = fingerprint_url(url, diag, outside)
        if redirects is not None and outside:
            redirects.setdefault(key, []).extend((pid, target) for target in outside)
        return found

    if not jobs:
        return res
    with cf.ThreadPoolExecutor(max_workers=workers) as ex:
        diags = {}
        futs = {}
        for ip, pid, url in jobs:
            diags[(ip, pid)] = []
            futs[ex.submit(visit, ip, pid, url, diags[(ip, pid)])] = (ip, pid)
        for fut in cf.as_completed(futs):
            if cancelled():
                ex.shutdown(wait=False, cancel_futures=True)
                break
            ip, pid = futs[fut]
            try:
                for d in fut.result():
                    d["port"] = pid
                    res.setdefault(ip, []).append(d)
            except Exception as e:  # noqa: BLE001
                diags[(ip, pid)].append(f"błąd: {e}")
            if log:
                for line in diags[(ip, pid)]:
                    log(f"  [rozpoznawanie] {line}")
    if log:
        for ip, ds in res.items():
            for d in ds:
                if d.get("evidence", "").startswith("nmap"):
                    log(f"  [rozpoznawanie] {ip} {d['port']}: {RULES_BY_ID[d['rule']]['name']} ({d['evidence']})")
    return res


# ---------------------------------------------------------------------------
# Ocena wykryć
# ---------------------------------------------------------------------------
def pl(n, one, few, many):
    if n == 1:
        return f"1 {one}"
    if n % 10 in (2, 3, 4) and n % 100 not in (12, 13, 14):
        return f"{n} {few}"
    return f"{n} {many}"


def _exchange_eol(build):
    v = [int(x) for x in re.findall(r"\d+", build)[:3]]
    if len(v) < 3:
        return None
    if v[:2] == [15, 0]:
        return "Exchange 2013 – wsparcie zakończone 11.04.2023"
    if v[:2] == [15, 1]:
        return "Exchange 2016 – wsparcie zakończone 14.10.2025"
    if v[:2] == [15, 2] and v[2] < 2562:
        return "Exchange 2019 – wsparcie zakończone 14.10.2025 (obecna linia to Exchange SE)"
    return None


def _eol(rule, version, cvedb):
    if not version:
        return None
    if rule.get("special") == "exchange":
        txt = _exchange_eol(version)
        return {"text": txt} if txt else None
    st = None
    if cvedb is not None and rule.get("eol"):
        try:
            st = cvedb.eol_status(rule["eol"], version)
        except Exception:  # noqa: BLE001
            st = None
    if st is None and rule.get("eol") in FALLBACK_EOL:
        from netaudit_cvedb import match_eol
        st = match_eol(FALLBACK_EOL[rule["eol"]], version)
    if st and st["ended"]:
        when = "" if st["eol"] == "true" else f" – koniec wsparcia {st['eol']}"
        latest = f"; najnowsza wersja tej gałęzi: {st['latest']}" if st.get("latest") else ""
        return {"text": f"gałąź {st['cycle']}{when}{latest}"}
    return None


def redirect_findings(hosts, redirects, targets=()):
    """Informacje o stronach, które kierują poza zakres skanu (skaner nie podąża pod obce adresy).
    hosts i redirects jak w fingerprint_hosts; targets – cele wpisane przez użytkownika."""
    known = {_host_name(n) for h in hosts.values() for n in (h["ip"], h.get("target_name"))}
    known |= {_host_name(t) for t in targets}
    nets = []
    for t in targets:
        try:
            nets.append(ipaddress.ip_network(t, strict=False))
        except ValueError:
            pass

    def in_scope(name):
        try:
            return name in known or any(ipaddress.ip_address(name) in net for net in nets)
        except ValueError:
            return False

    scanned = {(_host_name(n), p["port"]) for h in hosts.values() for n in (h["ip"], h.get("target_name"))
               for p in h["ports"] if p["proto"] == "tcp"}
    out = []
    for key, found in redirects.items():
        ports = {}
        for pid, target in found:
            if target[1:] not in scanned:
                ports.setdefault(target, set()).add(pid)
        for target, pids in sorted(ports.items()):
            pids = sorted(pids, key=lambda p: int(p.split("/")[0]))
            _, name, port = target
            if in_scope(name):
                todo = f"W wynikach skanu nie ma tam otwartego portu {port}. Jeśli to Twoja strona, dodaj ten port do sprawdzanych."
            else:
                todo = f"Tego adresu nie ma w celach skanu. Jeśli to Twoja strona, dodaj do celów: {name}"
            out.append({"ip": hosts[key]["ip"], "hostname": hosts[key]["hostname"], "port": pids[0], "sev": "INFO",
                        "title": "Strona przekierowuje na inny adres",
                        "detail": f"{_origin_text(target)} – porty {', '.join(pids)}. "
                                  f"Skaner nie sprawdził strony docelowej. {todo}"})
    return out


def findings_for(host, detections, cvedb, min_cvss, public, add_cve_fn):
    """Zamienia wykrycia na znaleziska. add_cve_fn = netaudit.add_local_cve_findings."""
    out = []
    merged = {}
    for d in detections:
        m = merged.setdefault(d["rule"], {"ports": [], "version": None, "evidence": set()})
        if d["port"] not in m["ports"]:
            m["ports"].append(d["port"])
        m["version"] = m["version"] or d.get("version")
        m["evidence"].add(d["evidence"])

    def add(sev, port, title, detail="", cves=None):
        f = {"ip": host["ip"], "hostname": host["hostname"], "port": port, "sev": sev,
             "title": title, "detail": detail}
        if cves:
            f["cves"] = cves
        out.append(f)

    for rid, m in merged.items():
        rule = RULES_BY_ID[rid]
        port = m["ports"][0]
        ports_txt = ", ".join(m["ports"])
        ver = m["version"]
        label = f"{rule['name']} {ver}" if ver else rule["name"]
        ev = "; ".join(sorted(m["evidence"]))[:160]

        # 1) samo wystawienie produktu
        if public and rule["kind"] in KIND_EXPOSED:
            sev, title, why = KIND_EXPOSED[rule["kind"]]
            add(sev, port, f"{title}: {rule['name']}", f"{label} na portach {ports_txt}. {why} (rozpoznano po: {ev})")
        else:
            add("INFO", port, "Rozpoznany produkt", f"{label} – porty {ports_txt} (rozpoznano po: {ev})")

        # 2) koniec wsparcia
        e = _eol(rule, ver, cvedb)
        if e:
            sev = "KRYTYCZNE" if public and rule["kind"] in KIND_EXPOSED else "WYSOKIE"
            add(sev, port, f"Produkt bez wsparcia producenta: {rule['name']}",
                f"wykryta wersja {ver}: {e['text']}. Nowe luki nie będą łatane.")

        # 3) CVE dla wersji (tylko gdy wersja jest dokładna – sama główna wersja dałaby fałszywe alarmy)
        precise = bool(ver and re.match(r"^\d+\.\d+", ver))
        exact = []
        if precise and cvedb is not None and not rule.get("kev_always"):
            cpes = [f"cpe:/{rule['part']}:{rule['vendor'] or 'x'}:{p}:{ver}" for p in (rule["products"] or [])]
            try:
                if rule["vendor"]:
                    exact = cvedb.lookup(cpes, ver)
                else:
                    exact = [h for p in rule["products"] for h in cvedb.lookup_product(p, ver)]
            except Exception:  # noqa: BLE001
                exact = []
            add_cve_fn(add, port, label, exact, min_cvss)

        # 4) KEV dla produktu, gdy wersji nie znamy (tak działa atakujący: próbuje na ślepo)
        if cvedb is not None and (not precise or rule.get("kev_always")):
            try:
                kev = cvedb.kev_for_product(rule["vendor"], rule["products"])
            except Exception:  # noqa: BLE001
                kev = []
            if kev:
                rans = sum(1 for k in kev if k["ransomware"])
                sev = ("WYSOKIE" if public else "ŚREDNIE")
                add(sev, port, f"Produkt z lukami wykorzystywanymi w atakach (CISA KEV): {rule['name']}",
                    f"Katalog KEV zawiera {pl(len(kev), 'lukę', 'luki', 'luk')} tego produktu "
                    f"(ostatnia dodana {kev[0]['added']})"
                    + (f", w tym wykorzystywane przez ransomware: {rans}" if rans else "")
                    + ". Najnowsze: " + ", ".join(k["id"] for k in kev[:4])
                    + (". Wersji nie da się ustalić zdalnie – sprawdź, czy masz poprawki na każdą z nich."
                       if not precise else ""))
    return out


# ---------------------------------------------------------------------------
# Shodan InternetDB (opcjonalnie, online) – to, co widzą masowe skanery
# ---------------------------------------------------------------------------
INTERNETDB = "https://internetdb.shodan.io/"


def shodan_lookup(ip, timeout=10):
    try:
        req = urllib.request.Request(INTERNETDB + ip, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return {"_none": True} if e.code == 404 else {"_error": f"HTTP {e.code}"}
    except Exception as e:  # noqa: BLE001
        return {"_error": str(e)}


def shodan_findings(host, data, cvedb):
    out = []

    def add(sev, title, detail, cves=None):
        f = {"ip": host["ip"], "hostname": host["hostname"], "port": "-", "sev": sev,
             "title": title, "detail": detail}
        if cves:
            f["cves"] = cves
        out.append(f)

    if not data or data.get("_error"):
        add("INFO", "Shodan: brak odpowiedzi", (data or {}).get("_error", "brak danych"))
        return out
    if data.get("_none"):
        add("INFO", "Shodan nie ma danych o tym adresie", "adres nie jest (jeszcze) w indeksie InternetDB")
        return out
    ports = sorted(data.get("ports") or [])
    ours = {p["port"] for p in host["ports"] if p["proto"] == "tcp"}
    extra = [p for p in ports if p not in ours]
    add("INFO", "Shodan: tak widzą ten adres masowe skanery",
        f"porty: {', '.join(map(str, ports)) or '–'}; produkty: {', '.join(data.get('cpes') or []) or '–'}; "
        f"tagi: {', '.join(data.get('tags') or []) or '–'}")
    if extra:
        add("ŚREDNIE", "Shodan widzi porty, których ten skan nie wykrył",
            f"{', '.join(map(str, extra))} – mogły zostać zamknięte, być filtrowane dla Twojego adresu albo "
            "być poza zakresem skanu. Sprawdź je.")
    vulns = sorted(data.get("vulns") or [])
    if vulns:
        info = []
        if cvedb is not None:
            try:
                info = cvedb._enrich(set(vulns))
            except Exception:  # noqa: BLE001
                info = []
        kev = [v for v in info if v["kev"]]
        top = max((v["score"] or 0 for v in info), default=0)
        if kev:
            add("KRYTYCZNE", "Shodan przypisuje temu adresowi luki wykorzystywane w atakach (CISA KEV)",
                ", ".join(v["id"] for v in kev[:6]) + f" – łącznie {len(vulns)} CVE wg Shodana. "
                "Shodan ocenia po wersjach z banerów, więc zweryfikuj, ale atakujący widzą to samo.",
                cves=cve_rows(kev))
        sev = "KRYTYCZNE" if top >= 9 else "WYSOKIE" if top >= 7 or not info else "ŚREDNIE"
        known = {v["id"] for v in info}
        add(sev, "Shodan przypisuje temu adresowi podatności",
            f"{len(vulns)} CVE" + (f", max CVSS {top}" if info else "") + ": " + ", ".join(vulns[:8]),
            cves=cve_rows(info + [{"id": v} for v in vulns if v not in known]))
    return out
