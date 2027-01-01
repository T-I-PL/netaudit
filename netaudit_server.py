#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NetAudit – wersja serwerowa: skany z terminala i z harmonogramu (systemd), bez interfejsu graficznego.
NetAudit – server edition: scans from the terminal and on a schedule (systemd), no graphical interface.

Ten sam silnik i ten sam format historii co aplikacja okienkowa – skany są porównywalne,
a pliki z historii (scans/*.json) i profile (profiles.json) można przenosić między nimi.

Dane:        /var/lib/netaudit (root) albo ~/.local/share/netaudit; zmiana: --data KATALOG
Konfiguracja: /etc/netaudit/server.json (opcjonalna); zmiana: --config PLIK
"""
import argparse
import datetime as dt
import fcntl
import json
import os
import re
import shutil
import subprocess
import sys
import time
import uuid

APP_DIR = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, APP_DIR)

DEFAULT_CONFIG = "/etc/netaudit/server.json"
DEFAULTS = {
    "data": "",                 # katalog danych; pusty = /var/lib/netaudit (root) lub ~/.local/share/netaudit
    "reports": "",              # katalog raportów; pusty = <dane>/reports
    "lang": "pl",               # język raportów: "pl", "en" albo "pl,en" (oba)
    "keep": 0,                  # ile skanów tych samych celów trzymać w historii (0 = wszystkie)
    "hook": "",                 # polecenie uruchamiane po skanie, gdy coś się zmieniło (patrz README_SERVER)
    "hook_always": False,       # uruchamiaj polecenie po każdym skanie, nie tylko przy zmianach
}
UNIT_DIR = "/etc/systemd/system"
SEV_ORDER = ["KRYTYCZNE", "WYSOKIE", "ŚREDNIE", "NISKIE", "INFO"]
SEV_ALIAS = {"CRITICAL": "KRYTYCZNE", "HIGH": "WYSOKIE", "MEDIUM": "ŚREDNIE", "LOW": "NISKIE", "SREDNIE": "ŚREDNIE"}


# ---------------------------------------------------------------------------
# Konfiguracja i katalog danych – muszą być ustalone PRZED importem silnika
# ---------------------------------------------------------------------------
def _early(argv, flag):
    if flag in argv:
        i = argv.index(flag)
        if i + 1 < len(argv):
            return argv[i + 1]
    for a in argv:
        if a.startswith(flag + "="):
            return a.split("=", 1)[1]
    return None


def load_config(argv):
    path = _early(argv, "--config") or os.environ.get("NETAUDIT_CONFIG") or DEFAULT_CONFIG
    cfg = dict(DEFAULTS)
    if os.path.exists(path):
        try:
            with open(path, encoding="utf-8") as fh:
                cfg.update(json.load(fh))
        except (OSError, ValueError) as e:
            sys.exit(f"[!] Nie można odczytać konfiguracji {path}: {e}")
    cfg["_path"] = path
    data = _early(argv, "--data") or os.environ.get("NETAUDIT_DATA") or cfg.get("data") or ""
    if not data:
        data = "/var/lib/netaudit" if os.geteuid() == 0 else \
            os.path.join(os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share"), "netaudit")
    data = os.path.abspath(data)
    if os.path.basename(data) != "netaudit":
        # silnik trzyma dane w $XDG_DATA_HOME/netaudit – katalog musi nazywać się „netaudit”
        sys.exit(f"[!] Katalog danych musi kończyć się na /netaudit (podano: {data})")
    os.environ["XDG_DATA_HOME"] = os.path.dirname(data)
    cfg["data"] = data
    cfg["reports"] = os.path.abspath(cfg.get("reports") or os.path.join(data, "reports"))
    lang = _early(argv, "--lang") or cfg.get("lang") or "pl"
    cfg["langs"] = [x for x in re.split(r"[,\s]+", lang) if x in ("pl", "en")] or ["pl"]
    os.environ["NETAUDIT_LANG"] = cfg["langs"][0]
    return cfg


CFG = load_config(sys.argv[1:])

import netaudit as na  # noqa: E402
import netaudit_core as core  # noqa: E402
import netaudit_cvedb as cdb  # noqa: E402
import netaudit_external as ext  # noqa: E402
import netaudit_i18n as i18n  # noqa: E402
import netaudit_maildns as md  # noqa: E402
import netaudit_subdomains as sd  # noqa: E402
from netaudit_i18n import NT as V, T  # noqa: E402

QUIET_RX = re.compile(r"^(Stats: |\S.*Timing: About |Initiating |Completed |Discovered open port |NSE: |"
                      r"Scanning \S+ \[|Nmap scan report for |Host is up|Read data files|Increasing send delay)")


def out(msg="", err=False):
    print(T(msg), file=sys.stderr if err else sys.stdout, flush=True)


def stamp():
    return dt.datetime.now().strftime("%H:%M:%S")


def slug(s):
    s = re.sub(r"[^\w.-]+", "_", s.strip(), flags=re.UNICODE).strip("_")
    return s[:60] or "skan"


# ---------------------------------------------------------------------------
# Profile (ten sam plik i format co w aplikacji okienkowej)
# ---------------------------------------------------------------------------
BASE_PARAMS = {
    "name": "", "targets": [], "exclude": [], "ports": "1000", "custom_ports": "", "extra_ports": "",
    "timing": "4", "os": True, "udp": True, "fingerprint": True, "exposure": True, "cve_source": "local", "context": "auto",
    "cve": True, "vulners": False, "min_cvss": 7.0, "dns": "system", "dns_server": "", "discovery": "auto",
    "public": True, "ipv6": False, "shodan": False, "tls": "nmap", "http": False, "wp": False,
    "nuclei": "off", "nuclei_sev": "low", "nuclei_login": False, "script_timeout": "5m", "redact": True,
    "mail": False, "mail_domains": [], "mail_relay": False, "dkim_selectors": [],
    "full_names": None, "subdomains": [], "subdomains_ct": False,
}


def find_profile(key):
    profs = core.load_profiles()
    k = key.lower()
    for p in profs:
        name = p.get("name", "")
        if p.get("id") == key or (isinstance(name, str) and (name.lower() == k or slug(name).lower() == k)):
            return p
    return None


def check_params(p):
    """Dopasowuje parametry profilu do serwera (brak narzędzi = łagodniejszy wariant z ostrzeżeniem)."""
    p = dict(BASE_PARAMS, **p)
    warn = []
    if p.get("mail"):
        if not md.HAVE_DNS:
            raise ValueError("Moduł poczty i DNS wymaga biblioteki dnspython. Instalacja: apt install python3-dnspython")
        doms, bad = md.parse_domains(p.get("mail_domains") or [])
        if bad:
            raise ValueError(f"Niepoprawna domena: {bad[0]}")
        p["mail_domains"] = doms
        if any(not md.SELECTOR_RX.match(x) for x in p.get("dkim_selectors") or []):
            raise ValueError("Niepoprawny selektor DKIM (dozwolone: litery, cyfry, . - _)")
        if not core.mail_domains(p):
            raise ValueError("Moduł poczty i DNS: brak domeny (mail_domains albo nazwa domeny w celach).")
    if not p["targets"] and not (p.get("mail") and p["mail_domains"]):
        raise ValueError("Profil nie ma żadnych celów.")
    for t in p["targets"] + p["exclude"]:
        if not re.match(r"^[A-Za-z0-9][A-Za-z0-9.\-:/]*$", t):
            raise ValueError(f"Niepoprawny cel: {t}")
    unknown = core.unknown_full_names(p)
    if unknown:
        raise ValueError(f"Pełne testy: „{V(unknown[0])}” nie ma na liście celów.")
    if p.get("subdomains"):
        if not md.HAVE_DNS:
            raise ValueError("Szukanie subdomen wymaga biblioteki dnspython. Instalacja: apt install python3-dnspython")
        doms, bad = md.parse_domains(p["subdomains"])
        if bad:
            raise ValueError(f"Niepoprawna domena: {bad[0]}")
        p["subdomains"] = doms
    if p.get("tls") == "testssl" and not ext.testssl_path():
        warn.append("Brak testssl.sh – test TLS wykonany podstawowo (nmap). Instalacja: apt install testssl.sh")
        p["tls"] = "nmap"
    if p.get("nuclei", "off") != "off" and not ext.nuclei_path():
        warn.append("Brak programu nuclei – testy nuclei pominięte.")
        p["nuclei"] = "off"
    if p.get("cve_source") == "local" and not cdb.info():
        warn.append("Brak lokalnej bazy CVE – uruchom: netaudit-server update-db")
    return p, warn


# ---------------------------------------------------------------------------
# Blokada: jeden skan naraz (harmonogram + ręczne uruchomienie)
# ---------------------------------------------------------------------------
class ScanLock:
    def __init__(self, wait=True):
        os.makedirs(CFG["data"], exist_ok=True)
        self.fh = open(os.path.join(CFG["data"], "scan.lock"), "w")
        self.wait = wait

    def __enter__(self):
        try:
            fcntl.flock(self.fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if not self.wait:
                raise SystemExit(T("[!] Trwa inny skan – kończę (--no-wait)."))
            out(f"[{stamp()}] Trwa inny skan – czekam, aż się skończy…")
            fcntl.flock(self.fh, fcntl.LOCK_EX)
        self.fh.write(str(os.getpid()))
        self.fh.flush()
        return self

    def __exit__(self, *a):
        fcntl.flock(self.fh, fcntl.LOCK_UN)
        self.fh.close()


# ---------------------------------------------------------------------------
# Raporty
# ---------------------------------------------------------------------------
def port_set(scan):
    return {(h["ip"], f"{p['port']}/{p['proto']}"): " ".join(x for x in (p.get("product"), p.get("version")) if x)
            or p.get("name", "") for h in scan.get("hosts", []) for p in h.get("ports", [])}


def previous_scan(scan, scans):
    if not scan.get("compared_to"):
        return None
    return next((s for s in scans if s["id"] == scan["compared_to"]["id"]), None)


def changes(scan, prev):
    """Co się zmieniło względem poprzedniego skanu tych samych celów."""
    new = [f for f in scan["findings"] if f.get("new")]
    res = scan.get("resolved", [])
    if not prev:
        return {"first": True, "new": [], "resolved": [], "ports_open": [], "ports_closed": [],
                "versions": [], "hosts_new": [], "hosts_gone": [], "subdomains": []}
    a, b = port_set(prev), port_set(scan)
    ha, hb = {h["ip"] for h in prev["hosts"]}, {h["ip"] for h in scan["hosts"]}
    return {"first": False, "new": new, "resolved": res,
            "ports_open": sorted(k for k in b if k not in a),
            "ports_closed": sorted(k for k in a if k not in b),
            "versions": sorted((k, a[k], b[k]) for k in b if k in a and a[k] and b[k] and a[k] != b[k]),
            "subdomains": core.new_subdomains(scan), "hosts_new": sorted(hb - ha, key=core.ipkey), "hosts_gone": sorted(ha - hb, key=core.ipkey)}


def has_changes(ch):
    return any(ch[k] for k in ("new", "resolved", "ports_open", "ports_closed", "versions", "hosts_new",
                               "hosts_gone", "subdomains"))


def summary_text(scan, ch, paths):
    c = {s: sum(1 for f in scan["findings"] if f["sev"] == s) for s in SEV_ORDER}
    L = []
    L.append(f"NetAudit {na.VERSION} – {V(scan.get('name') or ' '.join(scan['targets']))}")
    L.append(f"Data: {scan['date']}   Czas skanu: {core.fmt_duration(scan['duration'])}   "
             f"Hosty: {len(scan['hosts'])}")
    L.append("Cele: " + V(" ".join(scan["targets"])))
    L.append("Znaleziska: " + ", ".join(f"{s} {c[s]}" for s in SEV_ORDER))
    if not scan.get("params", {}).get("redact", True):
        L.append("UWAGA: raport bez maskowania haseł – dowody zawierają jawne hasła i klucze.")
    L.append("")
    if ch["first"]:
        L.append("Pierwszy skan tych celów – brak porównania.")
    else:
        L.append(f"Porównanie ze skanem z {scan['compared_to']['date']}:")
        if not has_changes(ch):
            L.append("  bez zmian")

        def block(title, rows):
            if rows:
                L.append("")
                L.append(f"{title} ({len(rows)}):")
                L.extend("  " + r for r in rows)

        def line(f):
            site = f" ({V(f['site'])})" if f.get("site") else ""
            return f"[{f['sev']}] {V(f['ip'])}{site} {f['port']} {f['title']}"
        block("Nowe znaleziska", [line(f) for f in
                                  sorted(ch["new"], key=lambda f: SEV_ORDER.index(f["sev"]))])
        block("Rozwiązane znaleziska", [line(f) for f in
                                        sorted(ch["resolved"], key=lambda f: SEV_ORDER.index(f["sev"]))])
        block("Nowe otwarte porty", [V(f"{ip} {pt}") for ip, pt in ch["ports_open"]])
        block("Zamknięte porty", [V(f"{ip} {pt}") for ip, pt in ch["ports_closed"]])
        block("Zmienione wersje usług", [V(f"{ip} {pt}: {o} → {n}") for (ip, pt), o, n in ch["versions"]])
        block("Nowe hosty", [V(x) for x in ch["hosts_new"]])
        block("Hosty, które zniknęły", [V(x) for x in ch["hosts_gone"]])
        block("Nowe subdomeny, jeszcze nieskanowane",
              [f"{V(n['name'])} {', '.join(n['addrs']) or '–'} ({sd.STATUS[n['status']]})" for n in ch["subdomains"]])
    L.append("")
    L.append("Raport: " + V(", ".join(paths)))
    return "\n".join(L) + "\n"


def write_reports(scan, scans=None, dest=None):
    """Raport(y) HTML + podsumowanie zmian. Zwraca (katalog, ścieżki raportów, zmiany, plik podsumowania)."""
    scans = scans if scans is not None else core.list_scans()
    base = dest or os.path.join(CFG["reports"], slug(scan.get("name") or "_".join(scan["targets"])),
                                scan["started"][:19].replace("T", "_").replace(":", ""))
    os.makedirs(base, exist_ok=True)
    hosts = {h["ip"]: h for h in scan["hosts"]}
    meta = core.report_meta(scan, scans)
    paths = []
    first = i18n.lang()
    for lg in CFG["langs"]:
        i18n.set_lang(lg)
        path = os.path.join(base, i18n.html_name(core.report_basename(scan)))
        na.write_html(path, scan["findings"], hosts, meta)
        paths.append(path)
    i18n.set_lang(first)
    ch = changes(scan, previous_scan(scan, scans))
    txt = T(summary_text(scan, ch, paths))
    summary = os.path.join(base, "zmiany.txt" if CFG["langs"][0] == "pl" else "changes.txt")
    with open(summary, "w", encoding="utf-8") as fh:
        fh.write(txt)
    with open(os.path.join(base, "skan.json" if CFG["langs"][0] == "pl" else "scan.json"), "w",
              encoding="utf-8") as fh:
        json.dump(scan, fh, ensure_ascii=False, indent=1)
    # „ostatni” → najnowszy raport tych celów
    link = os.path.join(os.path.dirname(base), "ostatni" if CFG["langs"][0] == "pl" else "latest")
    try:
        if os.path.islink(link) or os.path.exists(link):
            os.remove(link)
        os.symlink(os.path.basename(base), link)
    except OSError:
        pass
    return base, paths, ch, summary


def run_hook(scan, ch, base, paths, summary):
    cmd = CFG.get("hook")
    if not cmd or not (has_changes(ch) or CFG.get("hook_always")):
        return
    c = {s: sum(1 for f in scan["findings"] if f["sev"] == s) for s in SEV_ORDER}
    env = dict(os.environ, NETAUDIT_SCAN_ID=scan["id"], NETAUDIT_NAME=scan.get("name") or "",
               NETAUDIT_REPORT=paths[0], NETAUDIT_REPORT_DIR=base, NETAUDIT_SUMMARY=summary,
               NETAUDIT_NEW=str(len(ch["new"])), NETAUDIT_RESOLVED=str(len(ch["resolved"])),
               NETAUDIT_NEW_SUBDOMAINS=str(len(ch["subdomains"])),
               NETAUDIT_CHANGED="1" if has_changes(ch) else "0",
               NETAUDIT_CRITICAL=str(c["KRYTYCZNE"]), NETAUDIT_HIGH=str(c["WYSOKIE"]),
               NETAUDIT_NEW_IMPORTANT=str(sum(1 for f in ch["new"] if f["sev"] in ("KRYTYCZNE", "WYSOKIE"))))
    out(f"[{stamp()}] Polecenie po skanie: {V(cmd)}")
    try:
        r = subprocess.run(cmd, shell=True, env=env, timeout=300)
        if r.returncode:
            out(f"[!] Polecenie po skanie zakończyło się kodem {r.returncode}", err=True)
    except subprocess.TimeoutExpired:
        out("[!] Polecenie po skanie przerwane po 5 minutach", err=True)


def prune(target_key, keep):
    if keep <= 0:
        return 0
    same = [s for s in core.list_scans() if s.get("target_key") == target_key]
    n = 0
    for s in same[keep:]:
        core.delete_scan(s["id"])
        n += 1
    return n


# ---------------------------------------------------------------------------
# Polecenia
# ---------------------------------------------------------------------------
def cmd_scan(a):
    if a.profile:
        prof = find_profile(a.profile)
        if not prof:
            raise SystemExit(T(f"[!] Nie ma profilu „{V(a.profile)}”. Lista: netaudit-server profiles"))
        params = dict(prof["params"], profile_id=prof.get("id"), category=prof.get("category", ""))
        params.setdefault("name", prof["name"])
        params["name"] = params.get("name") or prof["name"]
    else:
        if not a.targets and not a.mail:
            raise SystemExit(T("[!] Podaj profil (--profile) albo cele (--targets)."))
        params = {"name": a.name or " ".join(a.targets or a.mail), "targets": a.targets or []}
    if a.mail:
        params.update(mail=True, mail_domains=a.mail)
    if a.mail_relay:
        params["mail_relay"] = True
    if a.dkim_selector:
        params["dkim_selectors"] = a.dkim_selector
    if a.full_tests:
        use_full_tests(params, a.full_tests)
    if a.subdomains:
        params["subdomains"] = a.subdomains
    if a.subdomains_ct:
        params["subdomains_ct"] = True
    for k in ("ports", "timing"):
        if getattr(a, k):
            params[k] = getattr(a, k)
    if a.no_redact:
        params["redact"] = False
    try:
        params, warn = check_params(params)
    except ValueError as e:
        raise SystemExit("[!] " + T(str(e)))
    if params["targets"] and not shutil.which("nmap"):
        raise SystemExit(T("[!] Brak programu nmap. Instalacja: apt install nmap"))
    priv = core.nmap_privileged()
    for w in warn:
        out("[!] " + w, err=True)
    if not params.get("redact", True):
        out("[!] Maskowanie haseł wyłączone – raport będzie zawierał jawne hasła i klucze.", err=True)
    if not priv and params["targets"]:
        out("[!] Bez uprawnień roota: bez UDP (SNMP/IPMI) i wykrywania systemu. Uruchom przez sudo.", err=True)

    res = {}
    last = [None]

    def on_line(line):
        line = line.rstrip("\n")
        if not line.strip():
            return
        if a.verbose or not QUIET_RX.search(line):
            out(f"[{stamp()}] {line}" if not a.verbose else line)

    def on_progress(stage, frac):
        st = re.sub(r" — .*$", "", stage)
        if st != last[0]:
            last[0] = st
            out(f"[{stamp()}] == {st}")

    def on_done(scan, err):
        res["scan"], res["err"] = scan, err

    with ScanLock(wait=not a.no_wait):
        out(f"[{stamp()}] NetAudit {na.VERSION} – skan: {V(params['name'])} ({V(' '.join(params['targets']))})")
        job = core.ScanJob(params, priv, on_line, on_progress, on_done)
        try:
            job.run()                        # w tym samym wątku – serwer nie potrzebuje pętli GUI
        except KeyboardInterrupt:
            job.cancel()
            raise SystemExit(T("[!] Przerwano."))
        scan = res.get("scan")
        if not scan:
            raise SystemExit("[!] " + T(res.get("err") or "Skan nie powiódł się."))
        if a.profile:
            profs = core.load_profiles()
            for p in profs:
                if p.get("id") == params.get("profile_id"):
                    p["last_run"] = scan["date"]
            core.save_profiles(profs)
        scans = core.list_scans()
        base, paths, ch, summary = write_reports(scan, scans)
        removed = prune(scan["target_key"], int(a.keep if a.keep is not None else CFG.get("keep") or 0))
    with open(summary, encoding="utf-8") as fh:
        print(fh.read(), end="")
    if removed:
        out(f"Usunięto starsze skany z historii: {removed}")
    run_hook(scan, ch, base, paths, summary)
    if a.fail_on:
        lim = SEV_ORDER.index(a.fail_on)
        if any(SEV_ORDER.index(f["sev"]) <= lim for f in ch["new"]):
            return 2
    return 0


def use_full_tests(params, names):
    """testssl and nuclei for the given names only; a chosen nuclei profile stays as it is."""
    params.update(full_names=names, tls="testssl")
    if params.get("nuclei", "off") == "off":
        params["nuclei"] = "quick"


def save_domain_profile(a, res):
    """Profile with the names on the user's own addresses. New names are reported later, not added."""
    names = [r["name"] for r in res["rows"] if r["status"] == "own"]
    if not names:
        raise ValueError("Żadna nazwa nie prowadzi na Twoje adresy, więc nie ma czego zapisać. Podaj je opcją --own.")
    if find_profile(a.save_profile):
        raise ValueError(f"Profil „{V(a.save_profile)}” już istnieje. Podaj inną nazwę albo usuń go: "
                         "netaudit-server profile-delete")
    params = {"name": a.save_profile, "targets": names, "subdomains": [res["domain"]], "subdomains_ct": a.ct}
    if a.dns_server:
        params.update(dns="server", dns_server=",".join(a.dns_server))
    if a.full_tests:
        use_full_tests(params, a.full_tests)
        unknown = core.unknown_full_names(params)
        if unknown:
            raise ValueError(f"Pełne testy: „{V(unknown[0])}” nie ma na liście celów.")
    _check_profile_name(a.save_profile)
    core.save_profiles([*core.load_profiles(), {"id": uuid.uuid4().hex[:10], "name": a.save_profile, "category": "",
                                                "params": params}])
    addrs = {ip for r in res["rows"] if r["status"] == "own" for ip in r["addrs"]}
    minutes = core.estimate_minutes(len(addrs), len(names), len(a.full_tests or []), bool(ext.testssl_path()),
                                    bool(ext.nuclei_path()))
    out(f"Zapisano profil: {V(a.save_profile)} (nazwy: {len(names)}, szacowany czas skanu: ok. "
        f"{core.fmt_minutes(minutes)})", err=True)


def cmd_subdomains(a):
    """List of subdomains with their addresses and owners. Nothing is scanned."""
    if not md.HAVE_DNS:
        raise SystemExit("[!] " + T("Szukanie subdomen wymaga biblioteki dnspython. Instalacja: "
                                    "apt install python3-dnspython"))
    ok, bad = md.parse_domains(a.domain)
    if bad or len(ok) != 1:
        raise SystemExit("[!] " + T("Wpisz jedną domenę, np. example.com."))
    try:
        own = sd.parse_own(a.own if a.own is not None else core.load_settings().get("own_addresses", []))
        imported = []
        if a.import_file:
            with open(a.import_file, encoding="utf-8", errors="replace") as fh:
                imported = sd.parse_import(fh.read(), ok[0])
            if not imported:
                raise ValueError(f"W pliku nie ma żadnej nazwy z domeny {V(ok[0])}.")
        if a.own is not None:
            core.save_settings({"own_addresses": [str(n) for n in own]})
        res = sd.discover(ok[0], own, ["dict", "axfr", "scans"] + (["ct"] if a.ct else []), imported, core.RAW_DIR,
                          core.list_scans(), a.dns_server, log=lambda m: out(f"[{stamp()}] {m}", err=True))
    except (OSError, ValueError) as e:
        raise SystemExit("[!] " + T(str(e)))
    sd.remember(core.DOMAINS, res)
    if a.save_profile:
        try:
            save_domain_profile(a, res)
        except ValueError as e:
            raise SystemExit("[!] " + T(str(e)))
    if a.json:
        print(json.dumps(res, ensure_ascii=False, indent=2).replace("\ue000", "").replace("\ue001", ""))
        return 0
    table = [(T("Nazwa"), T("Adres IP"), T("Czyj"), T("Skąd wiemy"), T("Uwagi"))]
    for r in res["rows"]:
        note = "; ".join(x for x in (T(r["note"]), T(f"nowa od {r['first']}") if r["new"] else "") if x)
        table.append((r["name"], ", ".join(r["addrs"]) or "-", T(sd.STATUS[r["status"]]),
                      ", ".join(T(sd.SOURCES[s]) for s in r["sources"]), note))
    w = [max(len(row[i]) for row in table) for i in range(5)]
    for row in table:
        print("  ".join(x.ljust(w[i]) for i, x in enumerate(row)).rstrip())
    out("")
    out(sd.summary(res["rows"]))
    return 0


def cmd_profiles(a):
    profs = core.load_profiles()
    if not profs:
        out("Brak profili. Zaimportuj je z aplikacji: netaudit-server profile-import profiles.json")
        return 0
    timers = scheduled()
    rows = []
    for p in sorted(profs, key=lambda p: (p.get("category", ""), p["name"].lower())):
        pp = p.get("params", {})
        rows.append((p.get("id", ""), p["name"], p.get("category", ""), " ".join(pp.get("targets", []))[:40],
                     p.get("last_run", "") or "-", timers.get(p.get("id"), {}).get("calendar", "-")))
    hdr = (T("ID"), T("Nazwa"), T("Kategoria"), T("Cele"), T("Ostatni skan"), T("Harmonogram"))
    w = [max(len(str(r[i])) for r in rows + [hdr]) for i in range(6)]
    for r in [hdr] + rows:
        print("  ".join(str(x).ljust(w[i]) for i, x in enumerate(r)).rstrip())
    return 0


def cmd_profile_show(a):
    p = find_profile(a.profile)
    if not p:
        raise SystemExit(T(f"[!] Nie ma profilu „{V(a.profile)}”."))
    print(json.dumps(p, ensure_ascii=False, indent=2))
    return 0


def valid_id(sid):
    return isinstance(sid, str) and re.fullmatch(r"[a-zA-Z0-9_-]{1,200}", sid) is not None


def _check_profile_id(pid):
    if not valid_id(pid):
        raise SystemExit(T("[!] Profil ma niepoprawny identyfikator – zaimportuj go ponownie."))


def _unit_line(value):
    # Końcowy ukośnik łączy dwie linie w pliku jednostki systemd.
    return (isinstance(value, str) and value.isprintable() and value.strip()
            and not value.rstrip().endswith("\\"))


def _check_profile_name(name):
    if not _unit_line(name):
        raise SystemExit(T("[!] Niepoprawna nazwa profilu. Podaj nazwę w jednym wierszu."))


def cmd_profile_import(a):
    try:
        with open(a.file, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as e:
        raise SystemExit(T(f"[!] Nie można odczytać {V(a.file)}: {V(str(e))}"))
    items = data if isinstance(data, list) else [data]
    cur = [] if a.replace else core.load_profiles()
    n_new = n_upd = 0
    for it in items:
        if not isinstance(it, dict):
            raise SystemExit(T("[!] Niepoprawny format profilu."))
        if "params" not in it:                       # sam słownik parametrów (np. z eksportu skanu)
            targets = it.get("targets", [])
            if not isinstance(targets, list) or not all(isinstance(t, str) for t in targets):
                raise SystemExit(T("[!] Niepoprawny format profilu."))
            it = {"name": it.get("name") or " ".join(targets), "params": it}
        if not isinstance(it["params"], dict) or not isinstance(it.get("category", ""), str):
            raise SystemExit(T("[!] Niepoprawny format profilu."))
        _check_profile_name(it.get("name"))
        it.setdefault("id", uuid.uuid4().hex[:10])
        _check_profile_id(it["id"])
        it.setdefault("category", "")
        ex = next((p for p in cur if p.get("id") == it["id"]), None)
        if ex is None:
            ex = next((p for p in cur if isinstance(p.get("name"), str)
                       and p["name"].lower() == it["name"].lower()), None)
        if ex is not None:
            # Zachowaj powiązanie z istniejącym timerem, o ile identyfikator jest poprawny.
            if valid_id(ex.get("id")):
                it["id"] = ex["id"]
            ex.update(it)
            n_upd += 1
        else:
            cur.append(it)
            n_new += 1
    core.save_profiles(cur)
    out(f"Zaimportowano profile: nowe {n_new}, zaktualizowane {n_upd}.")
    return 0


def cmd_profile_delete(a):
    p = find_profile(a.profile)
    if not p:
        raise SystemExit(T(f"[!] Nie ma profilu „{V(a.profile)}”."))
    if p.get("id") in scheduled():
        schedule_remove(p)
    core.save_profiles([x for x in core.load_profiles() if x is not p and x.get("id") != p.get("id")])
    out(f"Usunięto profil: {V(p['name'])}")
    return 0


def cmd_history(a):
    scans = core.list_scans()
    if a.profile:
        p = find_profile(a.profile)
        scans = [s for s in scans if p and s.get("profile_id") == p.get("id")]
    for s in scans[:a.limit]:
        c = {k: sum(1 for f in s["findings"] if f["sev"] == k) for k in SEV_ORDER}
        new = sum(1 for f in s["findings"] if f.get("new")) if s.get("compared_to") else "-"
        sevs = " ".join(f"{x}{c[k]:>3}" for x, k in zip(T("K W Ś N").split(), SEV_ORDER[:4]))
        print(f"{s['id']}  {s['date']}  {(s.get('name') or ' '.join(s['targets']))[:30]:<30}  {sevs}  "
              + T("nowe:") + f" {new}")
    if not scans:
        out("Historia jest pusta.")
    return 0


def cmd_report(a):
    scans = core.list_scans()
    s = next((x for x in scans if x["id"] == a.scan_id or x["id"].startswith(a.scan_id)), None)
    if not s:
        raise SystemExit(T(f"[!] Nie ma skanu {V(a.scan_id)}. Lista: netaudit-server history"))
    base, paths, ch, summary = write_reports(s, scans, dest=a.out)
    with open(summary, encoding="utf-8") as fh:
        print(fh.read(), end="")
    return 0


def cmd_update_db(a):
    last = [0.0]

    def prog(text, frac):
        if time.time() - last[0] > 10:
            last[0] = time.time()
            out(f"[{stamp()}] {text}" + (f" {frac * 100:.0f}%" if frac is not None else ""))
    try:
        info = cdb.update(progress=prog, log=lambda m: out(f"[{stamp()}] {m}"))
    except cdb.Cancelled:
        raise SystemExit(T("[!] Przerwano – poprzednia baza została bez zmian."))
    except Exception as e:  # noqa: BLE001
        raise SystemExit(T(f"[!] Nie udało się zaktualizować bazy CVE: {V(str(e))}"))
    out(f"Baza CVE: {info['cves']} CVE, {info['kev']} w KEV, {info['size_mb']:.0f} MB")
    return 0


def cmd_status(a):
    out(f"NetAudit {na.VERSION} (wersja serwerowa)")
    out(f"Dane:         {V(CFG['data'])}")
    out(f"Raporty:      {V(CFG['reports'])}")
    out(f"Konfiguracja: {V(CFG['_path'])}" + ("" if os.path.exists(CFG["_path"]) else T(" (brak – ustawienia domyślne)")))
    out(f"Język raportów: {', '.join(CFG['langs'])}")
    out(f"nmap:     {V(core.nmap_path()) or T('BRAK')}" + (T(" (pełne uprawnienia)") if core.nmap_privileged()
                                                         else T(" (bez roota – bez UDP i wykrywania systemu)")))
    out(f"testssl:  {V(ext.testssl_path()) or T('brak (opcjonalny)')}")
    out(f"nuclei:   {V(ext.nuclei_path()) or T('brak (opcjonalny)')}")
    info = cdb.info()
    out("Baza CVE: " + (f"{info['cves']} CVE, {info['kev']} w KEV, z dnia {info['synced'][:10]}" if info
                         else T("brak – netaudit-server update-db")))
    out(f"Profile:  {len(core.load_profiles())}, skany w historii: {len(core.list_scans())}")
    t = scheduled()
    if t:
        out("Harmonogram:")
        names = {p.get("id"): p["name"] for p in core.load_profiles()}
        for pid, d in t.items():
            out(f"  {V(names.get(pid, pid))}: {V(d['calendar'])}" + (f" – następny: {V(d['next'])}" if d.get("next") else ""))
    return 0


# ---------------------------------------------------------------------------
# Harmonogram (systemd)
# ---------------------------------------------------------------------------
def _unit(pid):
    _check_profile_id(pid)
    return f"netaudit-scan@{pid}.timer"


def scheduled():
    """{id_profilu: {"calendar": ..., "next": ...}} z plików timerów."""
    res = {}
    if not os.path.isdir(UNIT_DIR):
        return res
    for fn in os.listdir(UNIT_DIR):
        m = re.fullmatch(r"netaudit-scan@(.+)\.timer", fn)
        if not m or not valid_id(m.group(1)):
            continue
        cal = ""
        try:
            with open(os.path.join(UNIT_DIR, fn), encoding="utf-8") as fh:
                for line in fh:
                    if line.startswith("OnCalendar="):
                        cal = line.split("=", 1)[1].strip()
        except OSError:
            continue
        nxt = ""
        if shutil.which("systemctl"):
            r = subprocess.run(["systemctl", "show", fn, "-p", "NextElapseUSecRealtime", "--value"],
                               capture_output=True, text=True)
            nxt = r.stdout.strip()
        res[m.group(1)] = {"calendar": cal, "next": nxt}
    return res


def _need_root():
    if os.geteuid() != 0:
        raise SystemExit(T("[!] Harmonogram zmienia jednostki systemd – uruchom przez sudo."))
    if not os.path.exists(os.path.join(UNIT_DIR, "netaudit-scan@.service")):
        raise SystemExit(T("[!] Brak jednostki netaudit-scan@.service – uruchom install-server.sh."))


def schedule_remove(p):
    _need_root()
    u = _unit(p["id"])
    subprocess.run(["systemctl", "disable", "--now", u], capture_output=True)
    try:
        os.remove(os.path.join(UNIT_DIR, u))
    except FileNotFoundError:
        pass
    subprocess.run(["systemctl", "daemon-reload"])


def cmd_schedule(a):
    if a.action == "list":
        t = scheduled()
        if not t:
            out("Brak zaplanowanych skanów.")
        names = {p.get("id"): p["name"] for p in core.load_profiles()}
        for pid, d in t.items():
            out(f"{V(names.get(pid, '?'))} [{pid}]: {V(d['calendar'])}" + (f" – następny: {V(d['next'])}" if d["next"] else ""))
        return 0
    p = find_profile(a.profile or "")
    if not p:
        raise SystemExit(T(f"[!] Nie ma profilu „{V(a.profile)}”."))
    _check_profile_id(p.get("id"))
    if a.action == "remove":
        schedule_remove(p)
        out(f"Usunięto harmonogram profilu: {V(p['name'])}")
        return 0
    _check_profile_name(p.get("name"))
    name = p["name"].replace("%", "%%")   # literalny znak procentu w Description=
    cal = a.calendar
    if not _unit_line(cal) or "%" in cal:
        raise SystemExit(T("[!] Niepoprawny termin harmonogramu."))
    _need_root()
    aliases = {"codziennie": "*-*-* 02:30", "daily": "*-*-* 02:30",
               "tydzien": "Sun *-*-* 03:00", "tydzień": "Sun *-*-* 03:00", "weekly": "Sun *-*-* 03:00",
               "miesiac": "*-*-01 03:30", "miesiąc": "*-*-01 03:30", "monthly": "*-*-01 03:30"}
    cal = aliases.get(cal.lower(), cal)
    if shutil.which("systemd-analyze"):
        r = subprocess.run(["systemd-analyze", "calendar", "--", cal], capture_output=True, text=True)
        if r.returncode:
            raise SystemExit(T(f"[!] Niepoprawny termin „{V(cal)}”. Przykłady: \"*-*-* 02:30\" (codziennie), "
                               f"\"Mon *-*-* 03:00\" (poniedziałki), \"*-*-01 04:00\" (1. dzień miesiąca)."))
    unit = (f"[Unit]\nDescription=NetAudit – harmonogram skanu: {name}\n\n"
            f"[Timer]\nOnCalendar={cal}\nPersistent=true\nRandomizedDelaySec={int(a.random_delay)}\n"
            f"Unit=netaudit-scan@{p['id']}.service\n\n[Install]\nWantedBy=timers.target\n")
    with open(os.path.join(UNIT_DIR, _unit(p["id"])), "w", encoding="utf-8") as fh:
        fh.write(unit)
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    subprocess.run(["systemctl", "enable", "--now", _unit(p["id"])], check=True, capture_output=True)
    nxt = scheduled().get(p["id"], {}).get("next", "")
    out(f"Zaplanowano: {V(p['name'])} – {V(cal)}" + (f" (następny: {V(nxt)})" if nxt else ""))
    return 0


# ---------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(
        prog="netaudit-server",
        description=T("NetAudit – wersja serwerowa: skany z terminala i z harmonogramu, raporty do katalogu."),
        epilog=T("Przykłady:\n"
                 "  netaudit-server profile-import profiles.json\n"
                 "  netaudit-server scan --profile \"Serwery publiczne\"\n"
                 "  netaudit-server scan --targets 192.168.1.0/24 --name " + V("Biuro") + "\n"
                 "  sudo netaudit-server schedule set \"Serwery publiczne\" \"Mon *-*-* 03:00\"\n"
                 "  netaudit-server history"),
        formatter_class=argparse.RawDescriptionHelpFormatter)
    _orig = ap.add_argument

    def tr(add):
        def w(*x, **k):
            for key in ("help", "metavar"):
                if isinstance(k.get(key), str):
                    k[key] = T(k[key])
            return add(*x, **k)
        return w
    ap.add_argument = tr(_orig)
    ap.add_argument("--version", action="version", version=f"NetAudit {na.VERSION} (server)")
    ap.add_argument("--config", help="plik konfiguracji (domyślnie /etc/netaudit/server.json)")
    ap.add_argument("--data", help="katalog danych (musi kończyć się na /netaudit)")
    ap.add_argument("--lang", help="język raportów: pl, en albo pl,en")
    sub = ap.add_subparsers(dest="cmd", metavar=T("polecenie"))

    def sp(name, help_):
        p = sub.add_parser(name, help=T(help_), description=T(help_))
        p.add_argument = tr(p.add_argument)
        return p

    s = sp("scan", "uruchom skan (profil albo podane cele) i zapisz raport")
    s.add_argument("--profile", "-p", help="nazwa lub ID profilu")
    s.add_argument("--targets", "-t", nargs="+", metavar="CEL", help="cele bez profilu (ustawienia domyślne)")
    s.add_argument("--name", help="nazwa skanu (przy --targets)")
    s.add_argument("--ports", help="nadpisz porty: 100, 1000, all")
    s.add_argument("--timing", choices=list("012345"), help="nadpisz szybkość nmapa")
    s.add_argument("--keep", type=int, help="ile skanów tych celów trzymać w historii (0 = wszystkie)")
    s.add_argument("--fail-on", type=lambda v: SEV_ALIAS.get(v.upper(), v.upper()), choices=SEV_ORDER[:4],
                   metavar="WAGA", help="zakończ kodem 2, gdy pojawi się nowe znalezisko o tej wadze lub wyższej "
                                        "(KRYTYCZNE, WYSOKIE, ŚREDNIE, NISKIE)")
    s.add_argument("--no-wait", action="store_true", help="nie czekaj, jeśli trwa inny skan")
    s.add_argument("--no-redact", action="store_true",
                   help="nie maskuj haseł i kluczy w dowodach (raport zawiera je jawnym tekstem)")
    s.add_argument("--mail", nargs="+", metavar="DOMENA",
                   help="sprawdź pocztę i DNS domeny: SPF, DMARC, DKIM, AXFR, otwarty resolver "
                        "(bez --targets – tylko domena, bez skanu portów)")
    s.add_argument("--mail-relay", action="store_true",
                   help="z --mail: także test open relay (rozmowa SMTP przerywana przed wysłaniem treści)")
    s.add_argument("--dkim-selector", nargs="+", metavar="SELEKTOR",
                   help="z --mail: dodatkowe selektory DKIM do sprawdzenia")
    s.add_argument("--full-tests", nargs="+", metavar="CEL",
                   help="testssl i nuclei tylko dla tych celów (pozostałe dostają testy podstawowe)")
    s.add_argument("--subdomains", nargs="+", metavar="DOMENA",
                   help="sprawdź też subdomeny domeny i powiadom o nowych (bez ich skanowania)")
    s.add_argument("--subdomains-ct", action="store_true",
                   help="z --subdomains: pytaj też crt.sh (wysyła nazwę domeny na zewnątrz)")
    s.add_argument("-v", "--verbose", action="store_true", help="pełny log nmapa na ekranie")
    s.set_defaults(fn=cmd_scan)

    s = sp("subdomains", "wyszukaj subdomeny i pokaż, dokąd prowadzą (bez skanowania)")
    s.add_argument("domain", metavar="DOMENA")
    s.add_argument("--own", nargs="+", metavar="ADRES",
                   help="adresy IP i podsieci Twoich serwerów (zapamiętywane na kolejne uruchomienia)")
    s.add_argument("--import", dest="import_file", metavar="PLIK", help="plik strefy (BIND) albo lista nazw")
    s.add_argument("--ct", action="store_true",
                   help="zapytaj też crt.sh o certyfikaty (wysyła nazwę domeny na zewnątrz)")
    s.add_argument("--dns-server", nargs="+", metavar="ADRES", help="serwer DNS (domyślnie systemowy)")
    s.add_argument("--save-profile", metavar="NAZWA",
                   help="zapisz nazwy z Twoich adresów jako profil skanu, który powiadamia też o nowych subdomenach")
    s.add_argument("--full-tests", nargs="+", metavar="CEL", help="z --save-profile: testssl i nuclei tylko dla tych nazw")
    s.add_argument("--json", action="store_true", help="wynik jako JSON")
    s.set_defaults(fn=cmd_subdomains)

    s = sp("profiles", "lista profili i ich harmonogramów")
    s.set_defaults(fn=cmd_profiles)
    s = sp("profile-show", "pokaż ustawienia profilu (JSON)")
    s.add_argument("profile")
    s.set_defaults(fn=cmd_profile_show)
    s = sp("profile-import", "importuj profile z pliku profiles.json aplikacji")
    s.add_argument("file")
    s.add_argument("--replace", action="store_true", help="zastąp wszystkie profile zamiast scalać")
    s.set_defaults(fn=cmd_profile_import)
    s = sp("profile-delete", "usuń profil (i jego harmonogram)")
    s.add_argument("profile")
    s.set_defaults(fn=cmd_profile_delete)

    s = sp("history", "historia skanów")
    s.add_argument("--profile", "-p", help="tylko skany tego profilu")
    s.add_argument("--limit", "-n", type=int, default=30, help="ile pozycji (domyślnie 30)")
    s.set_defaults(fn=cmd_history)
    s = sp("report", "utwórz ponownie raport dla skanu z historii")
    s.add_argument("scan_id", help="ID skanu (wystarczy początek)")
    s.add_argument("--out", help="katalog docelowy")
    s.set_defaults(fn=cmd_report)

    s = sp("update-db", "pobierz/zaktualizuj lokalną bazę CVE, KEV i końca wsparcia")
    s.set_defaults(fn=cmd_update_db)
    s = sp("status", "konfiguracja, narzędzia, baza CVE i harmonogram")
    s.set_defaults(fn=cmd_status)

    s = sp("schedule", "harmonogram skanów (systemd, wymaga sudo)")
    s.add_argument("action", choices=["list", "set", "remove"])
    s.add_argument("profile", nargs="?", help="nazwa lub ID profilu")
    s.add_argument("calendar", nargs="?", default="weekly",
                   help="termin systemd OnCalendar albo: codziennie/daily, tydzien/weekly, miesiac/monthly")
    s.add_argument("--random-delay", default=300, type=int,
                   help="losowe opóźnienie startu w sekundach (domyślnie 300)")
    s.set_defaults(fn=cmd_schedule)

    a = ap.parse_args()
    if not getattr(a, "fn", None):
        ap.print_help()
        return 0
    if a.cmd == "schedule" and a.action in ("set", "remove") and not a.profile:
        ap.error(T("podaj profil"))
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
