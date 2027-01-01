# -*- coding: utf-8 -*-
"""
Opcjonalne zewnętrzne narzędzia do testów serwerów WWW:
  • testssl.sh – pełny test konfiguracji TLS (pakiet „testssl.sh” w repozytorium Minta/Ubuntu)
  • nuclei     – podatności i błędy konfiguracji aplikacji WWW (ProjectDiscovery, binarka z GitHuba)

Moduł tylko planuje polecenia i parsuje wyniki; uruchamia je wywołujący (GUI lub CLI),
dzięki czemu postęp i przerywanie działają tak samo jak dla nmapa.

Prywatność:
  • oba narzędzia łączą się wyłącznie z testowanymi serwerami (testssl dodatkowo pyta DNS o rekord CAA),
  • nuclei uruchamiany jest z -ni (bez serwerów OAST/interactsh) i -duc (bez sprawdzania aktualizacji).
"""
import json
import os
import re
import shutil

SEV_MAP_TESTSSL = {"CRITICAL": "KRYTYCZNE", "HIGH": "WYSOKIE", "MEDIUM": "ŚREDNIE", "LOW": "NISKIE"}
SEV_MAP_NUCLEI = {"critical": "KRYTYCZNE", "high": "WYSOKIE", "medium": "ŚREDNIE", "low": "NISKIE", "info": "INFO"}
NUCLEI_SEVERITIES = ["info", "low", "medium", "high", "critical"]
NUCLEI_QUICK_TAGS = "exposure,misconfig,panel,backup,config,wordpress,wp-plugin,wp-theme,kev,takeover"
NUCLEI_EXCLUDE = ["dos", "fuzz", "intrusive", "bruteforce"]

# Czytelne nazwy identyfikatorów testssl (pozostałe pokazywane są z oryginalnym id)
TESTSSL_NAMES = {
    "SSLv2": "włączony SSLv2", "SSLv3": "włączony SSLv3", "TLS1": "włączony TLS 1.0", "TLS1_1": "włączony TLS 1.1",
    "cipherlist_NULL": "szyfrowanie NULL (brak szyfrowania)",
    "cipherlist_aNULL": "szyfry bez uwierzytelnienia (anonimowe)",
    "cipherlist_EXPORT": "szyfry EXPORT", "cipherlist_LOW": "słabe szyfry (LOW)",
    "cipherlist_3DES_IDEA": "szyfry 3DES/IDEA", "cipherlist_OBSOLETED": "przestarzałe szyfry (CBC)",
    "heartbleed": "Heartbleed", "CCS": "CCS Injection", "ticketbleed": "Ticketbleed", "ROBOT": "ROBOT",
    "secure_renego": "niebezpieczna renegocjacja", "secure_client_renego": "renegocjacja inicjowana przez klienta",
    "CRIME_TLS": "CRIME", "BREACH": "BREACH", "POODLE_SSL": "POODLE", "fallback_SCSV": "brak TLS_FALLBACK_SCSV",
    "SWEET32": "SWEET32", "FREAK": "FREAK", "DROWN": "DROWN", "LOGJAM": "Logjam", "BEAST": "BEAST",
    "LUCKY13": "Lucky13", "RC4": "szyfry RC4", "winshock": "Winshock",
    "cert_chain_of_trust": "certyfikat z niezaufanym łańcuchem", "cert_trust": "certyfikat nie pasuje do nazwy",
    "cert_expirationStatus": "certyfikat wygasa lub wygasł", "cert_subjectAltName": "certyfikat bez SAN",
    "cert_revocation": "certyfikat bez CRL/OCSP", "cert_keySize": "za krótki klucz certyfikatu",
    "cert_signatureAlgorithm": "słaby algorytm podpisu certyfikatu", "HSTS": "brak HSTS",
    "security_headers": "brak nagłówków bezpieczeństwa", "overall_grade": "ogólna ocena",
}
# Pozycje LOW, które warto pokazać (reszta LOW to głównie szum, np. pojedyncze szyfry CBC)
TESTSSL_LOW_KEEP = {"TLS1", "TLS1_1", "HSTS", "cert_expirationStatus"}
TESTSSL_SKIP = {"cert_notAfter", "cert_notBefore", "DNS_CAArecord", "scanTime", "FS_TLS12_sig_algs"}


def find_tool(*names):
    extra = [os.path.expanduser("~/.local/bin"), os.path.expanduser("~/go/bin"), "/usr/local/bin"]
    for n in names:
        p = shutil.which(n)
        if p:
            return p
        for d in extra:
            c = os.path.join(d, n)
            if os.path.isfile(c) and os.access(c, os.X_OK):
                return c
    return None


def testssl_path():
    return find_tool("testssl", "testssl.sh")


def nuclei_path():
    return find_tool("nuclei")


def _name_for(host):
    return host.get("target_name") or host["ip"]


def _file_id(host):
    """Part of a result file name: unique for every address and, on a shared address, for every name."""
    fid = re.sub(r"[^0-9A-Za-z]", "_", host["ip"])
    return fid + "_" + re.sub(r"[^0-9A-Za-z.-]", "_", host["target_name"]) if host.get("site_of") else fid


def _bracket(h):
    return f"[{h}]" if ":" in h else h


def _tls_ports(host):
    for p in host["ports"]:
        if p["proto"] != "tcp":
            continue
        if p.get("tunnel") == "ssl" or "ssl-cert" in p.get("scripts", {}) or p["name"] in ("https", "https-alt"):
            yield p["port"]


def tls_endpoints(host):
    return list(_tls_ports(host))


def web_endpoints(host):
    name = _bracket(_name_for(host))
    out = []
    for p in host["ports"]:
        if p["proto"] != "tcp":
            continue
        n = p["name"] or ""
        if "http" not in n and p["port"] not in (80, 443, 8080, 8443):
            continue
        tls = p.get("tunnel") == "ssl" or n in ("https", "https-alt") or "ssl-cert" in p.get("scripts", {})
        out.append((p["port"], f"{'https' if tls else 'http'}://{name}:{p['port']}"))
    return out


# ---------------------------------------------------------------------------
# testssl.sh
# ---------------------------------------------------------------------------
def testssl_file(host, port, workdir):
    return os.path.join(workdir, f"testssl_{_file_id(host)}_{port}.json")


def drop_basic_tls(host, workdir, scripts, completed=None):
    """Ports checked by testssl do not need the same findings from nmap's basic TLS scripts again."""
    for p in host["ports"]:
        if p["proto"] != "tcp":
            continue
        path = testssl_file(host, p["port"], workdir)
        if (completed is None or path in completed) and os.path.exists(path):
            p["scripts"] = {k: v for k, v in p.get("scripts", {}).items() if k not in scripts}


TESTSSL_PER_ADDRESS = 8
TESTSSL_MAX_JOBS = 64


def plan_testssl(hosts, workdir, binary, log=None, on_incomplete=lambda: None):
    """Zwraca listę (etykieta, polecenie, funkcja_parsująca)."""
    jobs, counts, examples = [], {}, []
    skipped = 0
    for h in hosts.values():
        ip = h["ip"]
        for port in _tls_ports(h):
            if counts.get(ip, 0) >= TESTSSL_PER_ADDRESS or len(jobs) >= TESTSSL_MAX_JOBS:
                skipped += 1
                if len(examples) < 5:
                    examples.append(f"{_bracket(ip)}:{port}")
                continue
            counts[ip] = counts.get(ip, 0) + 1
            name = _name_for(h)
            v6 = ":" in h["ip"]
            jf = testssl_file(h, port, workdir)
            if os.path.exists(jf):
                os.remove(jf)
            cmd = [binary, "--quiet", "--color", "0", "--warnings", "batch", "--jsonfile", jf,
                   "--connect-timeout", "10", "--openssl-timeout", "10"]
            if name != h["ip"]:
                cmd += ["--ip", h["ip"]]
            if v6:
                cmd.append("-6")
            cmd.append(f"{_bracket(name)}:{port}")
            jobs.append((f"testssl {name}:{port}", cmd,
                         (lambda jf=jf, h=h, port=port: parse_testssl(jf, h, port))))
    if skipped:
        on_incomplete()
        if log:
            log(f"Pominięte testy TLS po osiągnięciu limitu: {skipped} ({', '.join(examples)})")
    return jobs


# przyczyny z testssl (verify_retcode_helper) -> opis po polsku
CHAIN_CAUSES = {
    "chain incomplete": "brak certyfikatu pośredniego",
    "self signed CA in chain": "samopodpisany root CA dosłany w łańcuchu",
    "self signed": "certyfikat samopodpisany",
    "expired": "certyfikat wygasł",
    "not yet valid": "certyfikat jeszcze nieważny",
    "issuer cert missing": "brak certyfikatu wystawcy",
}
MAINSTREAM_STORES = {"Mozilla", "Microsoft", "Apple"}


def _cause(text):
    for k in sorted(CHAIN_CAUSES, key=len, reverse=True):
        if f"({k})" in text:
            return k
    return None


def chain_finding(finding):
    """cert_chain_of_trust z testssl → (waga, tytuł, opis). Rozróżnia łańcuch niezaufany wszędzie
    od łańcucha, który działa w przeglądarkach, a odrzucają go tylko niektóre magazyny zaufania."""
    m = re.match(r"Some certificate trust checks failed -> (.*?)\s*,\s*OK -> (.*)$", finding, re.S)
    if m:
        bad = re.findall(r"(\w+) \(([^)]+)\)", m.group(1))
        ok = m.group(2).split()
        bad_txt = ", ".join(f"{st} ({CHAIN_CAUSES.get(c, c)})" for st, c in bad)
        causes = {c for _, c in bad}
        strict_only = all(st == "Java" for st, _ in bad)
        if strict_only:
            sev = "NISKIE"
        elif MAINSTREAM_STORES & set(ok) and causes <= {"self signed CA in chain"}:
            sev = "NISKIE"              # nadmiarowy root w łańcuchu – przeglądarki działają
        elif MAINSTREAM_STORES & set(ok):
            sev = "ŚREDNIE"
        else:
            sev = "WYSOKIE"
        return (sev, "TLS: łańcuch certyfikatu odrzucany przez część klientów",
                f"Odrzucają: {bad_txt}. Akceptują: {', '.join(ok)}. Szyfrowanie działa, a certyfikat jest "
                f"ważny – problem dotyczy klientów korzystających z odrzucających magazynów zaufania. — testssl.sh")
    cause = _cause(finding)
    if cause == "chain incomplete":
        return ("WYSOKIE", "TLS: niepełny łańcuch certyfikatu (brak pośredniego)",
                "Żaden magazyn zaufania nie zbudował łańcucha – serwer nie wysyła certyfikatu pośredniego. "
                "Przeglądarki na komputerach czasem go dociągają, telefony, curl i integracje – nie. — testssl.sh")
    if cause in ("self signed", "self signed CA in chain"):
        return ("WYSOKIE", "TLS: certyfikat z niezaufanym łańcuchem",
                f"Żaden magazyn zaufania go nie akceptuje: {CHAIN_CAUSES[cause]}. Klienci zobaczą ostrzeżenie "
                "i nie da się odróżnić tego serwera od podstawionego (MITM). — testssl.sh")
    desc = CHAIN_CAUSES.get(cause, finding)
    return ("KRYTYCZNE", "TLS: certyfikat z niezaufanym łańcuchem",
            f"Żaden magazyn zaufania go nie akceptuje: {desc}. — testssl.sh")


def parse_testssl(path, host, port):
    """None oznacza niedokończony lub nieprawidłowy plik, [] oznacza brak znalezisk."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (ValueError, OSError):
        return None
    if not isinstance(data, list) or not all(isinstance(row, dict) for row in data):
        return None
    pid = f"{port}/tcp"
    out, ciphers = [], {}

    def add(sev, title, detail):
        out.append({"ip": host["ip"], "hostname": host["hostname"], "port": pid, "sev": sev,
                    "title": title, "detail": detail})

    reasons = [re.sub(r"^Grade capped to (\S+)\.\s*", r"ograniczona do \1: ", (x.get("finding") or "").strip())
               for x in data if (x.get("id") or "").startswith("grade_cap_reason")]
    grade = None
    for x in data:
        sid, sev, finding = x.get("id", ""), x.get("severity", ""), (x.get("finding") or "").strip()
        sid = re.sub(r" <hostCert#\d+>$", "", sid)          # kilka certyfikatów na jednym porcie
        if sid == "cert_chain_of_trust" and sev == "CRITICAL":
            add(*chain_finding(finding))
            continue
        if sid == "overall_grade" and sev in SEV_MAP_TESTSSL:
            grade = (SEV_MAP_TESTSSL[sev], finding)
            continue
        if sev == "FATAL":
            add("NISKIE", "TLS: testssl nie mógł przetestować usługi", finding[:200])
            continue
        if sev not in SEV_MAP_TESTSSL or sid in TESTSSL_SKIP:
            continue
        if sid.startswith("cipher-"):
            ciphers.setdefault(sev, []).append(finding.split()[2] if len(finding.split()) > 2 else finding)
            continue
        if sev == "LOW" and sid not in TESTSSL_LOW_KEEP:
            continue
        name = TESTSSL_NAMES.get(sid, sid)
        if sid == "security_headers" and finding in ("--", ""):
            finding = "brak typowych nagłówków (CSP, X-Frame-Options, X-Content-Type-Options…)"
        detail = finding + (f" ({x['cve']})" if x.get("cve") else "")
        msev = SEV_MAP_TESTSSL[sev]
        if sid == "BREACH" and msev in ("ŚREDNIE", "WYSOKIE"):
            msev = "NISKIE"       # wymaga podsłuchu ofiary i tysięcy zapytań – zwykle niskie realne ryzyko
        add(msev, f"TLS: {name}", detail + " — testssl.sh")
    if grade:
        # ocena ogólna wynika z pozostałych znalezisk – nie może być od nich groźniejsza
        order = ["INFO", "NISKIE", "ŚREDNIE", "WYSOKIE", "KRYTYCZNE"]
        worst = max((order.index(f["sev"]) for f in out), default=None)
        gsev = grade[0] if worst is None else order[min(order.index(grade[0]), worst)]
        why = ("; powód: " + "; ".join(reasons)) if reasons else ""
        add(gsev, "TLS: ogólna ocena", f"ocena {grade[1]}{why} — testssl.sh")
    bad = [s for s in ("CRITICAL", "HIGH", "MEDIUM") if s in ciphers]
    if bad:
        worst = bad[0]
        names = sorted({n for s in bad for n in ciphers[s]})
        add(SEV_MAP_TESTSSL[worst], "TLS: niebezpieczne zestawy szyfrów",
            f"{len(names)} szyfrów, np. " + ", ".join(names[:4]) + " — testssl.sh")
    return out


# ---------------------------------------------------------------------------
# nuclei
# ---------------------------------------------------------------------------
def plan_nuclei(hosts, workdir, binary, profile="quick", min_sev="low", allow_login=False):
    jobs = []
    sevs = NUCLEI_SEVERITIES[NUCLEI_SEVERITIES.index(min_sev):] if min_sev in NUCLEI_SEVERITIES else NUCLEI_SEVERITIES[1:]
    excl = NUCLEI_EXCLUDE + ([] if allow_login else ["default-login"])
    for h in hosts.values():
        eps = web_endpoints(h)
        if not eps:
            continue
        safe = _file_id(h)
        lst = os.path.join(workdir, f"nuclei_{safe}.txt")
        res = os.path.join(workdir, f"nuclei_{safe}.jsonl")
        with open(lst, "w", encoding="utf-8") as fh:
            fh.write("\n".join(u for _, u in eps) + "\n")
        if os.path.exists(res):
            os.remove(res)
        cmd = [binary, "-l", lst, "-jsonl", "-o", res, "-silent", "-nc",
               "-duc", "-ni",               # bez sprawdzania aktualizacji i bez serwerów OAST (interactsh)
               "-rl", "50", "-c", "10", "-timeout", "10",
               "-severity", ",".join(sevs), "-etags", ",".join(excl)]
        cmd += ["-tags", NUCLEI_QUICK_TAGS] if profile == "quick" else ["-type", "http"]
        jobs.append((f"nuclei {_name_for(h)}", cmd, (lambda res=res, h=h: parse_nuclei(res, h))))
    return jobs


def parse_nuclei(path, host):
    if not os.path.exists(path):
        return []
    groups = {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            try:
                d = json.loads(line)
            except ValueError:
                continue
            info = d.get("info") or {}
            m = re.search(r":(\d+)(?:/|$)", d.get("matched-at") or d.get("host") or "")
            port = f"{m.group(1)}/tcp" if m else "-"
            key = (d.get("template-id"), port)
            g = groups.setdefault(key, {"name": info.get("name") or d.get("template-id"),
                                        "sev": SEV_MAP_NUCLEI.get((info.get("severity") or "").lower(), "INFO"),
                                        "port": port, "where": set(), "matchers": set(), "extra": set(),
                                        "cve": set(), "cvss": None})
            if d.get("matched-at"):
                g["where"].add(d["matched-at"])
            if d.get("matcher-name"):
                g["matchers"].add(d["matcher-name"])
            for e in d.get("extracted-results") or []:
                g["extra"].add(str(e)[:60])
            cls = info.get("classification") or {}
            for c in cls.get("cve-id") or []:
                g["cve"].add(c.upper())
            if cls.get("cvss-score"):
                g["cvss"] = cls["cvss-score"]
    out = []
    for (tid, _), g in groups.items():
        parts = [", ".join(sorted(g["where"])[:2])]
        if g["matchers"]:
            parts.append(", ".join(sorted(g["matchers"])[:8]))
        if g["extra"]:
            parts.append("wynik: " + ", ".join(sorted(g["extra"])[:3]))
        if g["cve"]:
            parts.append(", ".join(sorted(g["cve"])) + (f" (CVSS {g['cvss']})" if g["cvss"] else ""))
        sev, title = g["sev"], f"Web: {g['name']}"
        if "outdated_version" in g["matchers"] and sev == "INFO":
            sev, title = "NISKIE", f"Web: nieaktualna wersja – {g['name'].replace(' Detection', '')}"
        out.append({"ip": host["ip"], "hostname": host["hostname"], "port": g["port"], "sev": sev,
                    "title": title, "detail": " — ".join(p for p in parts if p) + f" — nuclei:{tid}"})
    return out
