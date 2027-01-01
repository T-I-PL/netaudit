# -*- coding: utf-8 -*-
"""
Lokalna baza CVE dla NetAudit — dopasowanie podatności w pełni offline.

Pobierane są wyłącznie publiczne, hurtowe pliki (identyczne dla każdego, kto je ściąga):
  • NVD JSON 2.0 – wszystkie CVE z konfiguracjami CPE i zakresami wersji (nvd.nist.gov)
  • CISA KEV     – podatności aktywnie wykorzystywane w atakach (cisa.gov)
  • FIRST EPSS   – prawdopodobieństwo wykorzystania podatności w ciągu 30 dni
Dopasowanie wykrytych wersji do CVE odbywa się lokalnie w SQLite, więc podczas skanu
żadna informacja o Twojej sieci nie opuszcza komputera.

Pobieranie respektuje zmienne https_proxy / HTTPS_PROXY (np. jeśli chcesz ściągać przez VPN).
"""
import netaudit_storage as storage
import codecs
from contextlib import closing
import csv
import datetime as dt
import gzip
import json
import os
import re
import sqlite3
import tempfile
import urllib.request

DATA_DIR = os.path.join(os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share"), "netaudit")
DB_PATH = os.path.join(DATA_DIR, "cve.sqlite")

FEED_BASE = os.environ.get("NETAUDIT_FEED_BASE", "https://nvd.nist.gov/feeds/json/cve/2.0")
KEV_URLS = [os.environ.get("NETAUDIT_KEV_URL") or
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"]
EPSS_URLS = [os.environ.get("NETAUDIT_EPSS_URL") or "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
             "https://epss.cyentia.com/epss_scores-current.csv.gz"]
UA = "cve-sync/1.0"
SCHEMA_VERSION = "2"   # 2: wpisy firmware urządzeń (part "o"), tabela końca wsparcia
EOL_BASE = os.environ.get("NETAUDIT_EOL_BASE", "https://endoflife.date/api")
# Produkty, dla których pobieramy daty końca wsparcia z endoflife.date (brakujące są pomijane)
EOL_SLUGS = ["synology-dsm", "qnap-qts", "esxi", "vcenter", "msexchange", "windows-server", "sharepoint",
             "php", "nginx", "apache-http-server", "tomcat", "nextcloud", "confluence", "jira-software",
             "grafana", "jenkins", "gitlab", "gitea", "elasticsearch", "kibana", "solr", "postgresql", "mysql",
             "mariadb", "mongodb", "redis", "zabbix", "roundcube", "moodle", "drupal", "wordpress", "joomla",
             "phpmyadmin", "opnsense", "pfsense", "proxmox-ve", "fortios", "panos", "mikrotik", "openssh"]
# Producenci systemów ogólnego przeznaczenia: poziomu łatek nie da się ustalić skanem, więc ich wpisów
# "o" (system operacyjny) nie dopasowujemy. Firmware urządzeń (Synology, MikroTik, Fortinet…) – tak.
GENERAL_OS_VENDORS = {"microsoft", "linux", "apple", "canonical", "debian", "redhat", "fedoraproject", "suse",
                      "opensuse", "oracle", "freebsd", "netbsd", "openbsd", "google", "centos", "almalinux",
                      "rockylinux", "gentoo", "archlinux", "novell", "ibm", "sun", "hp", "android"}
FIRST_YEAR = 2002
INCREMENTAL_MAX_AGE = dt.timedelta(days=7)   # plik "modified" obejmuje ostatnie 8 dni

SCHEMA = """
CREATE TABLE IF NOT EXISTS cve(id TEXT PRIMARY KEY, score REAL, cvss_ver TEXT, published TEXT, summary TEXT);
CREATE TABLE IF NOT EXISTS cpe_match(cve TEXT, vendor TEXT, product TEXT, version TEXT, upd TEXT,
                                     vsi TEXT, vse TEXT, vei TEXT, vee TEXT);
CREATE TABLE IF NOT EXISTS kev(cve TEXT PRIMARY KEY, added TEXT, ransomware TEXT, name TEXT);
CREATE TABLE IF NOT EXISTS epss(cve TEXT PRIMARY KEY, score REAL, pct REAL);
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS eol(slug TEXT, cycle TEXT, eol TEXT, latest TEXT, PRIMARY KEY(slug, cycle));
"""
INDEXES = """
CREATE INDEX IF NOT EXISTS ix_vp ON cpe_match(vendor, product);
CREATE INDEX IF NOT EXISTS ix_cve ON cpe_match(cve);
CREATE INDEX IF NOT EXISTS ix_p ON cpe_match(product);
"""


class Cancelled(Exception):
    pass


# ---------------------------------------------------------------------------
# Porównywanie wersji
# ---------------------------------------------------------------------------
PRE = {"alpha", "beta", "rc", "pre", "dev", "preview"}


def _tok(s):
    return [int(t) if t.isdigit() else t for t in re.findall(r"\d+|[a-z]+", (s or "").lower())]


def vercmp(a, b):
    """-1 / 0 / 1. Obsługuje 7.4p1, 1.0.2k, 2.4.58, 3.0.0-rc1 itp."""
    ta, tb = _tok(a), _tok(b)
    for x, y in zip(ta, tb):
        if x == y:
            continue
        if isinstance(x, int) and isinstance(y, int):
            return -1 if x < y else 1
        if isinstance(x, str) and isinstance(y, str):
            if (x in PRE) != (y in PRE):
                return -1 if x in PRE else 1
            return -1 if x < y else 1
        return -1 if isinstance(x, str) else 1
    if len(ta) == len(tb):
        return 0
    longer, sign = (ta, 1) if len(ta) > len(tb) else (tb, -1)
    extra = longer[min(len(ta), len(tb))]
    if isinstance(extra, str) and extra in PRE:
        return -sign
    return sign


def _generic(v):
    return v in (None, "", "*", "-")


def version_matches(ver, v, u, vsi, vse, vei, vee):
    """Czy wykryta wersja `ver` pasuje do wpisu konfiguracji NVD."""
    if not _generic(v):
        if vercmp(v, ver) == 0:
            return True
        if not _generic(u) and vercmp(v + u, ver) == 0:
            return True
        if _generic(u) and ver.lower().startswith(v.lower()) and not re.match(r"[\d.]", ver[len(v):]):
            return True
        return False
    if not any((vsi, vse, vei, vee)):
        return False          # "wszystkie wersje" bez zakresu – zbyt ogólne, pomijamy
    if vsi and vercmp(ver, vsi) < 0:
        return False
    if vse and vercmp(ver, vse) <= 0:
        return False
    if vei and vercmp(ver, vei) > 0:
        return False
    if vee and vercmp(ver, vee) >= 0:
        return False
    return True


# ---------------------------------------------------------------------------
# Strumieniowe czytanie dużych plików JSON (bez ładowania całości do RAM)
# ---------------------------------------------------------------------------
MIB = 1 << 20
MAX_DOWNLOAD = 128 * MIB
MAX_NVD = 1024 * MIB
MAX_HEADER = 2 * MIB
MAX_ENTRY = 16 * MIB
MAX_EPSS = 64 * MIB
MAX_KEV = 16 * MIB
MAX_EOL = 2 * MIB


def _check_size(size, limit):
    if size > limit:
        raise ValueError(f"Przekroczono limit rozmiaru danych: {limit} B")


def _chunks(stream, limit, chunk_size, cancelled=lambda: False):
    total = 0
    while True:
        if cancelled():
            raise Cancelled()
        chunk = stream.read(min(chunk_size, limit - total + 1))
        if not chunk:
            return
        total += len(chunk)
        _check_size(total, limit)
        yield chunk


def _json(stream, limit):
    return json.loads(b"".join(_chunks(stream, limit, 65536)).decode("utf-8"))


def iter_feed(path, key="vulnerabilities", cancelled=lambda: False):
    with gzip.open(path, "rb") as fh:
        chunks = codecs.iterdecode(_chunks(fh, MAX_NVD, MIB, cancelled), "utf-8")
        yield from _entries(chunks, key)


def _entries(chunks, key):
    dec = json.JSONDecoder()
    marker = f'"{key}"'
    buf = ""
    for chunk in chunks:
        buf += chunk
        i = buf.find(marker)
        j = buf.find("[", i) if i >= 0 else -1
        if j >= 0:
            _check_size(j + 1, MAX_HEADER)
            buf = buf[j + 1:]
            break
        _check_size(len(buf), MAX_HEADER)
    else:
        raise ValueError("Niepoprawny plik NVD")

    pos = 0
    while True:
        while pos < len(buf) and buf[pos] in " \t\r\n,":
            pos += 1
        if pos < len(buf):
            if buf[pos] == "]":
                # Sprawdź również limit oraz sumę kontrolną na końcu gzip.
                for _ in chunks:
                    pass
                return
            try:
                obj, end = dec.raw_decode(buf, pos)
            except json.JSONDecodeError:
                _check_size(len(buf) - pos, MAX_ENTRY)
            else:
                _check_size(end - pos, MAX_ENTRY)
                yield obj
                pos = end
                continue
        chunk = next(chunks, None)
        if chunk is None:
            raise ValueError("Niepoprawny plik NVD")
        buf, pos = buf[pos:] + chunk, 0


# ---------------------------------------------------------------------------
# Import
# ---------------------------------------------------------------------------
def _cvss(metrics):
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        arr = (metrics or {}).get(key) or []
        if arr:
            pick = next((x for x in arr if x.get("type") == "Primary"), arr[0])
            d = pick.get("cvssData", {})
            return d.get("baseScore"), d.get("version")
    return None, None


def _split_cpe23(s):
    return [p.replace("\\", "") for p in re.split(r"(?<!\\):", s)]


def _import_cve(con, item):
    c = item.get("cve") or {}
    cid = c.get("id")
    if not cid:
        return
    con.execute("DELETE FROM cpe_match WHERE cve=?", (cid,))
    if c.get("vulnStatus") == "Rejected":
        con.execute("DELETE FROM cve WHERE id=?", (cid,))
        return
    score, ver = _cvss(c.get("metrics"))
    desc = next((d.get("value", "") for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
    con.execute("INSERT OR REPLACE INTO cve VALUES (?,?,?,?,?)",
                (cid, score, ver, (c.get("published") or "")[:10], desc[:400]))
    rows = set()
    for conf in c.get("configurations") or []:
        for node in conf.get("nodes") or []:
            for m in node.get("cpeMatch") or []:
                if not m.get("vulnerable"):
                    continue
                p = _split_cpe23(m.get("criteria", ""))
                if len(p) < 7 or p[2] not in ("a", "o"):
                    continue
                if p[2] == "o" and p[3].lower() in GENERAL_OS_VENDORS:
                    continue   # systemy ogólne – poziomu łatek nie da się ustalić skanem
                rows.add((cid, p[3].lower(), p[4].lower(), p[5], p[6],
                          m.get("versionStartIncluding"), m.get("versionStartExcluding"),
                          m.get("versionEndIncluding"), m.get("versionEndExcluding")))
    if rows:
        con.executemany("INSERT INTO cpe_match VALUES (?,?,?,?,?,?,?,?,?)", rows)


def _download(url, dest, progress, label, cancelled, limit=None):
    limit = min(MAX_DOWNLOAD, limit) if limit is not None else MAX_DOWNLOAD
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=120) as r:
        length = r.headers.get("Content-Length") or "0"
        if not re.fullmatch(r"[0-9]{1,20}", length):
            raise ValueError("Niepoprawny nagłówek Content-Length")
        total = int(length)
        _check_size(total, limit)
        done = 0
        with open(dest, "wb") as f:
            for chunk in _chunks(r, limit, 1 << 16, cancelled):
                f.write(chunk)
                done += len(chunk)
                progress(f"{label} – {done / 1048576:.1f} MB", min(done / total, 1) if total else None)


def _import_feed(con, url, tmpdir, progress, label, cancelled, log):
    gz = os.path.join(tmpdir, "feed.json.gz")
    _download(url, gz, progress, f"Pobieranie {label}", cancelled)
    n = 0
    for item in iter_feed(gz, cancelled=cancelled):
        _import_cve(con, item)
        n += 1
        if n % 2000 == 0:
            if cancelled():
                raise Cancelled()
            progress(f"Import {label} – {n} CVE", None)
    con.commit()
    os.remove(gz)
    log(f"{label}: {n} CVE")
    return n


def _import_kev(con, tmpdir, progress, cancelled, log):
    for url in KEV_URLS:
        try:
            p = os.path.join(tmpdir, "kev.json")
            _download(url, p, progress, "Pobieranie CISA KEV", cancelled, MAX_KEV)
            with open(p, "rb") as fh:
                data = _json(fh, MAX_KEV)
            with con:
                con.execute("DELETE FROM kev")
                con.executemany("INSERT OR REPLACE INTO kev VALUES (?,?,?,?)",
                                ((v["cveID"], v.get("dateAdded"), v.get("knownRansomwareCampaignUse"),
                                  v.get("vulnerabilityName")) for v in data["vulnerabilities"]))
            log(f"CISA KEV: {len(data.get('vulnerabilities', []))} wpisów")
            return
        except Cancelled:
            raise
        except Exception as e:  # noqa: BLE001
            log(f"Uwaga: nie udało się pobrać KEV z {url}: {e}")


def _epss_lines(stream, cancelled):
    total = 0
    while True:
        if cancelled():
            raise Cancelled()
        line = stream.readline(min(MAX_EPSS - total, 4096) + 1)
        if not line:
            return
        total += len(line)
        _check_size(total, MAX_EPSS)
        _check_size(len(line), 4096)
        if not line.startswith(b"#"):
            yield line.decode("utf-8")


def _import_epss(con, tmpdir, progress, cancelled, log):
    for url in EPSS_URLS:
        try:
            p = os.path.join(tmpdir, "epss.csv.gz")
            _download(url, p, progress, "Pobieranie EPSS", cancelled)
            with gzip.open(p, "rb") as fh, con:
                reader = csv.DictReader(_epss_lines(fh, cancelled))
                con.execute("DELETE FROM epss")
                rows = ((r["cve"], float(r["epss"]), float(r["percentile"])) for r in reader)
                result = con.executemany("INSERT OR REPLACE INTO epss VALUES (?,?,?)", rows)
                if not result.rowcount:
                    raise ValueError("Niepoprawny plik EPSS")
            log(f"EPSS: {result.rowcount} wpisów")
            return
        except Cancelled:
            raise
        except Exception as e:  # noqa: BLE001
            log(f"Uwaga: nie udało się pobrać EPSS z {url}: {e}")


def _import_eol(con, tmpdir, progress, cancelled, log):
    ok = 0
    for i, slug in enumerate(EOL_SLUGS, 1):
        if cancelled():
            raise Cancelled()
        progress(f"Daty końca wsparcia ({i}/{len(EOL_SLUGS)})", i / len(EOL_SLUGS))
        try:
            req = urllib.request.Request(f"{EOL_BASE}/{slug}.json", headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=30) as r:
                data = _json(r, MAX_EOL)
        except Exception:  # noqa: BLE001 – brak produktu w serwisie albo błąd sieci: pomijamy
            continue
        if not isinstance(data, list) or not all(isinstance(c, dict) for c in data):
            continue
        con.execute("DELETE FROM eol WHERE slug=?", (slug,))
        for c in data:
            cyc = str(c.get("cycle", "")).strip()
            if not cyc:
                continue
            e = c.get("eol")
            e = ("true" if e else "false") if isinstance(e, bool) else str(e or "false")
            con.execute("INSERT OR REPLACE INTO eol VALUES (?,?,?,?)", (slug, cyc, e, str(c.get("latest") or "")))
        ok += 1
    con.commit()
    log(f"Daty końca wsparcia: {ok} z {len(EOL_SLUGS)} produktów")


def _meta_get(con, k):
    r = con.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
    return r[0] if r else None


def update(progress=lambda *a: None, log=lambda *a: None, cancelled=lambda: False, full=None):
    """Aktualizuje bazę. full=None → automatycznie (pełna przy braku bazy lub gdy starsza niż 7 dni)."""
    storage.private_dir(DATA_DIR)
    if os.path.lexists(DB_PATH):
        with storage.read_private(DB_PATH):
            pass
    now = dt.datetime.now(dt.timezone.utc)
    if full is None:
        full = True
        if os.path.exists(DB_PATH):
            try:
                with closing(sqlite3.connect(DB_PATH)) as c:
                    last = _meta_get(c, "nvd_synced")
                    schema = _meta_get(c, "schema")
                if last and schema == SCHEMA_VERSION and now - dt.datetime.fromisoformat(last) < INCREMENTAL_MAX_AGE:
                    full = False
            except Exception:  # noqa: BLE001
                full = True

    with tempfile.TemporaryDirectory(prefix="netaudit_cve_", dir=DATA_DIR) as tmp:
        if full:
            # Prywatna baza robocza na tym samym systemie plików co cel.
            target = os.path.join(tmp, "cve.sqlite")
            with closing(sqlite3.connect(target)) as con:
                os.chmod(target, 0o600)
                con.executescript(SCHEMA)
                con.execute("PRAGMA synchronous=OFF")
                # indeks potrzebny do DELETE przy imporcie; tworzony na pustej tabeli jest tani
                con.execute("CREATE INDEX IF NOT EXISTS ix_cve ON cpe_match(cve)")
                years = list(range(FIRST_YEAR, now.year + 1))
                log(f"Pełna synchronizacja NVD: {len(years)} plików rocznych + zmiany z ostatnich dni")
                for i, y in enumerate(years, 1):
                    _import_feed(con, f"{FEED_BASE}/nvdcve-2.0-{y}.json.gz", tmp, progress,
                                 f"NVD {y} ({i}/{len(years)})", cancelled, log)
                _import_feed(con, f"{FEED_BASE}/nvdcve-2.0-modified.json.gz", tmp, progress,
                             "NVD – ostatnie zmiany", cancelled, log)
                _import_kev(con, tmp, progress, cancelled, log)
                _import_epss(con, tmp, progress, cancelled, log)
                _import_eol(con, tmp, progress, cancelled, log)
                progress("Budowanie indeksów…", None)
                con.executescript(INDEXES)
                con.execute("INSERT OR REPLACE INTO meta VALUES ('nvd_synced', ?)", (now.isoformat(),))
                con.execute("INSERT OR REPLACE INTO meta VALUES ('full_synced', ?)", (now.isoformat(),))
                con.execute("INSERT OR REPLACE INTO meta VALUES ('schema', ?)", (SCHEMA_VERSION,))
                con.commit()
            os.replace(target, DB_PATH)
        else:
            with closing(sqlite3.connect(DB_PATH)) as con:
                log("Aktualizacja przyrostowa (zmiany z ostatnich 8 dni)")
                _import_feed(con, f"{FEED_BASE}/nvdcve-2.0-modified.json.gz", tmp, progress,
                             "NVD – ostatnie zmiany", cancelled, log)
                _import_kev(con, tmp, progress, cancelled, log)
                _import_epss(con, tmp, progress, cancelled, log)
                _import_eol(con, tmp, progress, cancelled, log)
                progress("Sprawdzanie indeksów…", None)
                con.executescript(INDEXES)
                con.execute("INSERT OR REPLACE INTO meta VALUES ('nvd_synced', ?)", (now.isoformat(),))
                con.commit()
    return info()


def info():
    if not os.path.exists(DB_PATH):
        return None
    try:
        with closing(sqlite3.connect(DB_PATH)) as c:
            synced = _meta_get(c, "nvd_synced")
            if not synced:
                return None
            return {"cves": c.execute("SELECT COUNT(*) FROM cve").fetchone()[0],
                    "kev": c.execute("SELECT COUNT(*) FROM kev").fetchone()[0],
                    "schema_ok": _meta_get(c, "schema") == SCHEMA_VERSION,
                    "synced": synced, "size_mb": os.path.getsize(DB_PATH) / 1048576}
    except Exception:  # noqa: BLE001
        return None


# ---------------------------------------------------------------------------
# Wyszukiwanie
# ---------------------------------------------------------------------------
CPE22 = re.compile(r"^cpe:/([aho]):([^:]*):([^:]*)(?::([^:]*))?(?::([^:]*))?")


class CveDB:
    def __init__(self, path=DB_PATH):
        self.con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)

    @staticmethod
    def available():
        return info() is not None

    @staticmethod
    def _pick_version(cver, cupd, svc_version):
        tok = (svc_version or "").split()[0] if svc_version else ""
        if not _generic(cver):
            v = cver + ("" if _generic(cupd) else cupd)
            if tok and tok.lower().startswith(v.lower()) and len(tok) > len(v):
                return tok
            return v
        return tok if re.match(r"\d", tok or "") else None

    def lookup(self, cpes, svc_version):
        found = set()
        for c in cpes or []:
            m = CPE22.match(c or "")
            if not m or m.group(1) not in ("a", "o"):
                continue
            part, vendor, product, cver, cupd = m.groups()
            if part == "o" and vendor.lower() in GENERAL_OS_VENDORS:
                continue
            ver = self._pick_version(cver, cupd, svc_version)
            if not ver:
                continue
            for row in self.con.execute(
                    "SELECT cve,version,upd,vsi,vse,vei,vee FROM cpe_match WHERE vendor=? AND product=?",
                    (vendor.lower(), product.lower())):
                if row[0] not in found and version_matches(ver, *row[1:]):
                    found.add(row[0])
        return self._enrich(found)

    def lookup_product(self, product, version):
        """Dopasowanie po samej nazwie produktu (np. wtyczki WordPress, gdzie producent jest nieznany)."""
        if not version or not self._has_index("ix_p"):
            return []
        found = set()
        for row in self.con.execute(
                "SELECT cve,version,upd,vsi,vse,vei,vee FROM cpe_match WHERE product=?", (product.lower(),)):
            if row[0] not in found and version_matches(version, *row[1:]):
                found.add(row[0])
        return self._enrich(found)

    def _has_index(self, name):
        if not hasattr(self, "_idx"):
            self._idx = {r[0] for r in self.con.execute("SELECT name FROM sqlite_master WHERE type='index'")}
        return name in self._idx

    def _enrich(self, found):
        if not found:
            return []
        ids = list(found)
        out = []
        for i in range(0, len(ids), 500):
            part = ids[i:i + 500]
            q = ",".join("?" * len(part))
            for cid, score, sver, summ, kadded, rans, ep, pct in self.con.execute(
                    f"SELECT c.id, c.score, c.cvss_ver, c.summary, k.added, k.ransomware, e.score, e.pct "
                    f"FROM cve c LEFT JOIN kev k ON k.cve=c.id LEFT JOIN epss e ON e.cve=c.id "
                    f"WHERE c.id IN ({q})", part):
                out.append({"id": cid, "score": score, "cvss_ver": sver, "summary": summ,
                            "kev": kadded is not None, "ransomware": (rans or "").lower() == "known",
                            "epss": ep, "epss_pct": pct})
        self._add_products(out)
        return out

    def _add_products(self, rows):
        """Dopisuje do CVE nazwę produktu, którego dotyczy (z dopasowań CPE), np. "apache http_server"."""
        if not rows or not self._has_index("ix_cve"):
            return
        prods = {}
        ids = [r["id"] for r in rows]
        for i in range(0, len(ids), 500):
            part = ids[i:i + 500]
            q = ",".join("?" * len(part))
            for cid, vendor, product in self.con.execute(
                    f"SELECT DISTINCT cve, vendor, product FROM cpe_match WHERE cve IN ({q})", part):
                lst = prods.setdefault(cid, [])
                name = product if vendor in ("*", "-", "") or product.startswith(vendor) else f"{vendor} {product}"
                name = name.replace("_", " ")
                if name not in lst:
                    lst.append(name)
        for r in rows:
            lst = sorted(prods.get(r["id"], []))
            r["product"] = ", ".join(lst[:3]) + (f" +{len(lst) - 3}" if len(lst) > 3 else "")

    def kev_for_product(self, vendor=None, products=None):
        """Podatności z katalogu KEV dla produktu (dowolna wersja). vendor/products mogą być None."""
        cond, args = [], []
        if vendor:
            cond.append("m.vendor=?")
            args.append(vendor.lower())
        if products:
            cond.append("m.product IN (" + ",".join("?" * len(products)) + ")")
            args += [x.lower() for x in products]
        if not cond:
            return []
        rows = self.con.execute(
            "SELECT DISTINCT k.cve, k.added, k.ransomware, k.name, c.score FROM kev k "
            "JOIN cpe_match m ON m.cve=k.cve LEFT JOIN cve c ON c.id=k.cve WHERE " + " AND ".join(cond)
            + " ORDER BY k.added DESC", args).fetchall()
        return [{"id": r[0], "added": r[1], "ransomware": (r[2] or "").lower() == "known", "name": r[3],
                 "score": r[4]} for r in rows]

    def eol_status(self, slug, version):
        """Zwraca {cycle, eol, latest, ended} dla najdłuższej gałęzi pasującej do wersji, albo None."""
        if not slug or not version:
            return None
        try:
            rows = self.con.execute("SELECT cycle, eol, latest FROM eol WHERE slug=?", (slug,)).fetchall()
        except sqlite3.OperationalError:
            return None
        return match_eol(rows, version)

    def close(self):
        self.con.close()


CVE_ROWS_MAX = 100   # tyle CVE (najgroźniejszych) trafia do listy przy znalezisku


def cve_rows(hits, cvedb=None):
    """Lista CVE do znaleziska (raport, GUI): identyfikator, CVSS, produkt, krótki opis, KEV, EPSS.

    hits: słowniki z lokalnej bazy (CveDB.lookup/_enrich) albo same {"id", "score"} – wtedy, o ile jest
    lokalna baza, opis i produkt są z niej dociągane. Bez bazy zostaje sam numer (i link do NVD w raporcie).
    Kolejność: najpierw aktywnie wykorzystywane (KEV), potem malejąco wg CVSS i EPSS."""
    by_id = {}
    for h in hits or []:
        if h.get("id") and h["id"] not in by_id:
            by_id[h["id"]] = dict(h)
    if cvedb is not None:
        missing = [i for i, h in by_id.items() if "summary" not in h]
        if missing:
            try:
                for e in cvedb._enrich(set(missing)):
                    h = by_id[e["id"]]
                    for k, v in e.items():
                        if v is not None and h.get(k) is None:
                            h[k] = v
            except Exception:  # noqa: BLE001
                pass
    rows = [{"id": h["id"], "score": h.get("score"), "product": h.get("product") or "",
             "summary": (h.get("summary") or "")[:400], "kev": bool(h.get("kev")),
             "ransomware": bool(h.get("ransomware")), "epss": h.get("epss")} for h in by_id.values()]
    rows.sort(key=lambda r: (not r["kev"], -(r["score"] or 0), -(r["epss"] or 0), r["id"]))
    return rows[:CVE_ROWS_MAX]


def match_eol(rows, version):
    """rows: (cycle, eol, latest); eol = 'true' / 'false' / 'RRRR-MM-DD'."""
    v = version.lower()
    best = None
    for cyc, e, latest in rows:
        c = str(cyc).lower()
        if v == c or v.startswith(c + ".") or v.startswith(c + "-") or v.startswith(c + " "):
            if best is None or len(c) > len(best[0]):
                best = (c, e, latest)
    if not best:
        return None
    cyc, e, latest = best
    ended = e == "true" or (e not in ("false", "") and e <= dt.date.today().isoformat())
    return {"cycle": cyc, "eol": e, "latest": latest, "ended": ended}
