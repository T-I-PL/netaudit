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


MAX_VERSION = 128
MAX_CPE_NAME = 256
MAX_CRITERIA = 4096
CPE_RANGES = ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding")


def _cpe_field(value, limit):
    return isinstance(value, str) and 0 < len(value) <= limit and value.isprintable()


def valid_version(value):
    return isinstance(value, str) and 0 < len(value) <= MAX_VERSION


def _tok(s):
    # Porównujemy liczby po długości i cyfrach bez konwersji nieograniczonych danych na int.
    tokens = []
    # Wersja i aktualizacja mogą wystąpić razem. Ogranicz wejście przed konwersją.
    if not isinstance(s, str):
        return []
    for t in re.findall(r"[0-9]+|[a-z]+", s[:2 * MAX_VERSION].lower()):
        if t.isdigit():
            digits = t.lstrip("0")
            tokens.append((len(digits), digits))
        else:
            tokens.append(t)
    return tokens


def vercmp(a, b):
    """-1 / 0 / 1. Obsługuje 7.4p1, 1.0.2k, 2.4.58, 3.0.0-rc1 itp."""
    ta, tb = _tok(a), _tok(b)
    for x, y in zip(ta, tb):
        if x == y:
            continue
        if isinstance(x, tuple) and isinstance(y, tuple):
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
    if not valid_version(ver) or any(x is not None and x != "" and not _cpe_field(x, MAX_VERSION)
                                     for x in (v, u, vsi, vse, vei, vee)):
        return False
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
def iter_feed(path, key="vulnerabilities"):
    dec = json.JSONDecoder()
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        buf, pos, eof = "", 0, False
        marker = f'"{key}"'
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                return
            buf += chunk
            i = buf.find(marker)
            j = buf.find("[", i) if i >= 0 else -1
            if j >= 0:
                pos = j + 1
                break
        while True:
            while True:
                while pos < len(buf) and buf[pos] in " \t\r\n,":
                    pos += 1
                if pos < len(buf) or eof:
                    break
                chunk = fh.read(1 << 20)
                if not chunk:
                    eof = True
                else:
                    buf, pos = buf[pos:] + chunk, 0
            if pos >= len(buf) or buf[pos] == "]":
                return
            try:
                obj, end = dec.raw_decode(buf, pos)
            except json.JSONDecodeError:
                if eof:
                    raise
                chunk = fh.read(1 << 20)
                if not chunk:
                    eof = True
                buf, pos = buf[pos:] + chunk, 0
                continue
            yield obj
            pos = end
            if pos > (1 << 21):
                buf, pos = buf[pos:], 0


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


def _objects(value):
    if isinstance(value, list):
        yield from (row for row in value if isinstance(row, dict))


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
    for conf in _objects(c.get("configurations")):
        for node in _objects(conf.get("nodes")):
            for m in _objects(node.get("cpeMatch")):
                criteria = m.get("criteria")
                if m.get("vulnerable") is not True or not _cpe_field(criteria, MAX_CRITERIA):
                    continue
                p = _split_cpe23(criteria)
                if len(p) < 7 or p[:2] != ["cpe", "2.3"] or p[2] not in ("a", "o"):
                    continue
                vendor, product = p[3].lower(), p[4].lower()
                if not all(_cpe_field(name, MAX_CPE_NAME) for name in (vendor, product)):
                    continue
                bounds = tuple(m.get(key) for key in CPE_RANGES)
                if not all(_cpe_field(x, MAX_VERSION) for x in (p[5], p[6], *bounds) if x is not None):
                    continue
                if p[2] == "o" and p[3].lower() in GENERAL_OS_VENDORS:
                    continue   # systemy ogólne – poziomu łatek nie da się ustalić skanem
                rows.add((cid, vendor, product, p[5], p[6], *bounds))
    if rows:
        con.executemany("INSERT INTO cpe_match VALUES (?,?,?,?,?,?,?,?,?)", rows)


def _download(url, dest, progress, label, cancelled):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=120) as r, open(dest, "wb") as f:
        total = int(r.headers.get("Content-Length") or 0)
        done = 0
        while True:
            if cancelled():
                raise Cancelled()
            chunk = r.read(1 << 16)
            if not chunk:
                break
            f.write(chunk)
            done += len(chunk)
            progress(f"{label} – {done / 1048576:.1f} MB", done / total if total else None)


def _import_feed(con, url, tmpdir, progress, label, cancelled, log):
    gz = os.path.join(tmpdir, "feed.json.gz")
    _download(url, gz, progress, f"Pobieranie {label}", cancelled)
    n = 0
    for item in iter_feed(gz):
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
            _download(url, p, progress, "Pobieranie CISA KEV", cancelled)
            with open(p, encoding="utf-8") as fh:
                data = json.load(fh)
            con.execute("DELETE FROM kev")
            con.executemany("INSERT OR REPLACE INTO kev VALUES (?,?,?,?)",
                            [(v["cveID"], v.get("dateAdded"), v.get("knownRansomwareCampaignUse"),
                              v.get("vulnerabilityName")) for v in data.get("vulnerabilities", [])])
            con.commit()
            log(f"CISA KEV: {len(data.get('vulnerabilities', []))} wpisów")
            return
        except Cancelled:
            raise
        except Exception as e:  # noqa: BLE001
            log(f"Uwaga: nie udało się pobrać KEV z {url}: {e}")


def _import_epss(con, tmpdir, progress, cancelled, log):
    for url in EPSS_URLS:
        try:
            p = os.path.join(tmpdir, "epss.csv.gz")
            _download(url, p, progress, "Pobieranie EPSS", cancelled)
            rows = []
            with gzip.open(p, "rt", encoding="utf-8") as fh:
                lines = (ln for ln in fh if not ln.startswith("#"))
                for r in csv.DictReader(lines):
                    rows.append((r["cve"], float(r["epss"]), float(r["percentile"])))
            con.execute("DELETE FROM epss")
            con.executemany("INSERT OR REPLACE INTO epss VALUES (?,?,?)", rows)
            con.commit()
            log(f"EPSS: {len(rows)} wpisów")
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
                data = json.loads(r.read().decode("utf-8"))
        except Exception:  # noqa: BLE001 – brak produktu w serwisie albo błąd sieci: pomijamy
            continue
        if not isinstance(data, list):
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
    os.makedirs(DATA_DIR, exist_ok=True)
    now = dt.datetime.now(dt.timezone.utc)
    if full is None:
        full = True
        if os.path.exists(DB_PATH):
            try:
                with sqlite3.connect(DB_PATH) as c:
                    last = _meta_get(c, "nvd_synced")
                    schema = _meta_get(c, "schema")
                if last and schema == SCHEMA_VERSION and now - dt.datetime.fromisoformat(last) < INCREMENTAL_MAX_AGE:
                    full = False
            except Exception:  # noqa: BLE001
                full = True

    with tempfile.TemporaryDirectory(prefix="netaudit_cve_") as tmp:
        if full:
            target = DB_PATH + ".new"
            if os.path.exists(target):
                os.remove(target)
            con = sqlite3.connect(target)
            con.executescript(SCHEMA)
            con.execute("PRAGMA journal_mode=OFF")
            con.execute("PRAGMA synchronous=OFF")
            try:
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
                con.close()
                os.replace(target, DB_PATH)
            except BaseException:
                con.close()
                if os.path.exists(target):
                    os.remove(target)
                raise
        else:
            con = sqlite3.connect(DB_PATH)
            try:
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
            finally:
                con.close()
    return info()


def info():
    if not os.path.exists(DB_PATH):
        return None
    try:
        with sqlite3.connect(DB_PATH) as c:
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
                if not _cpe_field(product, MAX_CPE_NAME) or (vendor and not _cpe_field(vendor, MAX_CPE_NAME)):
                    continue
                lst = prods.setdefault(cid, [])
                name = product if not vendor or vendor in ("*", "-") or product.startswith(vendor) else f"{vendor} {product}"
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
