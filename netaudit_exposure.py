# -*- coding: utf-8 -*-
"""
Sprawdzanie, co strona WWW pokazuje światu: listowanie katalogów i wystawione pliki.

Lekki test (ok. 25–35 zapytań na stronę), bezpieczny także dla urządzeń w LAN:
  • listowanie katalogów („Index of /…”) – katalogi wzięte z linków na stronie głównej + krótka lista typowych,
    oddzielnie oceniane katalogi statyczne (css, js, images) i katalogi z danymi aplikacji (include, uploads, backup…),
  • pliki, które nie powinny być dostępne (.env, .git, phpinfo, server-status),
  • testy zależne od rozpoznanego produktu – np. dla osTicket: czy include/ost-config.php jest zablokowany
    (jeśli nie, ochrona z plików .htaccess nie działa, bo serwer ma AllowOverride None), czy został katalog setup/,
    czy panel agentów /scp jest dostępny z internetu.
Każde znalezisko jest potwierdzane treścią odpowiedzi, a nie samym kodem 200 – strony zwracające 200 na wszystko
(„miękkie 404”) nie dają fałszywych alarmów.
"""
import html
import json
import re
import threading
import uuid
from html.entities import html5
from urllib.parse import unquote, urljoin, urlsplit

import urllib.error
import urllib.request

from netaudit_fingerprint import UA, _ctx, _local_url, encode_url, fetch, shell_url


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


_RAW = urllib.request.build_opener(urllib.request.HTTPSHandler(context=_ctx()), _NoRedirect())


def raw(url, limit=64 * 1024, timeout=6):
    """Pobranie BEZ podążania za przekierowaniami. Przekierowanie (np. z HAProxy na stronę logowania)
    to nie jest plik – zwracamy jego kod (30x), a nie stronę docelową."""
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    try:
        r = _RAW.open(req, timeout=timeout)
        status, headers, data = r.status, r.headers, r.read(limit)
    except urllib.error.HTTPError as e:
        status, headers = e.code, e.headers
        try:
            data = e.read(limit)
        except Exception:  # noqa: BLE001
            data = b""
    except Exception:  # noqa: BLE001
        return None
    return {"status": status, "ctype": (headers.get("Content-Type") or "").lower(), "data": data,
            "body": data.decode("utf-8", errors="replace"), "headers": {k.lower(): v for k, v in headers.items()}}


MASK = "••••••"
_ASSIGN = re.compile(r"""(?<![\w-])([\w-]{1,128})(?:["']?\])*["']?\s*(=>|[:=,])[^\S\r\n]*""")
# Wartość w następnym wierszu (YAML, PHP, sformatowany JSON), o ile ten wiersz nie jest kolejnym polem.
_NEXT_LINE = re.compile(r"""(?:[^\S\r\n]*\r?\n)+[^\S\r\n]*(?=[^\s#])(?!(?:"[\w.-]{1,128}"|'[\w.-]{1,128}'|[\w.-]{1,128})[ \t]*(?:=>|:(?:\s|\Z)|=[^=\s]))(?![}<]|\{\s*(?:["'}]|\Z))""")
_SENSITIVE = re.compile(r"pass|pwd|secret|token|(?:api|access|private)[_-]?key|connectionstring|auth|credential|validationkey|decryptionkey", re.I)
_VALUE = re.compile(r""""(?:[^"\\\r\n]|\\[^\r\n])*(?:"|\\?(?=[\r\n]|\Z))|'(?:[^'\\\r\n]|\\[^\r\n])*(?:'|\\?(?=[\r\n]|\Z))|[^'"\r\n][^\r\n]*""")
_OBJECT = re.compile(r"""\{\s*(?:["'}]|\Z)""")
_SCALAR = re.compile(r"""[^\r\n,}]+(?=,\s*["'][\w-]{1,128}["']\s*:|})""")


def _assignments(text):
    """Maskuj wartości przed skróceniem tekstu, także gdy urywa je limit odczytu."""
    parts, pos = [], 0
    quotes = ('"', "'")
    for m in _ASSIGN.finditer(text):
        if m.start() < pos:
            continue
        key, sep = m.groups()
        below = _NEXT_LINE.match(text, m.end())
        start = below.end() if below else m.end()
        if start == len(text):
            break
        before = text[m.start() - 1] if m.start() else ""
        field = sep == ":" and before in quotes
        if not _SENSITIVE.search(key):
            continue
        # W obiekcie JSON maskuj osobne pola, a w tablicy całą wartość.
        if field and _OBJECT.match(text, start):
            continue
        quote = ""
        if field and text[start] == "[":
            try:
                _, end = json.JSONDecoder().raw_decode(text, start)
            except (ValueError, RecursionError):
                end = len(text)
        else:
            value = _SCALAR.match(text, start) if field and text[start] not in quotes else None
            value = value or _VALUE.match(text, start)
            if not value:
                continue
            end = value.end()
            if text[start] in quotes:
                quote = text[start]
                if sep == "=" and end < len(text) and text[end] not in " \t\r\n,;}>)/#":
                    # Sklejone fragmenty wartości, np. w zmiennej środowiskowej.
                    end = re.compile(r"[^\r\n]*").match(text, end).end()
                elif value[0] in ('""', "''"):
                    continue
        parts.extend((text[pos:start], quote + MASK + quote))
        pos = end
    parts.append(text[pos:])
    return "".join(parts)


def redact(text, mask=True):
    """Maskuje wartości haseł/kluczy i skróty z .htpasswd – dowód w raporcie nie może być nowym wyciekiem.
    mask=False (opcja skanu „redact”: False) zostawia tekst bez zmian – świadomy wybór użytkownika,
    który chce zobaczyć, jakie hasło faktycznie wyciekło; raport dostaje wtedy wyraźne ostrzeżenie."""
    if not mask:
        return text
    text = _assignments(text)
    text = re.sub(r"^([\w.@-]+):(\$apr1\$|\$2[aby]\$|\{SHA\})?[./0-9A-Za-z$+=]{8,}$", r"\1:••••••", text, flags=re.M)
    text = re.sub(r"(<(?:password|pass|pwd|secret|key|token)[^>]*>)[^<]+(</)", r"\1••••••\2", text, flags=re.I)
    text = re.sub(r"(-----BEGIN [A-Z ]*PRIVATE KEY-----).*?(-----END)", r"\1 •••••• \2", text, flags=re.S)
    return text


# --- Sekrety i endpointy w kodzie wysyłanym do przeglądarki (JS/HTML) ----------------------------
# Atakujący czyta to, co serwer sam wysyła każdemu. Klucz/token zaszyty w kodzie strony to realny,
# wykrywalny błąd (tak zaczął się pentest Contract Hub: statyczny key w JS dawał dostęp do danych).

# Znane formaty kluczy – wysoka pewność, bez filtra entropii.
SECRET_KNOWN = [
    ("klucz prywatny", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"), "KRYTYCZNE"),
    ("klucz AWS", re.compile(r"\b(AKIA[0-9A-Z]{16})\b"), "WYSOKIE"),
    ("klucz Google API", re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b"), "WYSOKIE"),
    ("token Slack", re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,})"), "WYSOKIE"),
    ("token GitHub", re.compile(r"\b(gh[pousr]_[0-9A-Za-z]{30,})"), "WYSOKIE"),
    ("klucz Stripe", re.compile(r"\b(sk_live_[0-9A-Za-z]{16,})"), "WYSOKIE"),
    ("token JWT", re.compile(r"\b(eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,})"), "WYSOKIE"),
]
# Nazwane przypisania w kodzie: nazwa klucza, potem wartość w cudzysłowie.
SECRET_NAMED = re.compile(
    r"""["']?(api[_-]?key|apikey|access[_-]?key|secret[_-]?key|client[_-]?secret|app[_-]?secret|"""
    r"""auth[_-]?token|access[_-]?token|private[_-]?key|x-api-key|api[_-]?secret|bearer)["']?"""
    r"""\s*[:=]\s*["']([^"']{12,})["']""", re.I)
# Sekret przekazany w adresie żądania (np. ?action=load&key=cch_…) – przypadek Contract Hub.
SECRET_QUERY = re.compile(
    r"""[?&](key|api[_-]?key|apikey|token|access[_-]?token|auth|secret|password|signature|sig)"""
    r"""=([A-Za-z0-9_\-]{16,})""", re.I)
SECRET_PLACEHOLDERS = {"your_api_key", "your-api-key", "api_key_here", "changeme", "placeholder", "example",
                       "xxxxxxxxxxxx", "undefined", "null", "token", "secret", "password"}
# Endpointy backendu sterowane parametrem action= – tylko do WYPISANIA (pasywnie), nigdy nie odpytujemy.
ENDPOINT_RX = re.compile(r"""([A-Za-z0-9_./-]+\.(?:php|aspx?|jsp|cgi|do|py|rb))\?(?:[A-Za-z0-9_]+=[^"'&\s]*&)*"""
                         r"""action=([A-Za-z0-9_]+)""", re.I)


# Biblioteki JS po stronie klienta: wersję bierzemy z nazwy pliku (pewne) i z typowych banerów w treści.
# products = slugi, pod jakimi biblioteka występuje w bazie CVE (NVD) – dopasowanie jak dla wtyczek WordPress.
VER = r"(\d+\.\d+(?:\.\d+)?)"
JS_LIBS = [
    ("jQuery", ["jquery"],
     [rf"jquery-{VER}(?:\.slim)?(?:\.min)?\.js"],
     [rf"jQuery (?:JavaScript Library )?v{VER}", rf"\.fn\.jquery\s*=\s*[\"']{VER}"]),
    ("jQuery UI", ["jquery_ui"],
     [rf"jquery-ui-{VER}", rf"jquery\.ui-{VER}"],
     [rf"jQuery UI - v{VER}", rf"jquery\.ui\.version\s*=\s*[\"']{VER}"]),
    ("Bootstrap", ["bootstrap"],
     [rf"bootstrap[.-]{VER}(?:\.min)?\.(?:js|css)"],
     [rf"Bootstrap v{VER}"]),
    ("AngularJS", ["angular.js", "angularjs"],
     [rf"angular(?:\.min)?-{VER}\.js", rf"angular-{VER}(?:\.min)?\.js"],
     [rf"AngularJS v{VER}"]),
    ("Vue.js", ["vue", "vue.js"],
     [rf"vue[.-]{VER}(?:\.min)?\.js"],
     [rf"Vue\.js v{VER}"]),
    ("Lodash", ["lodash"],
     [rf"lodash[.-]{VER}(?:\.min)?\.js"],
     [rf"@license lodash {VER}", rf"lodash lodash {VER}"]),
    ("Moment.js", ["moment", "moment.js"],
     [rf"moment[.-]{VER}(?:\.min)?\.js"],
     [rf"//! version : {VER}"]),
    ("Handlebars", ["handlebars", "handlebars.js"],
     [rf"handlebars[.-]{VER}(?:\.min)?\.js"],
     [rf"Handlebars v{VER}"]),
    ("DOMPurify", ["dompurify"],
     [rf"purify[.-]{VER}(?:\.min)?\.js"], []),
    ("Axios", ["axios"],
     [rf"axios[.-]{VER}(?:\.min)?\.js"],
     [rf"axios/{VER}"]),
    ("Underscore.js", ["underscore", "underscore.js"],
     [rf"underscore[.-]{VER}(?:\.min)?\.js"], []),
    ("AngularJS", ["angular.js", "angularjs"], [], [rf"angular.*?full:\s*[\"']{VER}"]),
]
JS_LIBS = [(n, p, [re.compile(x, re.I) for x in fx], [re.compile(x, re.I) for x in cx]) for n, p, fx, cx in JS_LIBS]


def detect_js_libs(sources):
    """[{name, products, version, loc}] z (src, treść) stron i plików JS. Nazwa pliku ma pierwszeństwo."""
    seen, out = set(), []
    for src, body in sources:
        for name, products, fx, cx in JS_LIBS:
            ver = None
            for rx in fx:
                m = rx.search(src)
                if m:
                    ver = m.group(1)
                    break
            if not ver:
                for rx in cx:
                    m = rx.search(body)
                    if m:
                        ver = m.group(1)
                        break
            if ver and (name, ver) not in seen:
                seen.add((name, ver))
                out.append({"name": name, "products": products, "version": ver,
                            "loc": src if src == "/" or not src.startswith("http") else src})
    return out


def _looks_secret(v):
    """Odsiewa oczywiste nie-sekrety: placeholdery, zmienne szablonu, za krótkie i bez entropii."""
    low = v.lower()
    if low in SECRET_PLACEHOLDERS or len(v) < 12:
        return False
    if re.search(r"\{\{|\$\{|<%|%>|\s", v) or re.match(
            r"(your|my|the|example|changeme|placeholder|sample|dummy|insert|here|none|null|undefined|"
            r"false|true|function|object|string)\b", low):
        return False
    if re.fullmatch(r"(.)\1+", v):
        return False
    # musi wyglądać losowo: litery+cyfry, albo czysty hex/base64 odpowiedniej długości
    return bool((re.search(r"[A-Za-z]", v) and re.search(r"[0-9]", v))
                or re.fullmatch(r"[A-Fa-f0-9]{16,}", v) or re.fullmatch(r"[A-Za-z0-9+/]{20,}={0,2}", v))


def _mask_secret(v):
    return (v[:4] + "…" + "•" * 6) if len(v) >= 8 else "•" * 6


# Znak < zaczyna następny znacznik, także gdy poprzedni nie był domknięty.
_TAG = re.compile(r"<(a|script|link)\b([^<>]{0,8192})>", re.I)
_REF = re.compile(r"""(?:^|[\s"'/])(href|src|action)\s*=\s*["']([^"'<>]{1,4096})["']""", re.I)
MAX_JS = 12


def _tag_refs(body, tags):
    for tag in _TAG.finditer(body):
        name = tag[1].lower()
        if name in tags:
            for attr in _REF.finditer(tag[2]):
                if attr[1].lower() == ("src" if name == "script" else "href"):
                    yield attr[2]
                    break


_ENTITY = re.compile(r"&(?:(#(?:x[0-9a-f]+|\d+);?)|([a-z][a-z0-9]*(?:;|(?![a-z0-9=;]))))", re.I)


def _attr_text(value):
    """Encje w atrybucie jak w przeglądarce: w „?a=1&region=eu” zapis &reg nie jest encją."""
    return _ENTITY.sub(lambda m: html.unescape(m[0]) if m[1] else html5.get(m[2], m[0]), value)


def _script_srcs(body, base, limit=MAX_JS):
    """Ładujemy tylko zasoby z tego samego protokołu, adresu i portu."""
    out = {}
    if limit > 0:
        for ref in _tag_refs(body, {"script"}):
            full = _local_url(base + "/", encode_url(_attr_text(ref)))
            if full:
                out[full] = None
                if len(out) >= limit:
                    break
    return list(out)


def scan_client_code(base, main_body, max_js=MAX_JS, mask=True):
    """Szuka w HTML strony i w jej plikach JS: (1) zaszytych kluczy/tokenów, (2) endpointów z action=.
    Zwraca (findings, endpoints, n_req). Pobiera tylko pliki JS strony – żadnych zapytań zgadywanych."""
    sources = [("/", main_body)]
    n_req = 0
    for url in _script_srcs(main_body, base, max_js):
        r = fetch(url)
        n_req += 1
        if r and r.get("body"):
            sources.append((url if url.startswith(base) else url, r["body"]))
    seen_secret, groups = set(), {}       # jedna wartość = jedno znalezisko (bez względu na sposób wykrycia)
    endpoints = {}
    hide = _mask_secret if mask else (lambda v: v)

    def _loc(src):
        return src if src == "/" or not src.startswith(base) else src[len(base):] or "/"

    for src, body in sources:
        for name, rx, sev in SECRET_KNOWN:
            for m in rx.finditer(body):
                val = m.group(1) if m.lastindex else m.group(0)
                if val in seen_secret:
                    continue
                seen_secret.add(val)
                groups.setdefault(sev, []).append((name, _loc(src), hide(val) if m.lastindex else "", body, m.start()))
        for m in SECRET_NAMED.finditer(body):
            val = m.group(2)
            if val in seen_secret or not _looks_secret(val):
                continue
            seen_secret.add(val)
            groups.setdefault("WYSOKIE", []).append((m.group(1).lower(), _loc(src), hide(val), body, m.start()))
        for m in SECRET_QUERY.finditer(body):
            val = m.group(2)
            if val in seen_secret or not _looks_secret(val):
                continue
            seen_secret.add(val)
            groups.setdefault("WYSOKIE", []).append((m.group(1).lower() + "= (w adresie żądania)",
                                                      _loc(src), hide(val), body, m.start()))
        for m in ENDPOINT_RX.finditer(body):
            ep = "/" + m.group(1).lstrip("./").lstrip("/")
            endpoints.setdefault(ep, set()).add(m.group(2).lower())

    findings = []
    for sev, items in groups.items():
        locs = sorted({loc for _n, loc, _mk, _b, _p in items})
        kinds = sorted({n for n, _loc, _mk, _b, _p in items})
        ev = []
        for name, loc, mask, body, pos in items[:6]:
            frag = body[max(0, pos - 24):pos + 48].replace("\n", " ").strip()
            if mask:
                frag = SECRET_QUERY.sub(lambda x: x.group(0)[:x.start(2) - x.start(0)] + hide(x.group(2)), frag)
                frag = SECRET_NAMED.sub(lambda x: x.group(0).split(x.group(2))[0] + hide(x.group(2)), frag)
            if mask:
                for _n, rx, _s in SECRET_KNOWN:             # zamaskuj też znane formaty w kontekście
                    frag = rx.sub(lambda x: hide(x.group(1)) if x.lastindex else "••••••", frag)
            frag = redact(frag, mask)
            # etykieta rodzaju (name) zostaje w opisie znaleziska – tłumaczonym; w dowodzie tylko fragment serwera
            ev.append({"url": base + (loc if loc != "/" else "/"), "status": 200, "ctype": "—", "size": 0,
                       "snippet": f"…{frag}…"})
        if sev == "KRYTYCZNE":
            title = "Klucz prywatny w kodzie strony"
            why = ("W kodzie wysyłanym do przeglądarki jest klucz prywatny – widzi go każdy, kto otworzy stronę. "
                   "Usuń go z kodu klienta i uznaj za ujawniony (wymień/odwołaj).")
        else:
            title = "Klucz lub token dostępowy w kodzie strony"
            why = ("W kodzie wysyłanym do przeglądarki (HTML/JS) jest " + ", ".join(kinds)
                   + ". Każdy, kto otworzy stronę, może to odczytać i użyć bezpośrednio – tak samo jak przy pentescie, "
                   "gdzie statyczny klucz w JS dawał dostęp do danych bez logowania. Sekrety trzymaj po stronie serwera; "
                   "ten uznaj za ujawniony i wymień.")
        findings.append({"sev": sev, "title": title,
                         "detail": f"Znaleziono w: {', '.join(locs)}. {why}", "evidence": ev,
                         "verify": [f"curl -gsk {shell_url(base + locs[0])} | grep -nE "
                                    "'api[_-]?key|token|secret|[?&]key='"]})
    if endpoints:
        lst = "; ".join(f"{ep} (action={', '.join(sorted(acts)[:6])})" for ep, acts in sorted(endpoints.items())[:10])
        findings.append({"sev": "INFO", "title": "Endpointy backendu widoczne w kodzie strony (do ręcznego sprawdzenia)",
                         "detail": "W kodzie strony są odwołania do: " + lst + ". Skaner ich NIE odpytywał (mogłyby "
                         "zmienić dane). Sprawdź ręcznie, czy odpowiadają bez logowania i czy autoryzacja jest po "
                         "stronie serwera, a nie tylko w przeglądarce.", "evidence": [],
                         "verify": []})
    # biblioteki JS – marker do wzbogacenia o CVE w rdzeniu (tam jest otwarta baza CVE).
    # Oprócz pobranych plików patrzymy też na adresy wszystkich <script src>/<link> (także z CDN) –
    # wersja w nazwie pliku jest pewna, a pliku z innego hosta nie pobieramy.
    refs = re.findall(r"""<(?:script[^>]+src|link[^>]+href)\s*=\s*["']([^"']+)""", main_body, re.I)
    lib_sources = sources + [(r, "") for r in refs]
    for lib in detect_js_libs(lib_sources):
        loc = lib["loc"]
        loc = loc if loc == "/" or not loc.startswith(base) else loc[len(base):] or "/"
        findings.append({"sev": "INFO", "title": "__jslib__", "detail": "", "evidence": [], "verify": [],
                         "lib": {"name": lib["name"], "products": lib["products"], "version": lib["version"],
                                 "loc": loc, "base": base}})
    return findings, endpoints, n_req


def evidence(url, r, mask=True):
    """Dowód: co dokładnie odpowiedział serwer (bez ujawniania sekretów)."""
    ev = {"url": url, "status": r["status"], "ctype": r["ctype"].split(";")[0] or "-", "size": len(r["data"])}
    data = r["data"]
    if data[:4] == b"PK\x03\x04":
        ev["snippet"] = "(archiwum ZIP – nagłówek PK)"
    elif data[:2] == b"\x1f\x8b":
        ev["snippet"] = "(archiwum GZIP)"
    elif LISTING_RX.search(r["body"]):
        names = [unquote(h) for h in _listing_links(r["body"])][:12]
        ev["snippet"] = "Lista plików: " + ", ".join(names)
    else:
        lines = [ln[:140] for ln in r["body"].replace("\r", "").split("\n") if ln.strip()][:8]
        ev["snippet"] = redact("\n".join(lines), mask)
    return ev


PAGE_CT = re.compile(r"text/html|text/css|javascript|image/|font/|application/xhtml")


def is_page(r):
    """Odpowiedź wygląda na stronę/zasób WWW (strona błędu, logowania, SPA), a nie na plik z serwera."""
    head = r["body"][:800].lower()
    return bool(PAGE_CT.search(r["ctype"])) or "<html" in head or "<!doctype" in head or "<head" in head

LISTING_RX = re.compile(r"<title>\s*Index of /|<h1>\s*Index of /|Parent Directory</a>|\[To Parent Directory\]|"
                        r"Directory listing for /|<title>Directory listing", re.I)
STATIC_DIRS = {"css", "js", "javascript", "images", "image", "img", "icons", "fonts", "font", "static", "assets",
               "media", "styles", "style", "scripts", "themes", "theme", "skins", "lib", "libs", "dist", "public"}
SENSITIVE_DIRS = {"include", "includes", "inc", "uploads", "upload", "files", "file", "backup", "backups", "bak",
                  "data", "tmp", "temp", "logs", "log", "attachments", "attachment", "config", "conf", "private",
                  "db", "database", "sql", "dump", "dumps", "storage", "vendor", "export", "exports", "old", "archive",
                  "documents", "docs", "download", "downloads", "cache", "sessions", "keys", "certs", "admin"}
DEFAULT_DIRS = ["css", "js", "images", "img", "assets", "static", "uploads", "upload", "files", "include",
                "includes", "backup", "backups", "data", "tmp", "logs", "vendor", "download"]
MAX_DIRS = 24

# (ścieżka, regex potwierdzający treść, waga, tytuł, opis)
GENERIC_FILES = [
    ("/.env", r"^\s*[A-Z][A-Z0-9_]{2,}\s*=", "KRYTYCZNE", "Plik .env dostępny z sieci",
     "Plik konfiguracyjny aplikacji – zwykle zawiera hasła do bazy i klucze API."),
    ("/.git/HEAD", r"^ref: refs/", "WYSOKIE", "HTTP: repozytorium .git dostępne z sieci",
     "Z katalogu .git da się odtworzyć kod strony razem z historią."),
    ("/phpinfo.php", r"phpinfo\(\)|PHP Version", "ŚREDNIE", "Strona phpinfo dostępna",
     "Ujawnia wersje, ścieżki, moduły i zmienne środowiskowe serwera."),
    ("/info.php", r"phpinfo\(\)|PHP Version", "ŚREDNIE", "Strona phpinfo dostępna",
     "Ujawnia wersje, ścieżki, moduły i zmienne środowiskowe serwera."),
    ("/server-status", r"Apache Server Status|Server uptime", "ŚREDNIE", "HTTP: strona statusu serwera dostępna",
     "Pokazuje adresy klientów i aktualnie obsługiwane żądania."),
]

# Pliki konfiguracyjne, kopie i zrzuty, które przez błędną konfigurację serwera (brak blokady plików ukrytych,
# AllowOverride None, kopie zostawione przez edytor lub skrypt backupu) trafiają do internetu – niezależnie od aplikacji.
# (ścieżki, regex potwierdzający treść, waga, tytuł, opis, tekst=True gdy odpowiedź nie może być stroną HTML)
_ENV = r"^\s*[A-Z][A-Z0-9_]{2,}\s*="
_PHPCFG = r"<\?php|define\s*\(\s*['\"]DB_|\$db_?pass|password\s*[=>]"
_SECRET = (r"""["']?(password|passwd|pwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|token|"""
           r"""connectionstring|db_pass\w*|private[_-]?key)["']?\s*[:=]\s*["']?[^\s"',}]{3,}""")
CONFIG_FILES = [
    (["/.env.bak", "/.env.old", "/.env.local", "/.env.production", "/.env.dev", "/.env.example.bak"], _ENV,
     "KRYTYCZNE", "Plik .env dostępny z sieci",
     "Zmienne środowiskowe aplikacji – zwykle hasła do bazy i klucze API.", True),
    (["/.htpasswd"], r"\A(\s*[^:\s<>{}]+:(\$apr1\$[./0-9A-Za-z]{8}\$[./0-9A-Za-z]{22}|\$2[aby]\$\d\d\$[./0-9A-Za-z]{53}|"
     r"\{SHA\}[A-Za-z0-9+/]{27}=|[./0-9A-Za-z]{13})\s*\n?)+\s*\Z", "KRYTYCZNE",
     "Plik z hasłami serwera WWW dostępny (.htpasswd)",
     "Skróty haseł do chronionych katalogów – można je łamać offline.", True),
    (["/.htaccess"], r"^\s*(RewriteEngine\s+(on|off)|RewriteRule\s+\S+\s+\S+|Options\s+[-+]?\w|Deny\s+from|"
     r"Allow\s+from|Require\s+(all|ip|valid-user)|AuthType\s+\w|AuthUserFile\s+/|<IfModule\s|<Files(Match)?\s|"
     r"php_(value|flag)\s|SetEnv\s|ErrorDocument\s+\d{3})", "ŚREDNIE", "Pliki ukryte serwera dostępne (.htaccess)",
     "Serwer nie blokuje plików zaczynających się od kropki – brak reguły <FilesMatch \"^\\.\">. Ujawnia "
     "konfigurację, a ten sam problem obejmuje .env, .git i inne pliki ukryte.", True),
    (["/.git/config"], r"^\[core\]", "WYSOKIE", "HTTP: repozytorium .git dostępne z sieci",
     "Z katalogu .git da się odtworzyć kod strony razem z historią i hasłami, które kiedyś w nim były.", True),
    (["/.svn/entries", "/.svn/wc.db", "/.hg/hgrc", "/.bzr/README"], r"^\d+\s*$|SQLite format|\[paths\]|Bazaar",
     "WYSOKIE", "Repozytorium kodu (SVN/Mercurial/Bazaar) dostępne z sieci",
     "Z metadanych repozytorium da się pobrać kod źródłowy strony.", True),
    (["/web.config", "/Web.config"], r"\A\s*(<\?xml[^>]*>\s*)?(<!--.*?-->\s*)*<configuration[\s>]", "WYSOKIE", "Plik konfiguracyjny serwera dostępny (web.config)",
     "Konfiguracja IIS/.NET – często zawiera connection stringi do baz danych.", True),
    (["/wp-config.php.bak", "/wp-config.php~", "/wp-config.php.old", "/wp-config.php.save", "/wp-config.php.swp",
      "/wp-config.bak", "/config.php.bak", "/config.php~", "/config.php.old", "/config.inc.php.bak",
      "/configuration.php.bak", "/configuration.php~", "/settings.php.bak", "/sites/default/settings.php.bak",
      "/include/ost-config.php.bak", "/app/etc/local.xml", "/app/etc/env.php.bak", "/config/database.php.bak",
      "/db.php.bak", "/conn.php.bak", "/connect.php.bak"],
     _PHPCFG + r"|<connection>|<password>", "KRYTYCZNE", "Kopia pliku konfiguracyjnego dostępna z sieci",
     "Kopia zrobiona przy edycji lub aktualizacji (.bak, ~, .old) nie jest wykonywana jako PHP, tylko oddawana "
     "jako tekst – razem z hasłem do bazy.", True),
    (["/config.json", "/config.yml", "/config.yaml", "/appsettings.json", "/appsettings.Production.json",
      "/database.yml", "/config/database.yml", "/docker-compose.yml", "/secrets.json", "/credentials.json",
      "/settings.json", "/.vscode/sftp.json", "/sftp-config.json", "/.ftpconfig", "/ftpsync.settings",
      "/.aws/credentials", "/.npmrc", "/.dockercfg", "/.docker/config.json"],
     _SECRET, "WYSOKIE", "Plik konfiguracyjny z danymi dostępowymi dostępny z sieci",
     "Plik zawiera pola z hasłami, tokenami lub kluczami – często zapomniany po wdrożeniu przez FTP/SFTP "
     "z edytora albo z repozytorium.", True),
    (["/backup.sql", "/dump.sql", "/database.sql", "/db.sql", "/data.sql", "/mysql.sql", "/backup/backup.sql",
      "/sql/dump.sql"], r"CREATE TABLE|INSERT INTO|-- MySQL dump|-- MariaDB dump|PostgreSQL database dump",
     "KRYTYCZNE", "Zrzut bazy danych dostępny z sieci",
     "Kopia bazy danych do pobrania przez każdego – dane, konta użytkowników, skróty haseł.", True),
    (["/backup.zip", "/backup.tar.gz", "/backup.tgz", "/site.zip", "/www.zip", "/html.zip", "/web.zip",
      "/public_html.zip", "/htdocs.zip", "/archive.zip", "/old.zip"], r"^(PK\x03\x04|\x1f)",
     "KRYTYCZNE", "Archiwum kopii strony dostępne z sieci",
     "Spakowana kopia strony zwykle zawiera pliki konfiguracyjne z hasłami i cały kod źródłowy.", False),
    (["/.DS_Store"], r"Bud1", "NISKIE", "Plik indeksu macOS dostępny (.DS_Store)",
     "Ujawnia nazwy plików i katalogów wgranych z Maca, w tym niepodlinkowanych.", False),
    (["/error_log", "/php_errors.log", "/debug.log", "/wp-content/debug.log", "/logs/error.log", "/storage/logs/laravel.log"],
     r"PHP (Fatal|Warning|Notice|Parse) error|Stack trace:|\[\d{4}-\d\d-\d\d[ T]\d\d:\d\d", "ŚREDNIE",
     "Log aplikacji dostępny z sieci",
     "Logi ujawniają ścieżki na serwerze, zapytania SQL, a czasem dane użytkowników lub tokeny.", True),
]
MAX_SCRIPT_COPIES = 4
WEBCONFIG_PARTS = [
    (r"<rewrite[\s>]", "reguły przepisywania adresów (rewrite)"),
    (r"<connectionStrings[\s>]", "connectionStrings"),
    (r"<appSettings[\s>]", "appSettings"),
    (r"<machineKey[\s>]", "machineKey"),
    (r"<authentication[\s>]|<authorization[\s>]", "uwierzytelnianie/uprawnienia"),
    (r"<httpErrors[\s>]|<customErrors[\s>]", "strony błędów"),
    (r"<staticContent[\s>]|<mimeMap[\s>]", "typy MIME"),
    (r"<handlers[\s>]|<modules[\s>]", "moduły i handlery IIS"),
]


def webconfig_rating(body):
    """web.config to często plik dołączony do aplikacji (osTicket, WordPress…) z samymi regułami IIS.
    Groźny jest dopiero wtedy, gdy zawiera hasła, connection stringi lub machineKey."""
    parts = [d for rx, d in WEBCONFIG_PARTS if re.search(rx, body, re.I)]
    has = ("zawiera: " + ", ".join(parts) + ". ") if parts else ""
    if re.search(r"<machineKey[^>]*(validationKey|decryptionKey)\s*=\s*\"[0-9A-F]{16,}", body, re.I):
        return ("KRYTYCZNE", "Plik web.config z kluczem machineKey dostępny z sieci",
                has + "Znając machineKey, można sfałszować ViewState/ciasteczka aplikacji .NET – to znana droga "
                "do wykonania kodu na serwerze.")
    if re.search(r"connectionString\s*=\s*\"[^\"]*(password|pwd)\s*=", body, re.I) or \
            re.search(r"<add\s+key\s*=\s*\"[^\"]*(pass|secret|token|apikey|api_key)[^\"]*\"\s+value\s*=\s*\"[^\"]{3,}",
                      body, re.I):
        return ("WYSOKIE", "Plik web.config z danymi dostępowymi dostępny z sieci",
                has + "W pliku są hasła lub klucze (connection string / appSettings) – patrz dowód.")
    return ("NISKIE", "Plik web.config dostępny (bez haseł)",
            has + "W treści nie ma haseł, connection stringów ani kluczy – to zwykle plik reguł IIS dołączony do "
            "aplikacji (np. osTicket, WordPress), na Apache nieużywany. Ujawnia tylko strukturę aplikacji.")

# --- przejście po listowanych katalogach: pełny spis plików, które da się pobrać
WALK_MAX_DIRS = 150          # maks. liczba katalogów odczytanych przez listowanie (= zapytań)
WALK_MAX_DEPTH = 6
WALK_VERIFY = 12             # ile podejrzanych plików pobrać, żeby potwierdzić treść
# kategoria -> (waga, opis, regex na ścieżkę)
FILE_CLASSES = [
    ("klucze", "KRYTYCZNE", "klucze i certyfikaty",
     r"\.(key|pem|pfx|p12|jks|keystore|ppk|kdbx|gpg|asc)$|(^|/)id_(rsa|dsa|ecdsa|ed25519)$|\.htpasswd$"),
    ("bazy", "KRYTYCZNE", "zrzuty i pliki baz danych",
     r"\.(sql|sql\.gz|dump|db|sqlite3?|mdb|accdb|bak\.sql|dmp)$"),
    ("konfig", "KRYTYCZNE", "pliki konfiguracyjne i kopie",
     r"(^|/)\.env[^/]*$|\.(conf|cnf|ini|cfg|config|yml|yaml|properties|toml)$|(config|settings|database|"
     r"credentials|secrets?|wp-config|ost-config|configuration|env|local)[^/]*\.(php|json|xml|inc)$|"
     r"\.(php|inc|asp|aspx|jsp|py|rb|pl)\.?(bak|old|orig|save|swp|sav|tmp|txt|[0-9]+)?~?$(?<!\.php)"),
    ("kopie", "KRYTYCZNE", "archiwa i kopie zapasowe",
     r"\.(zip|tar|tgz|gz|bz2|xz|7z|rar|bak|old|orig|save|backup|bkp|vmdk|vhdx?|ova|img|iso)$|~$"),
    ("dokumenty", "WYSOKIE", "dokumenty i arkusze",
     r"\.(xlsx?|xlsm|csv|docx?|odt|ods|pdf|pptx?|rtf|eml|msg|pst|txt)$"),
    ("logi", "ŚREDNIE", "logi",
     r"\.(log|log\.\d+|out|err)$|(^|/)(error_log|access_log)$"),
    ("kod", "ŚREDNIE", "kod źródłowy i skrypty",
     r"\.(php|inc|py|rb|pl|sh|bash|ps1|bat|cmd|jsp|aspx?|java|go|c|cpp|cs)$|(^|/)(Makefile|Dockerfile|"
     r"composer\.(json|lock)|package(-lock)?\.json|requirements\.txt)$"),
]
STATIC_EXT = re.compile(r"\.(css|js|map|png|jpe?g|gif|svg|ico|webp|avif|bmp|woff2?|ttf|eot|otf|mp4|webm|mp3|"
                        r"ogg|html?|xml|json|txt|md)$", re.I)


def _listing_links(body):
    """Linki z wygenerowanej listy katalogu (Apache, nginx, IIS, lighttpd, python), bez sortowania i rodzica."""
    out = []
    for href in re.findall(r"""<a\s[^>]*href\s*=\s*["']([^"']+)["']""", body, re.I):
        if href.startswith(("?", "#", "/?", "mailto:", "javascript:")) or href in ("../", "..", "/"):
            continue
        out.append(href)
    return out


def walk_listing(base, start_dirs, cancelled=lambda: False):
    """Chodzi po katalogach z włączonym listowaniem i zbiera wszystkie widoczne pliki.
    Zwraca (pliki, katalogi, ucięte)."""
    host = urlsplit(base).netloc
    queue = [(d if d.endswith("/") else d + "/", 0) for d in start_dirs]
    seen_dirs, files = set(), []
    truncated = False
    while queue:
        if cancelled():
            break
        d, depth = queue.pop(0)
        if d in seen_dirs:
            continue
        if len(seen_dirs) >= WALK_MAX_DIRS:
            truncated = True
            break
        seen_dirs.add(d)
        r = raw(base + d, limit=512 * 1024)
        if not r or r["status"] != 200 or not LISTING_RX.search(r["body"]):
            continue
        for href in _listing_links(r["body"]):
            u = urlsplit(urljoin(base + d, href))
            if u.netloc != host:
                continue
            path = unquote(u.path)
            if not path.startswith(d) or path == d:
                continue                    # link poza bieżący katalog (np. sortowanie, rodzic)
            if path.endswith("/"):
                if depth + 1 <= WALK_MAX_DEPTH:
                    queue.append((path, depth + 1))
                else:
                    truncated = True
            elif path not in files:
                files.append(path)
    return files, sorted(seen_dirs), truncated


def classify_files(files):
    """Dzieli pliki na kategorie ryzyka. Pliki statyczne strony (css, js, obrazy) pomija."""
    out = {}
    for f in files:
        low = f.lower()
        for key, sev, label, rx in FILE_CLASSES:
            if re.search(rx, low, re.I):
                if key == "dokumenty" and low.endswith(".txt") and re.search(r"(robots|humans|readme|license|"
                                                                            r"changelog|security)\.txt$", low):
                    break
                out.setdefault(key, []).append(f)
                break
    return out

# testy zależne od produktu: rule_id -> lista (ścieżka, typ, waga, tytuł, opis, tylko_publiczne)
#   typ "blocked"  – ścieżka MUSI być zablokowana; 200 = problem (dla .php: wykonanie pliku = ochrona nie działa)
#   typ "present:<regex>" – problem, gdy odpowiedź zawiera regex
#   typ "reachable" – problem, gdy odpowiedź ma kod 200/30x (np. panel administracyjny z internetu)
PRODUCT_CHECKS = {
    "osticket": [
        ("/include/ost-config.php", "blocked", "WYSOKIE",
         "Ochrona katalogów aplikacji nie działa (.htaccess ignorowany)",
         "include/ost-config.php nie jest zablokowany – serwer najpewniej ma AllowOverride None, więc pliki .htaccess "
         "osTicket nie działają. Plik zawiera hasło do bazy danych.", False),
        ("/include/", "listing", "WYSOKIE", None, None, False),
        ("/setup/", r"present:osTicket Installer|osTicket Setup|install\.php|Installation", "WYSOKIE",
         "Katalog instalatora aplikacji dostępny",
         "Katalog setup/ po instalacji lub aktualizacji pozwala w skrajnym przypadku na ponowną instalację.", False),
        ("/scp/login.php", "reachable", "ŚREDNIE", "Panel administracyjny aplikacji dostępny z internetu",
         "Panel agentów osTicket (/scp) jest osiągalny z internetu – klienci potrzebują tylko portalu.", True),
        ("/api/cron.php", "reachable", "NISKIE", "Endpoint API aplikacji dostępny z internetu",
         "Cron i pobieranie poczty mogą działać lokalnie; /api nie musi być publiczny.", True),
    ],
    "wordpress": [
        ("/wp-content/uploads/", "listing", "ŚREDNIE", None, None, False),
        ("/wp-config.php", "blocked-source", "KRYTYCZNE", "Plik konfiguracyjny aplikacji serwowany jako tekst",
         "Serwer zwraca źródło pliku konfiguracyjnego zamiast go wykonać – hasła do bazy są publiczne.", False),
    ],
    "nextcloud": [
        ("/data/.ocdata", "reachable200", "KRYTYCZNE", "Katalog danych aplikacji dostępny z sieci",
         "Pliki użytkowników Nextcloud są dostępne bezpośrednio przez WWW, z pominięciem logowania.", False),
    ],
    "owncloud": [
        ("/data/.ocdata", "reachable200", "KRYTYCZNE", "Katalog danych aplikacji dostępny z sieci",
         "Pliki użytkowników ownCloud są dostępne bezpośrednio przez WWW, z pominięciem logowania.", False),
    ],
    "phpmyadmin": [
        ("/setup/", r"present:phpMyAdmin setup", "WYSOKIE", "Katalog instalatora aplikacji dostępny",
         "Skrypt setup phpMyAdmin nie powinien być dostępny po instalacji.", False),
    ],
}


def _dirs_from_page(body, base):
    host = urlsplit(base).netloc
    out = []
    for ref in re.findall(r"""(?:href|src)\s*=\s*["']([^"'#?]+)""", body, re.I):
        u = urlsplit(ref)
        if u.scheme and u.netloc and u.netloc != host:
            continue
        path = u.path if u.scheme else ref
        parts = [p for p in path.split("/") if p and p not in (".", "..")]
        # każdy poziom katalogu z linku: /assets/css/x.css -> assets, assets/css
        for i in range(1, min(len(parts), 3)):
            d = "/".join(parts[:i])
            if "." not in parts[i - 1] and d not in out:
                out.append(d)
    return out


def _sev_for_dir(d):
    names = set(d.lower().split("/"))
    if names & SENSITIVE_DIRS:
        return "sensitive"
    if names <= STATIC_DIRS:
        return "static"
    return "other"


def check(base_url, products=(), public=False, diag=None, mask=True):
    """Zwraca listę znalezisk (bez ip/hostname/port) dla jednej strony.
    base_url – adres strony albo lista alternatyw (http/https)."""
    out = []

    evid = {}

    def note(path, r):
        if r:
            evid[path] = evidence(base + path, r, mask)

    def add(sev, title, detail):
        evs = [e for pth, e in evid.items() if re.search(re.escape(pth) + r"(?![\w~-]|\.\w)", detail)]
        urls = [e["url"] for e in evs[:3]]
        if not urls:                        # brak zapisanej odpowiedzi – polecenia dla ścieżek z opisu
            paths = [p_.rstrip(".,;") for p_ in re.findall(r"(?<![\w:/])(/[\w.~%/-]+)", detail)]
            urls = [base + p_ for p_ in dict.fromkeys(paths) if len(p_) > 1][:3] or [base + "/"]
        out.append({"sev": sev, "title": title, "detail": detail + f" [sprawdzono pod: {base}]",
                    "evidence": evs[:6],
                    "verify": [f"curl -gsk -D- -o- {shell_url(u)} | head -30" for u in urls]})

    main, base = None, None
    for u in (base_url if isinstance(base_url, list) else [base_url]):
        main = fetch(u.rstrip("/") + "/")
        if main:
            base = u.rstrip("/")
            break
    if not main:
        return out
    # „miękkie 404”: czy serwer zwraca 200 na nieistniejące ścieżki
    probe = raw(f"{base}/netaudit-{uuid.uuid4().hex[:8]}/")
    soft404 = bool(probe and probe["status"] == 200)
    n_req = 2
    baselines = {}
    hits = {}

    def baseline(path):
        """Odpowiedź serwera na NIEISTNIEJĄCY plik z tym samym rozszerzeniem w tym samym katalogu.
        Jeśli kandydat wygląda tak samo, to nie jest prawdziwy plik (HAProxy/aplikacja oddaje to samo na wszystko)."""
        nonlocal n_req
        d, _, name = path.rpartition("/")
        ext = name[name.find("."):] if "." in name.lstrip(".") else (name if name.startswith(".") else "")
        key = (d, ext)
        if key not in baselines:
            n_req += 1
            baselines[key] = raw(f"{base}{d}/netaudit-{uuid.uuid4().hex[:8]}{ext}")
        return baselines[key]

    def real_file(path, r):
        """Plik naprawdę istnieje i jest oddawany: 200 bez przekierowania, nie strona HTML/CSS/JS,
        i inna treść niż odpowiedź na nieistniejący plik."""
        if not r or r["status"] != 200 or not r["data"] or is_page(r):
            return False
        b = baseline(path)
        if b and b["status"] == 200 and (b["data"] == r["data"] or
                                         (abs(len(b["data"]) - len(r["data"])) < 32 and b["data"][:200] == r["data"][:200])):
            return False
        return True

    dirs = _dirs_from_page(main["body"], base)
    for d in DEFAULT_DIRS:
        if d not in dirs:
            dirs.append(d)
    for prod in products:
        for path, kind, *_ in PRODUCT_CHECKS.get(prod, []):
            if kind == "listing":
                d = path.strip("/")
                if d not in dirs:
                    dirs.insert(0, d)
    dirs = dirs[:MAX_DIRS]

    listed = {"static": [], "sensitive": [], "other": []}
    for d in dirs:
        r = raw(f"{base}/{d}/")
        n_req += 1
        if r and r["status"] == 200 and LISTING_RX.search(r["body"]):
            listed[_sev_for_dir(d)].append(f"/{d}/")
            note(f"/{d}/", r)
    # pełny spis plików widocznych przez listowanie (także katalogu głównego, gdy nie ma w nim index)
    start = ["/" + d.strip("/") for lst in listed.values() for d in lst]
    if LISTING_RX.search(main["body"]):
        start.insert(0, "/")
        listed["sensitive"].insert(0, "/ (katalog główny)")
    if start:
        files, wdirs, trunc = walk_listing(base, start)
        n_req += len(wdirs)
        classes = classify_files(files)
        verify_left = WALK_VERIFY
        php_src = []
        for key, sev, label, _rx in FILE_CLASSES:
            fl = classes.get(key)
            if not fl:
                continue
            # potwierdź, że pliki faktycznie da się pobrać (a nie tylko widać nazwę)
            readable = []
            for f in fl[:4]:
                if verify_left <= 0:
                    break
                r = raw(base + f, limit=8 * 1024)
                n_req += 1
                verify_left -= 1
                if r and r["status"] == 200 and not (is_page(r) and not f.lower().endswith((".htm", ".html"))):
                    readable.append(f)
                    note(f, r)
                    if re.search(r"\.(php|inc)$", f, re.I) and "<?php" in r["body"][:4000]:
                        php_src.append(f)
            if not readable and verify_left > 0:
                continue                    # nazwy widać, ale serwer nie oddaje plików
            shown = ", ".join(fl[:10]) + (f" (i {len(fl) - 10} więcej)" if len(fl) > 10 else "")
            add(sev, f"Pliki do pobrania przez listowanie katalogów: {label}",
                f"Plików: {len(fl)}, np.: {shown}. Sprawdzono pobranie: "
                + (", ".join(readable) if readable else "nie sprawdzano (limit)")
                + (". Spis może być niepełny – przekroczony limit katalogów lub głębokości." if trunc else "."))
        for f in php_src:
            hits.setdefault("Serwer nie wykonuje PHP – kod źródłowy dostępny",
                            ["KRYTYCZNE", "Skrypty PHP są oddawane jako tekst (brak lub wyłączony moduł PHP dla tego "
                             "katalogu/vhosta) – widać kod, a w nim zwykle hasła.", []])[2].append(f)
        if diag is not None:
            diag.append(f"{base}: spis przez listowanie – katalogów {len(wdirs)}, plików {len(files)}"
                        + (" (ucięte limitem)" if trunc else "")
                        + "".join(f"; {k}: {len(v)}" for k, v in classes.items()))
            for f in files[:400]:
                diag.append(f"    {f}")
            if len(files) > 400:
                diag.append(f"    … i {len(files) - 400} więcej")

    if listed["sensitive"]:
        add("WYSOKIE", "Listowanie katalogu z plikami aplikacji",
            "Listę plików widać pod: " + ", ".join(listed["sensitive"]) + ". Ujawnia nazwy plików, a pliki inne niż "
            "skrypty (kopie, logi, załączniki) można pobrać.")
    if listed["other"]:
        add("ŚREDNIE", "Listowanie katalogów aplikacji",
            "Listę plików widać pod: " + ", ".join(listed["other"]) + ". Ujawnia strukturę aplikacji i nazwy "
            "skryptów, co ułatwia szukanie podatności.")
    if listed["static"]:
        add("NISKIE", "Listowanie katalogów włączone",
            "Listę plików widać pod: " + ", ".join(listed["static"]) + ". To pliki statyczne, ale włączone "
            "listowanie oznacza brak „Options -Indexes” – ten sam problem obejmie każdy nowy katalog.")

    for path, rx, sev, title, why in GENERIC_FILES:
        r = raw(base + path)
        n_req += 1
        page_ok = path in ("/phpinfo.php", "/info.php", "/server-status")     # te są stronami HTML
        if r and r["status"] == 200 and re.search(rx, r["body"], re.I | re.M) and \
                (real_file(path, r) or (page_ok and not (probe and re.search(rx, probe["body"], re.I | re.M)))):
            note(path, r)
            add(sev, title, f"{path} – {why}")

    # --- pliki konfiguracyjne, kopie, zrzuty (niezależnie od rozpoznanej aplikacji)
    for paths, rx, sev, title, why, text_only in CONFIG_FILES:
        for path in paths:
            r = raw(base + path)
            n_req += 1
            if not real_file(path, r):
                continue
            if rx.startswith("^(PK"):
                ok = r["data"][:4] == b"PK\x03\x04" or r["data"][:2] == b"\x1f\x8b"
            else:
                ok = bool(re.search(rx, r["body"], re.I | re.M | re.S))
            if ok:
                note(path, r)
                if path.lower() == "/web.config":
                    sev, title, why = webconfig_rating(r["body"])
                hits.setdefault(title, [sev, why, []])[2].append(path)
    # skrypty PHP z linków na stronie: czy serwer w ogóle wykonuje PHP i czy obok leżą ich kopie
    scripts = []
    for ref in re.findall(r"""(?:href|src|action)\s*=\s*["']([^"'#?]+\.php)""", main["body"], re.I):
        u = urlsplit(ref)
        if u.netloc and u.netloc != urlsplit(base).netloc:
            continue
        pth = u.path if u.scheme else ref
        pth = "/" + pth.lstrip("./").lstrip("/")
        if pth not in scripts:
            scripts.append(pth)
    for pth in (["/index.php"] + scripts)[:MAX_SCRIPT_COPIES + 1]:
        r = raw(base + pth)
        n_req += 1
        if r and r["status"] == 200 and re.match(r"\s*<\?php", r["body"]) and not is_page(r):
            lst = hits.setdefault("Serwer nie wykonuje PHP – kod źródłowy dostępny",
                                  ["KRYTYCZNE", "Skrypty PHP są oddawane jako tekst (brak lub wyłączony moduł PHP dla "
                                   "tego katalogu/vhosta) – widać kod, a w nim zwykle hasła.", []])[2]
            if pth not in lst:
                lst.append(pth)
                note(pth, r)
    for pth in scripts[:MAX_SCRIPT_COPIES]:
        for suf in (".bak", "~", ".old"):
            r = raw(base + pth + suf)
            n_req += 1
            if real_file(pth + suf, r) and re.match(r"\s*<\?php", r["body"]):
                note(pth + suf, r)
                hits.setdefault("Kopia skryptu z kodem źródłowym dostępna",
                                ["WYSOKIE", "Kopie skryptów (.bak, ~, .old) nie są wykonywane, tylko oddawane jako "
                                 "tekst – ujawniają kod i dane dostępowe w nim zapisane.", []])[2].append(pth + suf)
    for title, (sev, why, paths) in hits.items():
        add(sev, title, ", ".join(paths[:8]) + (f" (i {len(paths) - 8} więcej)" if len(paths) > 8 else "")
            + f" – {why}")

    for prod in products:
        for path, kind, sev, title, why, pub_only in PRODUCT_CHECKS.get(prod, []):
            if kind == "listing" or (pub_only and not public):
                continue
            r = raw(base + path)
            n_req += 1
            if not r:
                continue
            hit = False
            if kind == "blocked":
                # wykonany plik .php zwraca 200 (zwykle pustą stronę); zablokowany – 403/404
                hit = r["status"] == 200 and not soft404
            elif kind == "blocked-source":
                hit = r["status"] == 200 and "<?php" in r["body"]
            elif kind == "reachable":
                hit = r["status"] in (200, 301, 302, 303, 307, 308) and not (soft404 and r["status"] == 200)
            elif kind == "reachable200":
                hit = r["status"] == 200 and not soft404
            elif kind.startswith("present:"):
                hit = r["status"] == 200 and re.search(kind[8:], r["body"], re.I)
            if hit:
                note(path, r)
                add(sev, title, f"{path} → HTTP {r['status']}. {why}")

    # sekrety i endpointy w kodzie wysyłanym do przeglądarki (HTML + pliki JS strony)
    try:
        sec, eps, nreq = scan_client_code(base, main["body"], mask=mask)
        n_req += nreq
        out.extend(sec)
        if diag is not None and (sec or eps):
            diag.append(f"{base}: kod klienta – sekretów {sum(1 for f in sec if f['sev'] != 'INFO')}, "
                        f"endpointów action= {len(eps)}")
    except Exception as e:  # noqa: BLE001
        if diag is not None:
            diag.append(f"{base}: skan kodu klienta błąd: {e}")

    if diag is not None:
        diag.append(f"{base}: {n_req} zapytań, listowanie: "
                    + (", ".join(listed["sensitive"] + listed["other"] + listed["static"]) or "brak")
                    + (", serwer zwraca 200 na nieistniejące ścieżki" if soft404 else "")
                    + f", znalezisk: {len(out)}")
    return out


def cert_names(port):
    """Nazwy z certyfikatu TLS (skrypt nmapa ssl-cert): commonName i Subject Alternative Name."""
    el = (port.get("scripts") or {}).get("ssl-cert")
    if el is None:
        return []
    out_ = el.get("output") or ""
    names = re.findall(r"commonName=([^/,\s]+)", out_) + re.findall(r"DNS:([^,\s]+)", out_)
    seen = []
    for n in names:
        if n not in seen and "." in n:
            seen.append(n)
    return seen


PER_ADDRESS = 2          # sites tested at once on one address (many names may share one reverse proxy)


def check_hosts(hosts, detections, endpoints_fn, public_fn, cancelled=lambda: False, workers=6, log=None,
                mask=True):
    """Uruchamia check() dla każdej strony WWW. Zwraca listę znalezisk z ip/hostname/port."""
    import concurrent.futures as cf
    jobs = []
    for ip, h in hosts.items():
        for port, urls in endpoints_fn(h):
            pid = f"{port}/tcp"
            prods = sorted({d["rule"] for d in detections.get(ip, []) if d.get("port") == pid})
            known = [d["url"] for d in detections.get(ip, []) if d.get("port") == pid and d.get("url")]
            jobs.append((h, pid, known[:1] + [u for u in urls if u not in known[:1]], prods, public_fn(h["ip"])))
    out = []
    # skan po samym adresie IP, a certyfikat wystawiony na nazwy → przed serwerem są vhosty / reverse proxy
    # (np. HAProxy); bez nazwy w zapytaniu sprawdzamy tylko stronę domyślną, która może być czymś innym
    for ip, h in hosts.items():
        if h.get("target_name") and h["target_name"] != ip:
            continue
        for p in h.get("ports", []):
            names = cert_names(p)
            names = [n for n in names if n != ip]
            if names:
                out.append({"ip": ip, "hostname": h.get("hostname", ""), "port": f"{p['port']}/{p['proto']}",
                            "sev": "INFO", "title": "Pod tym adresem działają strony przypisane do nazw domen",
                            "detail": "Certyfikat jest wystawiony na: " + ", ".join(names[:8])
                            + ". Najpewniej to reverse proxy (np. HAProxy) albo kilka vhostów: skan po samym adresie IP "
                              "sprawdził tylko stronę domyślną, która może być czymś innym niż te nazwy. Żeby sprawdzić "
                              "konkretną stronę, wpisz w „Cele” nazwę domeny."})
    limit = {h["ip"]: threading.Semaphore(PER_ADDRESS) for h in hosts.values()}

    def visit(ip, *args):
        with limit[ip]:
            return check(*args)

    with cf.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {}
        for h, pid, urls, prods, pub in jobs:
            diag = []
            futs[ex.submit(visit, h["ip"], urls, prods, pub, diag, mask)] = (h, pid, diag)
        for fut in cf.as_completed(futs):
            if cancelled():
                ex.shutdown(wait=False, cancel_futures=True)
                break
            h, pid, diag = futs[fut]
            try:
                for f in fut.result():
                    out.append(dict(f, ip=h["ip"], hostname=h.get("hostname", ""), port=pid))
            except Exception as e:  # noqa: BLE001
                diag.append(f"błąd: {e}")
            if log:
                for line in diag:
                    log(f"  [ekspozycja] {line}")
    return out
