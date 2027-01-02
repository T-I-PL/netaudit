# -*- coding: utf-8 -*-
"""
Wersje językowe NetAudit (polski / angielski).

Teksty w kodzie są po polsku i pełnią rolę stabilnych kluczy (porównania skanów, reguły naprawy).
W trybie angielskim tłumaczenie odbywa się przy wyświetlaniu: T() zamienia polskie frazy na angielskie
według słownika lang_en.json (najdłuższe dopasowanie wygrywa) i reguł dla form liczby mnogiej.
Dzięki temu także skany zapisane wcześniej wyświetlają się w wybranym języku.

Język: zmienna NETAUDIT_LANG (pl/en) > ustawienie w aplikacji > język systemu (pl_* → polski, inaczej angielski).
"""
import json
import os
import re

APP_DIR = os.path.dirname(os.path.realpath(__file__))
SETTINGS = os.path.join(os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share"),
                        "netaudit", "settings.json")
LANGS = {"pl": "Polski", "en": "English"}
_lang = None
_cat = None
_rx = None


def system_lang():
    for var in ("LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANG"):
        v = os.environ.get(var, "")
        if v:
            return "pl" if v.lower().startswith("pl") else "en"
    return "en"


def configured_lang():
    try:
        with open(SETTINGS, encoding="utf-8") as fh:
            v = json.load(fh).get("lang", "auto")
    except (OSError, ValueError):
        v = "auto"
    return v if v in LANGS else "auto"


def lang():
    global _lang
    if _lang is None:
        env = os.environ.get("NETAUDIT_LANG", "").lower()
        if env in LANGS:
            _lang = env
        else:
            c = configured_lang()
            _lang = c if c in LANGS else system_lang()
    return _lang


def html_name(stem):
    """File name of an HTML report, ending with the language it is written in: stem_pl.html or stem_en.html."""
    return f"{stem}_{lang()}.html"


def set_lang(code):
    global _lang
    _lang = code if code in LANGS else system_lang()


def _load():
    global _cat, _rx
    try:
        with open(os.path.join(APP_DIR, "lang_en.json"), encoding="utf-8") as fh:
            _cat = json.load(fh)
    except (OSError, ValueError):
        _cat = {}
    for k in list(_cat):                      # warianty bez wiodącego znaku nowej linii
        if k.startswith("\n") and k.strip() and k.lstrip("\n") not in _cat:
            _cat[k.lstrip("\n")] = _cat[k].lstrip("\n")
    parts = []
    names = r"(?<![\w-])(?<![\w-]\.)(?:[a-z0-9_-]+\.)+[a-z][a-z0-9-]*(?![^\W_])"      # nazwy hostów zostają bez zmian
    for k in sorted(_cat, key=lambda k: (" " in k, len(k)), reverse=True):
        if len(k) < 2:
            continue
        if names and " " not in k:
            parts.append(names)
            names = None
        p = re.escape(k)
        if k[0].isalnum():
            p = r"(?<![^\W_])" + p
        if k[-1].isalnum():
            p = p + r"(?![^\W_])"
        parts.append(p)
    _rx = re.compile("|".join(parts)) if parts else None


def _n(m):
    return int(m.group(1))


def _pl(word_one, word_many):
    return lambda m: f"{m.group(1)} {word_one if _n(m) == 1 else word_many}"


# formy liczby mnogiej (przed zamianą fraz)
PLURALS = [
    (r"(\d+) (?:aktywny host|aktywne hosty|aktywnych hostów)\b", _pl("active host", "active hosts")),
    (r"(\d+) (?:rodzaj problemu|rodzaje problemów|rodzajów problemów)\b", _pl("issue type", "issue types")),
    (r"(\d+) (?:nowe znalezisko|nowe znaleziska|nowych znalezisk)\b", _pl("new finding", "new findings")),
    (r"(\d+) (?:informacja|informacje|informacji)\b", _pl("note", "notes")),
    (r"(\d+) (?:lukę|luki|luk)\b", _pl("vulnerability", "vulnerabilities")),
    (r"(\d+) (?:hosta|hostów|hosty|host)\b", _pl("host", "hosts")),
    (r"(\d+) wymaga pilnej reakcji", lambda m: f"{m.group(1)} need{'s' if _n(m) == 1 else ''} urgent attention"),
    (r"(\d+) (?:rozwiązane|rozwiązanych)\b", lambda m: f"{m.group(1)} resolved"),
    (r"(\d+) (?:nowych|nowe)\b", lambda m: f"{m.group(1)} new"),
    (r"(\d+) (?:słabych szyfrów)\b", lambda m: f"{m.group(1)} weak ciphers"),
    (r"(\d+) (?:szyfrów)\b", lambda m: f"{m.group(1)} ciphers"),
    (r"zostało ok\. (\d+:\d\d:\d\d)", lambda m: f"about {m.group(1)} left"),
]
_PLURALS = [(re.compile(p), f) for p, f in PLURALS]


NT_A, NT_B = "\ue000", "\ue001"
_NT_RX = re.compile("(\ue000.*?\ue001)", re.S)


def NT(s):
    """Oznacza tekst użytkownika (nazwa skanu, profilu, hosta…), którego T() nie tłumaczy."""
    return f"{NT_A}{s}{NT_B}" if s else s


def T(s):
    """Tłumaczy tekst na bieżący język (dla polskiego zwraca bez zmian). Fragmenty z NT() są pomijane."""
    if isinstance(s, str) and NT_A in s:
        return "".join(p[1:-1] if p.startswith(NT_A) else _T(p) for p in _NT_RX.split(s))
    return _T(s)


def _T(s):
    if not isinstance(s, str) or not s or lang() == "pl":
        return s
    if _cat is None:
        _load()
    for rx, fn in _PLURALS:
        s = rx.sub(fn, s)
    if _rx is None:
        return s
    return _rx.sub(lambda m: _cat.get(m.group(0), m.group(0)), s)


def T_html(doc):
    """Tłumaczy cały wygenerowany raport HTML."""
    if lang() == "pl":
        return doc.replace(NT_A, "").replace(NT_B, "")
    return T(doc).replace("<html lang='pl'>", "<html lang='en'>")
