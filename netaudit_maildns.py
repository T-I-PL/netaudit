# -*- coding: utf-8 -*-
"""
Mail and DNS checks at domain level (optional scan module, off by default).

What is checked for every domain:
  * SPF   – TXT record of the domain: presence, duplicates, policy for foreign servers (+all/?all), 10-lookup limit
  * DMARC – TXT record at _dmarc.<domain>: presence, duplicates, syntax, p=none, pct<100, sp=none
  * DKIM  – public keys under common selectors (plus selectors from the profile): weak RSA keys
  * AXFR  – whether the authoritative name servers hand out the whole zone
  * open resolver – whether the name servers answer recursive queries for foreign names
  * open relay (separate switch) – one careful SMTP conversation per MX: MAIL FROM / RCPT TO with
    addresses outside the domain, then RSET and QUIT. DATA is never sent, so no e-mail is ever delivered.

DNS goes through dnspython (Debian/Ubuntu package python3-dnspython). All network functions take the
server/port as arguments, so the tests run against local fakes and never touch the real network.

User-facing texts are Polish (they are the translation keys, see netaudit_i18n); EN lives in lang_en.json.
"""
import netaudit_net as net
import base64
import random
import re
import socket

try:                                        # dnspython (apt: python3-dnspython, pip: dnspython)
    import dns.exception
    import dns.flags
    import dns.message
    import dns.query
    import dns.rcode
    import dns.rdatatype
    import dns.resolver
    import dns.xfr
    HAVE_DNS = True
except ImportError:                         # the rest of NetAudit works without it; the module reports it
    HAVE_DNS = False

MISSING_DNS = ("Brak biblioteki dnspython – moduł poczty i DNS jest niedostępny. "
               "Instalacja: sudo apt install python3-dnspython")

# Selectors used by popular mail services and servers. The real selector is only known to the sender
# (header DKIM-Signature: s=…), so "not found" is never reported as a problem – only as information.
DKIM_SELECTORS = [
    "default", "dkim", "mail", "email", "smtp", "mx", "s1", "s2", "k1", "k2", "k3", "key1", "key2", "sig1",
    "selector1", "selector2",            # Microsoft 365
    "google",                            # Google Workspace
    "protonmail", "protonmail2", "protonmail3",
    "fm1", "fm2", "fm3",                 # Fastmail
    "zoho", "zmail", "mandrill", "mailjet", "everlytickey1", "everlytickey2", "mxvault", "dk",
]

RELAY_PROBE_RCPT = "netaudit-relay-test@example.com"    # example.com/.org are reserved (RFC 2606), mail goes nowhere
RELAY_PROBE_FROM = "netaudit-relay-test@example.org"
RESOLVER_PROBE = "example.com"
DOMAIN_RX = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\.?$")
SELECTOR_RX = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}$")


class DNSError(Exception):
    pass


# ---------------------------------------------------------------------------
# DNS lookups (dnspython)
# ---------------------------------------------------------------------------
def _name(n):
    return n.to_text(omit_final_dot=True).lower()


def _value(rd):
    """dnspython rdata → plain Python value used by the checks."""
    t = rd.rdtype
    if t in (dns.rdatatype.A, dns.rdatatype.AAAA):
        return rd.address
    if t == dns.rdatatype.MX:
        return (rd.preference, _name(rd.exchange))
    if t in (dns.rdatatype.NS, dns.rdatatype.CNAME, dns.rdatatype.PTR):
        return _name(rd.target)
    if t == dns.rdatatype.TXT:                 # one TXT record = concatenated strings (RFC 7208 3.3)
        return b"".join(rd.strings).decode("utf-8", "replace")
    if t == dns.rdatatype.SOA:
        return (_name(rd.mname), _name(rd.rname), rd.serial)
    return rd.to_text()


class Resolver:
    """Stub resolver on top of dnspython: asks the system DNS servers (/etc/resolv.conf) or the given ones,
    returns plain values of the asked type. NXDOMAIN → [] (and the name lands in .nx); errors → DNSError."""

    def __init__(self, servers=None, timeout=3, port=53):
        if not HAVE_DNS:
            raise DNSError(MISSING_DNS)
        try:
            self.r = dns.resolver.Resolver(configure=not servers)
        except dns.exception.DNSException as e:
            raise DNSError(f"konfiguracja DNS: {e}") from e
        if servers:
            self.r.nameservers = list(servers)
        self.r.port = port
        self.r.timeout, self.r.lifetime = timeout, timeout * 3
        self.servers = list(self.r.nameservers)
        self.cache = {}
        self.nx = set()                      # names answered with NXDOMAIN

    def _resolve(self, name, qtype):
        try:
            return self.r.resolve(name, qtype, raise_on_no_answer=False, search=False)
        except dns.resolver.NXDOMAIN:
            self.nx.add(name)
            return None
        except dns.exception.DNSException as e:
            raise DNSError(f"{name} {qtype}: {e}") from e

    def lookup(self, name, qtype):
        key = (name.lower().rstrip("."), qtype)
        if key not in self.cache:
            ans = self._resolve(key[0], qtype)
            self.cache[key] = [_value(rd) for rd in ans.rrset] if ans is not None and ans.rrset else []
        return list(self.cache[key])

    def has_zone(self, name):
        """Sanity check before judging a domain: the answer for SOA (or the SOA in the authority section of an
        empty answer) proves that the DNS server really knows the domain. A filtering or broken resolver that
        answers "nothing" for everything would otherwise turn into false "no SPF / no DMARC" findings."""
        ans = self._resolve(name.lower().rstrip("."), "SOA")
        if ans is None:
            return False
        if ans.rrset:
            return True
        return any(rs.rdtype == dns.rdatatype.SOA for rs in ans.response.authority)

    def txt(self, name):
        return self.lookup(name, "TXT")

    def mx(self, name):
        return sorted(self.lookup(name, "MX"))

    def ns(self, name):
        return sorted(self.lookup(name, "NS"))

    def a(self, name):
        return self.lookup(name, "A")


# ---------------------------------------------------------------------------
# SPF / DMARC / DKIM – pure analysis of TXT records
# ---------------------------------------------------------------------------
SPF_LOOKUP_TERMS = re.compile(r"^[+?~-]?(include:|a\b|a:|a/|mx\b|mx:|mx/|ptr\b|ptr:|exists:)|^redirect=", re.I)


def spf_records(txts):
    return [t for t in txts if re.match(r"(?i)^v=spf1(\s|$)", t.strip())]


def spf_terms(record):
    return record.split()[1:]


def spf_all(record):
    """Qualifier of the 'all' mechanism ('+', '-', '~', '?') or None, plus redirect target."""
    qual, redirect = None, None
    for t in spf_terms(record):
        m = re.match(r"^([+?~-]?)all$", t, re.I)
        if m:
            qual = m.group(1) or "+"
        m = re.match(r"^redirect=(.+)$", t, re.I)
        if m:
            redirect = m.group(1)
    return qual, redirect


def spf_lookup_count(record, resolver, depth=0, seen=None):
    """Number of DNS-querying terms (RFC 7208 4.6.4 – limit 10), following include/redirect."""
    seen = seen if seen is not None else set()
    n = 0
    for t in spf_terms(record):
        if not SPF_LOOKUP_TERMS.match(t):
            continue
        n += 1
        m = re.match(r"^[+?~-]?include:(.+)$|^redirect=(.+)$", t, re.I)
        target = m and (m.group(1) or m.group(2))
        if target and "%" not in target and depth < 10 and target.lower() not in seen:
            seen.add(target.lower())
            try:
                sub = spf_records(resolver.txt(target))
            except DNSError:
                sub = []
            if len(sub) == 1:
                n += spf_lookup_count(sub[0], resolver, depth + 1, seen)
        if n > 10:
            break
    return n


def dmarc_tags(record):
    tags = {}
    for part in record.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    return tags


def _tlv(b, i):
    tag, ln = b[i], b[i + 1]
    i += 2
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(b[i:i + n], "big")
        i += n
    return tag, i, ln


def rsa_bits(der):
    """Modulus size of an RSA public key (SubjectPublicKeyInfo or PKCS#1), or None."""
    try:
        tag, i, _ln = _tlv(der, 0)
        if tag != 0x30:
            return None
        tag, j, ln = _tlv(der, i)
        if tag == 0x02:                              # PKCS#1 RSAPublicKey: first INTEGER = modulus
            mod = der[j:j + ln]
        elif tag == 0x30:                            # SPKI: AlgorithmIdentifier, BIT STRING(RSAPublicKey)
            tag, k, ln2 = _tlv(der, j + ln)
            if tag != 0x03:
                return None
            inner = der[k + 1:k + ln2]
            tag, m, _ = _tlv(inner, 0)
            tag, n, ln3 = _tlv(inner, m)
            if tag != 0x02:
                return None
            mod = inner[n:n + ln3]
        else:
            return None
        mod = mod.lstrip(b"\0")
        return (len(mod) - 1) * 8 + mod[0].bit_length() if mod else None
    except (IndexError, ValueError):
        return None


def dkim_key(record):
    """(key type, bits or None, revoked) from a DKIM TXT record, or None if it is not a DKIM key."""
    tags = dmarc_tags(record)
    if "p" not in tags or not re.match(r"(?i)^\s*(v=DKIM1\s*;|k=|p=|h=|t=|s=|n=)", record):
        return None
    k = tags.get("k", "rsa").lower()
    p = re.sub(r"\s+", "", tags["p"])
    if not p:
        return (k, None, True)
    bits = None
    if k == "rsa":
        try:
            bits = rsa_bits(base64.b64decode(p + "=" * (-len(p) % 4)))
        except (ValueError, TypeError):
            bits = None
    return (k, bits, False)


# ---------------------------------------------------------------------------
# Active checks: SMTP relay, AXFR, open resolver
# ---------------------------------------------------------------------------
def _smtp_reply(f):
    lines = []
    while True:
        line = f.readline(1024)
        if not line:
            raise OSError("połączenie zamknięte przez serwer")
        line = line.decode("utf-8", "replace").rstrip("\r\n")
        lines.append(line)
        if len(line) < 4 or line[3] != "-":
            break
        if len(lines) > 100:
            break
    try:
        code = int(lines[-1][:3])
    except ValueError:
        code = 0
    return code, lines


def smtp_relay_test(ip, domain, port=25, timeout=10):
    """Asks the server to accept a recipient outside its domains. Never sends DATA – no mail is delivered.
    Returns {"status": open|closed|inconclusive|unreachable, "transcript": [...], "accepted": [(from, to)]}."""
    tr, accepted, soft = [], [], False
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            f = s.makefile("rb")

            def cmd(line):
                tr.append("C: " + line)
                s.sendall(line.encode() + b"\r\n")
                code, lines = _smtp_reply(f)
                tr.extend("S: " + x for x in lines)
                return code

            code, lines = _smtp_reply(f)
            tr.extend("S: " + x for x in lines)
            if code != 220:
                return {"status": "unreachable", "transcript": tr, "accepted": []}
            if cmd("EHLO netaudit.invalid") // 100 != 2 and cmd("HELO netaudit.invalid") // 100 != 2:
                cmd("QUIT")
                return {"status": "inconclusive", "transcript": tr, "accepted": []}
            for sender in (RELAY_PROBE_FROM, f"netaudit-relay-test@{domain}"):
                c = cmd(f"MAIL FROM:<{sender}>")
                if c // 100 == 2:
                    c = cmd(f"RCPT TO:<{RELAY_PROBE_RCPT}>")
                    if c in (250, 251):
                        accepted.append((sender, RELAY_PROBE_RCPT))
                    elif c // 100 == 4:
                        soft = True
                elif c // 100 == 4:
                    soft = True
                cmd("RSET")
            try:
                cmd("QUIT")
            except OSError:
                pass
    except OSError as e:
        tr.append(f"(błąd połączenia: {e})")
        if not accepted:
            return {"status": "unreachable", "transcript": tr, "accepted": []}
    status = "open" if accepted else "inconclusive" if soft else "closed"
    return {"status": status, "transcript": tr, "accepted": accepted}


def axfr_test(ip, zone, port=53, timeout=10, max_records=20000):
    """Zone transfer attempt. {"status": allowed|refused|unreachable, "count": n, "names": [...], "rcode": str}"""
    names, count = set(), 0
    try:
        for m in dns.query.xfr(ip, zone, port=port, timeout=timeout, lifetime=timeout * 3,
                                  relativize=False):
            for rrset in m.answer:
                names.add(_name(rrset.name))
                count += len(rrset)
            if count >= max_records:
                break
    except dns.xfr.TransferError as e:
        return {"status": "refused", "count": 0, "names": [], "rcode": dns.rcode.to_text(e.rcode)}
    except dns.exception.FormError as e:
        if not count:
            return {"status": "refused", "count": 0, "names": [], "rcode": str(e)}
    except (OSError, dns.exception.DNSException) as e:
        if not count:
            return {"status": "unreachable", "count": 0, "names": [], "rcode": str(e) or type(e).__name__}
    if count:
        return {"status": "allowed", "count": count, "names": sorted(names), "rcode": "NOERROR"}
    return {"status": "refused", "count": 0, "names": [], "rcode": "NOERROR"}


def resolver_test(ip, port=53, timeout=3, probe=RESOLVER_PROBE):
    """Recursive query for a foreign name. {"status": open|closed|unreachable, "rcode", "ra", "answers"}"""
    q = dns.message.make_query(probe, "A")          # RD flag set
    try:
        m = dns.query.udp(q, ip, timeout=timeout, port=port)
        if m.flags & dns.flags.TC:
            m = dns.query.tcp(q, ip, timeout=timeout, port=port)
    except (OSError, dns.exception.DNSException) as e:
        return {"status": "unreachable", "rcode": str(e) or type(e).__name__, "ra": False, "answers": []}
    ans = [rd.address for rs in m.answer if rs.rdtype == dns.rdatatype.A for rd in rs]
    ra = bool(m.flags & dns.flags.RA)
    status = "open" if m.rcode() == 0 and ra and ans else "closed"
    return {"status": status, "rcode": dns.rcode.to_text(m.rcode()), "ra": ra, "answers": ans}


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------
def _ev(label, snippet):
    return {"url": label, "kind": "text", "snippet": snippet}


def _f(ip, sev, title, detail, evidence=(), verify=(), hostname="", port="DNS"):
    return {"ip": ip, "hostname": hostname, "port": port, "sev": sev, "title": title, "detail": detail,
            "evidence": list(evidence), "verify": list(verify)}


def parse_domains(text):
    """Domains from a field/list; returns (valid, invalid)."""
    items = text if isinstance(text, (list, tuple)) else re.split(r"[\s,;]+", text or "")
    ok, bad = [], []
    for d in items:
        d = d.strip().lower().rstrip(".")
        if not d:
            continue
        (ok if DOMAIN_RX.match(d) else bad).append(d)
    return list(dict.fromkeys(ok)), bad


def domains_from_targets(targets):
    return parse_domains([t for t in targets if not re.match(r"^[\d.:/-]+$", t)])[0]


def check_spf(domain, res, has_mx):
    out = []
    dig = [f"dig +short TXT {domain}"]
    recs = spf_records(res.txt(domain))
    if not recs:
        detail = ("Domena nie ma rekordu SPF (TXT „v=spf1 …”). Serwery odbiorców nie mają jak sprawdzić, czy nadawca "
                  "może wysyłać pocztę z tej domeny." if has_mx else
                  "Domena nie ma rekordu SPF. Nie przyjmuje poczty (brak MX), ale bez rekordu „v=spf1 -all” każdy "
                  "może wysyłać wiadomości podszywające się pod nią.")
        return [_f(domain, "ŚREDNIE", "Poczta: brak rekordu SPF", detail,
                   [_ev(f"TXT {domain}", "(brak rekordu v=spf1)")], dig)]
    if len(recs) > 1:
        out.append(_f(domain, "ŚREDNIE", "Poczta: kilka rekordów SPF",
                      f"Rekordów SPF: {len(recs)} – według RFC 7208 to błąd (permerror), więc odbiorcy "
                      "traktują SPF jak nieobecny.", [_ev(f"TXT {domain}", "\n".join(recs))], dig))
        return out
    rec = recs[0]
    ev = [_ev(f"TXT {domain}", rec)]
    qual, redirect = spf_all(rec)
    if qual is None and redirect:
        try:
            sub = spf_records(res.txt(redirect))
        except DNSError:
            sub = []
        if len(sub) == 1:
            qual = spf_all(sub[0])[0]
            ev.append(_ev(f"TXT {redirect} (redirect)", sub[0]))
    if qual == "+":
        out.append(_f(domain, "WYSOKIE", "Poczta: SPF przepuszcza każdego nadawcę (+all)",
                      "Rekord SPF kończy się „+all” (albo samym „all”) – każdy serwer na świecie jest uprawniony "
                      "do wysyłania poczty z tej domeny.", ev, dig))
    elif qual in ("?", None):
        out.append(_f(domain, "ŚREDNIE", "Poczta: SPF nie blokuje obcych serwerów (?all lub brak all)",
                      ("Rekord SPF kończy się „?all” (neutralnie) – wiadomości z obcych serwerów nie są przez SPF "
                       "odrzucane ani oznaczane." if qual == "?" else
                       "Rekord SPF nie ma mechanizmu „all” – wiadomości z obcych serwerów nie są przez SPF "
                       "odrzucane ani oznaczane."), ev, dig))
    n = spf_lookup_count(rec, res)
    if n > 10:
        out.append(_f(domain, "ŚREDNIE", "Poczta: SPF przekracza limit 10 zapytań DNS",
                      f"Zapytań DNS potrzebnych do sprawdzenia SPF: co najmniej {n} (include, a, mx, ptr, exists, "
                      "redirect; limit to 10). Odbiorcy zgodni z RFC 7208 zwracają błąd (permerror) "
                      "i SPF przestaje działać.", ev, dig))
    return out


def check_dmarc(domain, res):
    name = f"_dmarc.{domain}"
    dig = [f"dig +short TXT {name}"]
    recs = [t for t in res.txt(name) if re.match(r"(?i)^v\s*=\s*DMARC1", t.strip())]
    parts = domain.split(".")
    if not recs and len(parts) > 2:                 # subdomain: policy of the parent (organizational) domain
        for i in range(1, len(parts) - 1):
            parent = ".".join(parts[i:])
            got = [t for t in res.txt(f"_dmarc.{parent}") if re.match(r"(?i)^v\s*=\s*DMARC1", t.strip())]
            if got:
                tags = dmarc_tags(got[0])
                pol = (tags.get("sp") or tags.get("p") or "").lower()
                ev = [_ev(f"TXT _dmarc.{parent}", got[0])]
                if pol == "none":
                    return [_f(domain, "NISKIE", "Poczta: DMARC tylko monitoruje (p=none)",
                               f"Rekord DMARC domeny nadrzędnej ({parent}) ma dla subdomen politykę „none” – podszyte "
                               "wiadomości nie są odrzucane.", ev, dig)]
                return []
    if not recs:
        return [_f(domain, "ŚREDNIE", "Poczta: brak rekordu DMARC",
                   f"Brak rekordu TXT {name}: bez DMARC odbiorcy nie wiedzą, co zrobić z wiadomością, która nie "
                   "przechodzi SPF/DKIM, a Ty nie dostajesz raportów o próbach podszycia.",
                   [_ev(f"TXT {name}", "(brak rekordu v=DMARC1)")], dig)]
    ev = [_ev(f"TXT {name}", "\n".join(recs))]
    if len(recs) > 1:
        return [_f(domain, "ŚREDNIE", "Poczta: kilka rekordów DMARC",
                   f"Rekordów DMARC pod {name}: {len(recs)} – według RFC 7489 odbiorcy ignorują wtedy DMARC.",
                   ev, dig)]
    tags = dmarc_tags(recs[0])
    p = tags.get("p", "").lower()
    if p not in ("none", "quarantine", "reject"):
        return [_f(domain, "ŚREDNIE", "Poczta: błędny rekord DMARC",
                   "Rekord DMARC nie ma poprawnego znacznika p= (none, quarantine albo reject) – odbiorcy go "
                   "odrzucą jako nieprawidłowy.", ev, dig)]
    out = []
    if p == "none":
        out.append(_f(domain, "NISKIE", "Poczta: DMARC tylko monitoruje (p=none)",
                      "Polityka DMARC to „none” – wiadomości podszywające się pod domenę są dostarczane normalnie, "
                      "a DMARC służy tylko do raportów.", ev, dig))
    else:
        pct = tags.get("pct", "100")
        if pct.isdigit() and int(pct) < 100:
            out.append(_f(domain, "NISKIE", "Poczta: DMARC obejmuje tylko część wiadomości (pct)",
                          f"pct={pct} – polityka DMARC obejmuje tylko tę część wiadomości, które nie przechodzą "
                          "weryfikacji; reszta jest dostarczana.", ev, dig))
        if tags.get("sp", "").lower() == "none":
            out.append(_f(domain, "NISKIE", "Poczta: DMARC nie chroni subdomen (sp=none)",
                          f"p={p}, sp=none – domena główna jest chroniona, ale subdomeny nie: można się podszywać "
                          f"pod dowolną subdomenę (np. faktury.{domain}).", ev, dig))
    return out


def check_dkim(domain, res, extra_selectors=()):
    """Returns (findings, found keys)."""
    out, found = [], []
    probe = f"netaudit-{random.randint(10**7, 10**8 - 1)}._domainkey.{domain}"
    try:
        wildcard = any(dkim_key(t) for t in res.txt(probe))
    except DNSError:
        wildcard = False
    if wildcard:
        return [_f(domain, "INFO", "Poczta: DKIM – nie da się sprawdzić selektorów (rekord wieloznaczny)",
                   "Każda nazwa pod _domainkey zwraca klucz (rekord *), więc wyniku prób typowych selektorów nie da "
                   "się wiarygodnie ocenić.", [_ev(f"TXT {probe}", "(odpowiedź z kluczem DKIM)")],
                   [f"dig +short TXT {probe}"])], []
    selectors = list(dict.fromkeys(list(extra_selectors) + DKIM_SELECTORS))
    for sel in selectors:
        name = f"{sel}._domainkey.{domain}"
        try:
            txts = res.txt(name)
        except DNSError:
            continue
        for t in txts:
            k = dkim_key(t)
            if k:
                found.append((sel, name, t, k))
                break
    for sel, name, t, (ktype, bits, revoked) in found:
        if revoked or ktype != "rsa" or bits is None or bits >= 2048:
            continue
        short = (t[:120] + "…") if len(t) > 120 else t
        sev = "WYSOKIE" if bits < 1024 else "NISKIE"
        out.append(_f(domain, sev, f"Poczta: słaby klucz DKIM (RSA {bits} bitów)",
                      f"{name}: RSA {bits} bit. "
                      + ("Klucze krótsze niż 1024 bity da się złamać i podrabiać podpisy." if bits < 1024 else
                         "1024 bity to dziś minimum – zalecane są klucze 2048-bitowe."),
                      [_ev(f"TXT {name}", short)], [f"dig +short TXT {name}"]))
    if not found:
        out.append(_f(domain, "INFO", "Poczta: nie znaleziono klucza DKIM pod typowymi selektorami",
                      f"Żaden z typowych selektorów nie ma klucza (sprawdzono {len(selectors)}). To nie musi oznaczać "
                      "braku DKIM: nazwę selektora zna tylko nadawca. Odczytaj ją z nagłówka „DKIM-Signature: … s=…” "
                      "w wysłanej wiadomości i dopisz w ustawieniach skanu (selektory DKIM).",
                      [_ev(f"TXT *._domainkey.{domain}", ", ".join(selectors))],
                      [f"dig +short TXT selector1._domainkey.{domain}"]))
    return out, found


def _a_of(res, host, log):
    try:
        return res.a(host)
    except DNSError as e:
        log(f"  [poczta/DNS] {host}: nie udało się ustalić adresu ({e})")
        return []


def check_domain(domain, res, relay=False, extra_selectors=(), exposed=lambda ip: True, log=print,
                 smtp_test=None, axfr=axfr_test, res_test=resolver_test, tested=None,
                 scope=net.DEFAULT_SCOPE, cancelled=lambda: False):
    """All findings for one domain. `tested` collects IPs already tested for relay/AXFR/resolver (shared between
    domains, so one MX or NS serving many domains is talked to only once per check)."""
    tested = tested if tested is not None else {}
    out = []
    try:
        mx = res.mx(domain)
    except DNSError as e:
        log(f"  [poczta/DNS] {domain}: błąd DNS ({e}) – pomijam domenę")
        return out
    if domain in getattr(res, "nx", ()):
        log(f"  [poczta/DNS] {domain}: domena nie istnieje (NXDOMAIN) – pomijam")
        return out
    try:
        zone_ok = res.has_zone(domain)
    except DNSError as e:
        zone_ok, _err = False, e
    if not zone_ok:
        log(f"  [poczta/DNS] {domain}: serwer DNS nie potwierdził domeny (brak SOA) – wynik byłby niewiarygodny, "
            "pomijam. Sprawdź serwer DNS w ustawieniach skanu.")
        return out
    null_mx = len(mx) == 1 and mx[0][1] in ("", ".")
    mx_hosts = [] if null_mx else [h for _p, h in mx]
    log(f"  [poczta/DNS] {domain}: MX " + (", ".join(mx_hosts) or ("null MX" if null_mx else "–")))

    def guarded(fn, *a):
        try:
            return fn(*a)
        except DNSError as e:
            log(f"  [poczta/DNS] {domain}: błąd DNS ({e})")
            return []

    out += guarded(check_spf, domain, res, bool(mx_hosts))
    out += guarded(check_dmarc, domain, res)
    dk = guarded(check_dkim, domain, res, extra_selectors)
    dk_f, dk_found = dk if dk else ([], [])
    out += dk_f

    # summary (INFO): what is published – useful evidence and a fixed point for comparisons
    try:
        spf = spf_records(res.txt(domain))
        dmarc = [t for t in res.txt(f"_dmarc.{domain}") if t.lower().startswith("v=dmarc1")]
    except DNSError:
        spf, dmarc = [], []
    lines = [f"MX: {', '.join(f'{p} {h}' for p, h in mx) or '–'}", f"SPF: {spf[0] if spf else '–'}",
             f"DMARC: {dmarc[0] if dmarc else '–'}",
             "DKIM: " + (", ".join(f"{s} ({k[0]}{' ' + str(k[1]) + ' bit' if k[1] else ''}"
                                   f"{', p=' if k[2] else ''})" for s, _n, _t, k in dk_found) or "–")]
    have = [n for n, ok in (("SPF", spf), ("DMARC", dmarc), ("DKIM", dk_found)) if ok]
    miss = [n for n, ok in (("SPF", spf), ("DMARC", dmarc), ("DKIM", dk_found)) if not ok]
    out.append(_f(domain, "INFO", "Poczta: rekordy SPF, DMARC i DKIM domeny",
                  (f"Opublikowane rekordy poczty: {', '.join(have)}." if have else "Domena nie publikuje rekordów poczty.")
                  + (f" Nie znaleziono: {', '.join(miss)}." if miss else ""),
                  [_ev(f"DNS {domain}", "\n".join(lines))],
                  [f"dig +short MX {domain}", f"dig +short TXT {domain}", f"dig +short TXT _dmarc.{domain}"]))

    # open relay – one conversation per MX address, only when switched on
    if relay:
        for host in mx_hosts[:5]:
            for ip in _a_of(res, host, log)[:2]:
                if cancelled():
                    return out
                if not scope.allows_dns(ip, host):
                    log(f"Pominięto adres spoza zakresu skanu: {host} ({ip})")
                    continue
                key = ("relay", ip)
                if key in tested:
                    continue
                tested[key] = True
                log(f"  [poczta/DNS] test open relay: {host} ({ip}):25")
                r = smtp_test(ip, domain) if smtp_test else smtp_relay_test(ip, domain)
                log(f"  [poczta/DNS]   open relay {ip}: {r['status']}")
                if r["status"] != "open":
                    continue
                pub = exposed(ip)
                senders = ", ".join(s for s, _ in r["accepted"])
                out.append(_f(ip, "KRYTYCZNE" if pub else "ŚREDNIE", "Poczta: serwer jest otwartym przekaźnikiem (open relay)",
                              f"{host}: serwer przyjął adresata spoza swoich domen ({RELAY_PROBE_RCPT}) od nadawcy: "
                              f"{senders}. Rozmowę przerwano przed wysłaniem treści (bez DATA) – żadna wiadomość nie "
                              "wyszła." + ("" if pub else " Adres w sieci wewnętrznej – waga obniżona (np. przekaźnik "
                                           "dla drukarek bywa celowy, ale powinien być ograniczony do swoich adresów)."),
                              [_ev(f"SMTP {ip}:25", "\n".join(r["transcript"][:40]))],
                              [f"swaks --server {ip} --from {r['accepted'][0][0]} --to {RELAY_PROBE_RCPT} "
                               "--quit-after RCPT"], hostname=host, port="25/tcp"))

    # authoritative name servers: AXFR and recursion
    try:
        ns = res.ns(domain)
    except DNSError as e:
        log(f"  [poczta/DNS] {domain}: nie udało się pobrać NS ({e})")
        ns = []
    log(f"  [poczta/DNS] {domain}: NS " + (", ".join(ns) or "–"))
    for host in ns[:6]:
        for ip in _a_of(res, host, log)[:2]:
            if cancelled():
                return out
            if not scope.allows_dns(ip, host):
                log(f"Pominięto adres spoza zakresu skanu: {host} ({ip})")
                continue
            if ("axfr", ip, domain) not in tested:
                tested[("axfr", ip, domain)] = True
                r = axfr(ip, domain)
                if r["status"] == "allowed":
                    pub = exposed(ip)
                    sample = "\n".join(r["names"][:15]) + ("\n…" if len(r["names"]) > 15 else "")
                    out.append(_f(ip, "ŚREDNIE" if pub else "NISKIE", "DNS: serwer udostępnia całą strefę (AXFR)",
                                  f"{host}: serwer oddał całą strefę {domain} każdemu, kto o nią poprosi – rekordów: "
                                  f"{r['count']}, nazw: {len(r['names'])}. Atakujący dostaje gotową mapę "
                                  "hostów, także tych nieprzeznaczonych do publikacji.",
                                  [_ev(f"AXFR {domain} @{ip}", sample)], [f"dig AXFR {domain} @{ip}"],
                                  hostname=host, port="53/tcp"))
            if not cancelled():
                out += resolver_findings(ip, host, exposed, res_test, tested, log, scope)
    return out


def resolver_findings(ip, host, exposed, res_test=resolver_test, tested=None, log=print, scope=net.DEFAULT_SCOPE):
    """Open resolver check for one DNS server. Only reported for addresses exposed to the internet –
    a resolver inside the LAN is normal."""
    tested = tested if tested is not None else {}
    if ("resolver", ip) in tested or not scope.allows_dns(ip, host) or not exposed(ip):
        return []
    tested[("resolver", ip)] = True
    r = res_test(ip)
    if r["status"] != "open":
        return []
    log(f"  [poczta/DNS] {ip}: otwarty resolver")
    return [_f(ip, "ŚREDNIE", "DNS: otwarty resolver dostępny z internetu",
               f"{host or ip}: serwer DNS rozwiązuje dowolne nazwy dla każdego (zapytanie rekurencyjne o "
               f"{RESOLVER_PROBE} dostało odpowiedź {', '.join(r['answers'][:3])}). Taki serwer bywa używany do "
               "ataków DDoS przez wzmocnienie i jest narażony na zatruwanie pamięci podręcznej.",
               [_ev(f"DNS {ip}:53/udp", f"{RESOLVER_PROBE} A → {', '.join(r['answers'][:3])} (RA=1, {r['rcode']})")],
               [f"dig +recurse {RESOLVER_PROBE} A @{ip}"], hostname=host if host != ip else "", port="53/udp")]


def check_domains(domains, resolver=None, relay=False, extra_selectors=(), exposed=lambda ip: True,
                  cancelled=lambda: False, log=print, dns_hosts=(), servers=None, scope=net.DEFAULT_SCOPE, **tests):
    """Entry point used by the scan job. dns_hosts: [(ip, hostname)] of scanned hosts with port 53 open;
    servers: DNS servers to ask (None = system)."""
    if resolver is None and not HAVE_DNS:
        log("  [poczta/DNS] " + MISSING_DNS)
        return []
    try:
        res = resolver or Resolver(servers)
    except DNSError as e:
        log(f"  [poczta/DNS] {e}")
        return []
    tested, out = {}, []
    for d in domains:
        if cancelled():
            break
        out += check_domain(d, res, relay, extra_selectors, exposed, log, tested=tested, scope=scope,
                            cancelled=cancelled, **tests)
    for ip, host in dns_hosts:
        if cancelled():
            break
        out += resolver_findings(ip, host, exposed, tests.get("res_test", resolver_test), tested, log, scope)
    return out
