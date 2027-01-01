# -*- coding: utf-8 -*-
"""
Subdomain search: which names exist in a domain, where they point and whose servers they are.
It only builds a list – nothing is scanned here; the user decides what to scan.

Where the names come from (every source can be switched off):
  * import – a list or a BIND zone file supplied by the user (the most complete source)
  * dict   – about 260 common names (www, mail, vpn…) looked up in DNS
  * axfr   – zone transfer from the domain's name servers (works only when they are misconfigured)
  * scans  – names seen in earlier NetAudit scans, mostly in TLS certificates (local files, no traffic)
  * ct     – public certificate logs via crt.sh; OFF by default, because it sends the domain name to a third party

Whose server a name points to is never guessed: "own" means that the address is on the user's list, "foreign" means
a CNAME to a known hosting service, everything else is "check" and waits for the user's decision.

User-facing texts are Polish (they are the translation keys, see netaudit_i18n); EN lives in lang_en.json.
"""
import netaudit_net as net
import concurrent.futures as cf
import datetime as dt
import ipaddress
import json
import os
import re
import urllib.parse
import urllib.request
import uuid

import netaudit_maildns as md
from netaudit_i18n import NT

try:
    import dns.exception
    import dns.rdatatype
    import dns.resolver
    import dns.zone
except ImportError:                         # md.HAVE_DNS is False then and the callers report it
    pass

NAMES = """
www www2 www3 web m mobile app apps api api2 rest graphql gateway portal my account accounts login logowanie sso auth
oauth id idp adfs sts static cdn assets img images media video files file pliki download downloads upload ftp sftp
mail mail2 poczta webmail smtp smtp2 imap pop pop3 mx mx1 mx2 relay autodiscover autoconfig exchange owa outlook
lists newsletter mailing marketing vpn vpn2 remote zdalny rdp rds ts citrix gate gw fw firewall proxy router
ns ns1 ns2 ns3 ns4 dns dns1 dns2 ntp dc dc1 ad ldap radius
shop sklep store cart pay payment payments platnosci checkout order orders zamowienia b2b b2c crm erp hr kadry
magazyn wms faktury invoice billing panel admin administrator cp cpanel whm plesk directadmin webmin manage
dev devel test testing tst stage staging preprod uat qa demo sandbox beta alpha old stary new nowy archive archiwum
backup kopia bak tmp git gitlab github svn repo registry docker nexus artifactory jenkins ci cd build jira confluence
wiki docs dokumenty intranet extranet help pomoc helpdesk support wsparcie serwis ticket tickets osticket zgloszenia
status monitor monitoring zabbix grafana prometheus kibana elastic nagios logs log graylog
cloud chmura nextcloud owncloud nas synology dsm storage s3 minio share sharepoint teams lync sip voip pbx tel
db database sql mysql mssql postgres pma phpmyadmin redis mongo
blog news aktualnosci forum kariera praca jobs event events akademia szkolenia learn moodle kurs
hosting server serwer srv srv1 srv2 host host1 vps node1 esx vcenter proxmox pve camera kamery cctv iot
analytics stats tracking go link links promo info kontakt contact pl en de eu
""".split()

# CNAME targets of well-known services: the name is served by somebody else's servers
PROVIDERS = [
    (("outlook.com", "office.com", "office365.com", "microsoftonline.com", "microsoftonline-p.net", "lync.com",
      "sharepoint.com"), "Microsoft 365"),
    (("azurewebsites.net", "azure.com", "azureedge.net", "azurefd.net", "trafficmanager.net", "windows.net",
      "azurestaticapps.net", "azure-api.net"), "Microsoft Azure"),
    (("ghs.google.com", "googlehosted.com", "ghs.googlehosted.com", "run.app", "appspot.com", "web.app",
      "firebaseapp.com"), "Google"),
    (("amazonaws.com", "cloudfront.net", "awsglobalaccelerator.com", "elasticbeanstalk.com"), "Amazon AWS"),
    (("cloudflare.net", "pages.dev", "workers.dev"), "Cloudflare"),
    (("akamaiedge.net", "akamai.net", "edgekey.net", "edgesuite.net"), "Akamai"),
    (("fastly.net", "fastlylb.net"), "Fastly"),
    (("github.io",), "GitHub Pages"), (("gitlab.io",), "GitLab Pages"),
    (("herokuapp.com", "herokudns.com"), "Heroku"), (("netlify.app", "netlify.com"), "Netlify"),
    (("vercel.app", "vercel-dns.com"), "Vercel"), (("myshopify.com",), "Shopify"), (("shoper.pl",), "Shoper"),
    (("wixdns.net",), "Wix"), (("squarespace.com",), "Squarespace"), (("wordpress.com",), "WordPress.com"),
    (("wpengine.com",), "WP Engine"), (("webflow.com", "webflow.io"), "Webflow"),
    (("zendesk.com",), "Zendesk"), (("freshdesk.com",), "Freshdesk"), (("intercom.help",), "Intercom"),
    (("atlassian.net", "stspg-customer.com"), "Atlassian"), (("readthedocs.io",), "Read the Docs"),
    (("sendgrid.net",), "SendGrid"), (("mcsv.net", "mailchimp.com"), "Mailchimp"), (("mailgun.org",), "Mailgun"),
    (("hubspot.net", "hubspot.com", "hs-sites.com"), "HubSpot"),
]

SOURCES = {"domain": "domena", "import": "Twoja lista", "dict": "typowa nazwa", "dns": "rekord MX/NS",
           "axfr": "transfer strefy", "scans": "poprzedni skan", "ct": "crt.sh"}
STATUS = {"own": "Twój serwer", "check": "Do sprawdzenia", "foreign": "Cudzy serwer", "dangling": "Porzucona",
          "gone": "Nie działa", "error": "Błąd DNS"}
STATUS_ORDER = list(STATUS)
CRTSH = "https://crt.sh/"
CT_MAX_BYTES = 64 * 1024 * 1024
CT_MAX_ROW = 65536
CT_MAX_FIELDS = 32
CT_MAX_ROWS = 50000
CT_MAX_NAMES = 10000
MAX_NAMES = 2000
WORKERS = 10


class Cancelled(Exception):
    pass


# ---------------------------------------------------------------------------
# Names
# ---------------------------------------------------------------------------
def in_domain(name, domain):
    """Normalised host name when it belongs to the domain, otherwise None (wildcards and _service names too)."""
    n = name.strip().lower().rstrip(".")
    if n != domain and not n.endswith("." + domain):
        return None
    return n if md.DOMAIN_RX.match(n) and not any(x.startswith("_") for x in n.split(".")) else None


ZONE_RX = re.compile(r"^\s*\$(ORIGIN|TTL)\b|\sIN\s+(SOA|NS|A|AAAA|CNAME|MX)\s", re.I | re.M)


def parse_import(text, domain):
    """Names from a user's file: a BIND zone file or a plain list (full names or first labels)."""
    if ZONE_RX.search(text):
        try:
            zone = dns.zone.from_text(text, origin=domain + ".", relativize=False, check_origin=False)
        except (dns.exception.DNSException, ValueError, KeyError) as e:
            raise ValueError(f"Nie udało się odczytać pliku strefy: {NT(str(e))}") from e
        hosts = (dns.rdatatype.A, dns.rdatatype.AAAA, dns.rdatatype.CNAME)
        found = [name.to_text() for name, node in zone.nodes.items() if any(rds.rdtype in hosts for rds in node)]
    else:
        found = []
        for line in text.splitlines():
            for item in re.split(r"[\s,;]+", re.sub(r"#.*", "", line)):
                if item:
                    found.append(item if "." in item else f"{item}.{domain}")
    return sorted({n for n in (in_domain(x, domain) for x in found) if n})


def names_from_axfr(domain, res, log, axfr=md.axfr_test):
    try:
        servers = res.ns(domain)
    except md.DNSError as e:
        log(f"Transfer strefy: błąd DNS ({NT(str(e))})")
        return []
    for host in servers[:6]:
        try:
            ips = res.a(host)
        except md.DNSError:
            continue
        for ip in ips[:2]:
            r = axfr(ip, domain)
            if r["status"] == "allowed":
                log(f"Transfer strefy: serwer {NT(host)} oddał całą strefę. To błąd konfiguracji, "
                    "szczegóły pokaże moduł „Poczta i DNS domeny”.")
                return r["names"]
    log("Transfer strefy: serwery nazw go nie udostępniają (tak powinno być).")
    return []


CERT_NAME_RX = re.compile(r"(?:DNS:|commonName=)([^\s,/&\"<]+)")


def names_from_scans(raw_dir, scans):
    """Names from local results of earlier scans: certificates in nmap XML files and scanned host names."""
    out = set()
    for sc in scans:
        for h in sc.get("hosts", []):
            out.update(x for x in [h.get("hostname"), h.get("target_name"), *(h.get("names") or [])] if x)
    for folder, _dirs, files in os.walk(raw_dir):
        for fn in files:
            if fn.endswith(".xml"):
                try:
                    with open(os.path.join(folder, fn), encoding="utf-8", errors="replace") as fh:
                        out.update(CERT_NAME_RX.findall(fh.read()))
                except OSError:
                    pass
    return out


class CTDataError(ValueError):
    pass


def _ct_rows(stream, limit, cancelled):
    """Frame one flat JSON object at a time. Bound it before decoding its fields."""
    state = "array"
    row = bytearray()
    quoted = escaped = False
    fields = rows = total = 0
    while True:
        if cancelled():
            raise Cancelled()
        chunk = stream.read(min(65536, limit - total + 1))
        if cancelled():
            raise Cancelled()
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise CTDataError()
        for ch in chunk:
            if row:
                if len(row) >= CT_MAX_ROW:
                    raise CTDataError()
                row.append(ch)
                if escaped:
                    escaped = False
                elif quoted and ch == ord("\\"):
                    escaped = True
                elif ch == ord('"'):
                    quoted = not quoted
                elif not quoted:
                    if ch in b"{[]":
                        raise CTDataError()
                    if ch == ord(","):
                        fields += 1
                        if fields > CT_MAX_FIELDS:
                            raise CTDataError()
                    if ch == ord("}"):
                        try:
                            yield json.loads(row.decode("utf-8"))
                        except ValueError as exc:
                            raise CTDataError() from exc
                        row.clear()
                        state = "separator"
                continue
            if ch in b" \t\r\n":
                continue
            if state == "array" and ch == ord("["):
                state = "first"
            elif state in ("first", "separator") and ch == ord("]"):
                state = "done"
            elif state == "separator" and ch == ord(","):
                state = "next"
            elif state in ("first", "next") and ch == ord("{"):
                rows += 1
                if rows > CT_MAX_ROWS:
                    raise CTDataError()
                row.append(ch)
                fields = 1
            else:
                raise CTDataError()
    if state != "done":
        raise CTDataError()


def names_from_ct(domain, timeout=40, limit=CT_MAX_BYTES, opener=None, cancelled=lambda: False):
    """Names from public certificate logs. One request to crt.sh, which learns the domain name."""
    url = CRTSH + "?" + urllib.parse.urlencode({"q": "%." + domain, "output": "json"})
    req = urllib.request.Request(url, headers={"User-Agent": "NetAudit"})
    out = set()
    try:
        with net.service_response(req, timeout, cancelled, opener) as r:
            for row in _ct_rows(r, max(0, min(limit, CT_MAX_BYTES)), cancelled):
                if not ("name_value" in row or "common_name" in row):
                    raise CTDataError()
                for key in ("name_value", "common_name"):
                    value = row.get(key)
                    if value is None:
                        continue
                    if not isinstance(value, str):
                        raise CTDataError()
                    for name in value.split("\n"):
                        if not name:
                            continue
                        if len(name) > 255 or not name.isprintable():
                            raise CTDataError()
                        out.add(name)
                        if len(out) > CT_MAX_NAMES:
                            raise CTDataError()
    except TimeoutError as exc:
        if cancelled():
            raise Cancelled() from exc
        raise
    return out


# ---------------------------------------------------------------------------
# DNS: where a name points
# ---------------------------------------------------------------------------
def _cnames(responses):
    out = []
    for m in responses:
        for rs in m.answer:
            if rs.rdtype == dns.rdatatype.CNAME:
                out += [rd.target.to_text(omit_final_dot=True).lower() for rd in rs]
    return list(dict.fromkeys(out))


def lookup(res, name):
    """{"state": ok | empty | nx | error, "addrs": [...], "cnames": [...]} for one name (A, then AAAA)."""
    addrs, cnames, failed = [], [], ""
    for qtype in ("A", "AAAA"):
        try:
            ans = res.r.resolve(name, qtype, raise_on_no_answer=False, search=False)
        except dns.resolver.NXDOMAIN as e:          # holds for every record type; a CNAME may still be there
            return {"state": "nx", "addrs": [], "cnames": _cnames(e.responses().values())}
        except dns.exception.DNSException as e:
            failed = str(e) or type(e).__name__
            continue
        cnames += [c for c in _cnames([ans.response]) if c not in cnames]
        if ans.rrset:
            addrs += [rd.address for rd in ans.rrset]
    if addrs:
        return {"state": "ok", "addrs": addrs, "cnames": cnames}
    return {"state": "error" if failed else "empty", "addrs": [], "cnames": cnames, "error": failed}


def parse_own(text):
    """The user's own addresses: IPs and networks separated by spaces or commas."""
    out = []
    for item in text if isinstance(text, (list, tuple)) else re.split(r"[\s,;]+", text or ""):
        if item:
            try:
                out.append(ipaddress.ip_network(item, strict=False))
            except ValueError:
                raise ValueError(f"Niepoprawny adres lub podsieć: „{NT(item)}”. "
                                 "Wpisz np. 203.0.113.10 albo 203.0.113.0/28.") from None
    return out


def is_own(ip, own):
    return any(ipaddress.ip_address(ip) in net for net in own)


def provider(cnames):
    for c in cnames:
        for suffixes, label in PROVIDERS:
            if any(c == s or c.endswith("." + s) for s in suffixes):
                return label
    return None


def classify(domain, found, own):
    """(status, note) for a looked-up name."""
    cn = found["cnames"]
    if found["state"] == "nx":
        if not cn:
            return "gone", "nazwy nie ma w DNS"
        note = f"CNAME prowadzi do nazwy, której nie ma: {NT(cn[-1])}"
        if in_domain(cn[-1], domain) is None:
            note += " – sprawdź, czy ktoś obcy może ją zarejestrować i przejąć subdomenę"
        return "dangling", note
    if found["state"] == "error":
        return "error", f"nie udało się sprawdzić: {NT(found.get('error') or '')}"
    if found["state"] == "empty":
        return "gone", "nazwa jest w DNS, ale nie ma adresu IP"
    ips = [ipaddress.ip_address(a) for a in found["addrs"]]
    mine = [is_own(ip, own) for ip in ips]
    if all(mine):
        return "own", ""
    if any(mine):
        return "check", "część adresów jest spoza listy „Moje adresy”"
    who = provider(cn)
    if who:
        return "foreign", NT(who)
    if not any(ip.is_global for ip in ips):
        return "check", "adres prywatny (sieć wewnętrzna)"
    if cn and in_domain(cn[-1], domain) is None:
        return "check", f"CNAME do {NT(cn[-1])}"
    return "check", "adres spoza listy „Moje adresy”"


def reclassify(result, own):
    """Owner of every name again, after the user changed the list of own addresses. DNS is not asked."""
    for r in result["rows"]:
        if r["addrs"]:
            r["status"], r["note"] = classify(result["domain"], {"state": "ok", "addrs": r["addrs"],
                                                                 "cnames": r["cnames"]}, own)
    sort_rows(result["rows"])


def sort_rows(rows):
    rows.sort(key=lambda r: (STATUS_ORDER.index(r["status"]), r["name"]))


# ---------------------------------------------------------------------------
# Whole search
# ---------------------------------------------------------------------------
def discover(domain, own=(), sources=("dict", "axfr", "scans"), imported=(), raw_dir="", scans=(), servers=None,
             log=lambda m: None, progress=lambda frac: None, cancelled=lambda: False, res=None, resolve=lookup,
             ct=None, axfr=md.axfr_test):
    """Search one domain. Returns {"domain", "date", "sources", "rows": [...], "warnings": [...]}; a row has
    name, addrs, cnames, status, note, sources. Raises ValueError when DNS does not confirm the domain."""
    warnings = []

    def warn(msg):
        warnings.append(msg)
        log(msg)

    def check():
        if cancelled():
            raise Cancelled()

    try:
        res = res or md.Resolver(servers)
        known = res.has_zone(domain)
    except md.DNSError as e:
        raise ValueError(f"Błąd DNS: {NT(str(e))}") from e
    if not known:
        raise ValueError(f"Serwer DNS nie zna domeny {NT(domain)}. Sprawdź pisownię albo serwer DNS.")

    names = {domain: {"domain"}}
    wildcard_cert = [False]

    def add(items, source):
        n = 0
        for x in items:
            if x.startswith("*."):
                wildcard_cert[0] = wildcard_cert[0] or in_domain(x[2:], domain) is not None
            name = in_domain(x, domain)
            if name:
                n += source not in names.setdefault(name, set())
                names[name].add(source)
        return n

    if imported:
        log(f"Twoja lista: {add(imported, 'import')}")
    for kind, ask in (("MX", lambda: [h for _p, h in res.mx(domain)]), ("NS", lambda: res.ns(domain))):
        try:
            add(ask(), "dns")
        except md.DNSError as e:
            warn(f"Rekordy {kind}: błąd DNS ({NT(str(e))})")
    check()
    if "axfr" in sources:
        add(names_from_axfr(domain, res, log, axfr), "axfr")
        check()
    if "scans" in sources:
        log(f"Poprzednie skany: {add(names_from_scans(raw_dir, scans), 'scans')}")
    if "ct" in sources:
        check()
        log("Pytam crt.sh o certyfikaty domeny…")
        try:
            items = names_from_ct(domain, cancelled=cancelled) if ct is None else ct(domain)
            check()
            log(f"crt.sh: {add(items, 'ct')}")
        except Cancelled:
            raise
        except CTDataError:
            warn("Pominięto dane z crt.sh z powodu błędu formatu lub przekroczenia limitu.")
        except Exception as e:  # noqa: BLE001 – the service is often overloaded; the search goes on without it
            warn(f"crt.sh nie odpowiedział ({NT(str(e) or type(e).__name__)}). Lista powstała bez tego źródła, "
                 "spróbuj później.")
        check()
    if len(names) > MAX_NAMES:
        warn(f"Znaleziono {len(names)} nazw, sprawdzam pierwsze {MAX_NAMES}.")
        names = dict(sorted(names.items(), key=lambda kv: (kv[1] == {"ct"}, kv[0]))[:MAX_NAMES])
    if "dict" in sources:
        add([f"{x}.{domain}" for x in NAMES], "dict")

    # a domain that answers for every name would make all common names look real
    wild_addrs, wild_cnames = set(), set()
    if "dict" in sources:
        for _ in range(2):
            w = resolve(res, f"netaudit-{uuid.uuid4().hex[:12]}.{domain}")
            wild_addrs.update(w["addrs"])
            wild_cnames.update(w["cnames"])
        if wild_addrs or wild_cnames:
            warn("Domena odpowiada na każdą wymyśloną nazwę (wildcard DNS). Typowe nazwy, które prowadzą w to samo "
                 "miejsce, zostały pominięte.")

    found, total = {}, len(names)
    with cf.ThreadPoolExecutor(max_workers=WORKERS) as ex:
        futs = {ex.submit(resolve, res, n): n for n in names}
        for i, fut in enumerate(cf.as_completed(futs), 1):
            if cancelled():
                ex.shutdown(wait=False, cancel_futures=True)
                raise Cancelled()
            found[futs[fut]] = fut.result()
            progress(i / total)

    rows, unknown = [], 0
    for name, src in names.items():
        f = found[name]
        if src == {"dict"}:                  # a guess counts only when DNS confirms it
            if f["state"] == "error":
                unknown += 1
                continue
            if f["state"] in ("nx", "empty") and not f["cnames"]:
                continue
            if (wild_addrs and f["addrs"] and set(f["addrs"]) <= wild_addrs) or \
                    (wild_cnames and f["cnames"] and set(f["cnames"]) <= wild_cnames):
                continue
        status, note = classify(domain, f, own)
        rows.append({"name": name, "addrs": f["addrs"], "cnames": f["cnames"], "status": status, "note": note,
                     "sources": [s for s in SOURCES if s in src]})
    if unknown:
        warn(f"Typowe nazwy, których nie udało się sprawdzić (błąd DNS): {unknown}. Lista może być niepełna.")
    if wildcard_cert[0]:
        warn("Certyfikat typu *.domena nie zdradza nazw, które obejmuje, więc części subdomen może tu nie być.")
    sort_rows(rows)
    return {"domain": domain, "date": dt.datetime.now().strftime("%Y-%m-%d %H:%M"), "sources": list(sources),
            "rows": rows, "warnings": warnings}


def summary(rows):
    """Counts for the header line: names by status, addresses of the user's servers."""
    parts = [f"{STATUS[s]}: {n}" for s in STATUS_ORDER if (n := sum(1 for r in rows if r["status"] == s))]
    return f"Nazwy: {len(rows)}" + (" (" + ", ".join(parts) + ")" if parts else "")


def dangling_findings(domain, rows):
    """Findings about names whose CNAME leads to a name that does not exist."""
    out = []
    for r in rows:
        if r["status"] != "dangling":
            continue
        name, target = r["name"], r["cnames"][-1]
        outside = in_domain(target, domain) is None
        out.append({
            "ip": name, "hostname": "", "port": "DNS", "sev": "ŚREDNIE" if outside else "NISKIE",
            "title": "DNS: porzucona subdomena (CNAME donikąd)",
            "detail": f"Rekord CNAME prowadzi do nazwy {target}, której nie ma w DNS. "
                      + ("Jeśli ktoś obcy może ją zarejestrować, przejmie tę subdomenę. Program nie sprawdza, "
                         "czy rejestracja jest możliwa." if outside else
                         "Ta nazwa należy do Twojej domeny, więc nikt obcy jej nie zarejestruje, ale wpis jest martwy."),
            "evidence": [{"url": f"CNAME {name}", "kind": "text",
                          "snippet": "\n".join([*r["cnames"], f"{target}: NXDOMAIN"])}],
            "verify": [f"dig +noall +comments +answer {name} A"]})
    return out


# ---------------------------------------------------------------------------
# What was found before (to point out new names)
# ---------------------------------------------------------------------------
def remember(path, result):
    """Marks names that were not there before ("first", "new") and stores the list in a local file."""
    try:
        with open(path, encoding="utf-8") as fh:
            store = json.load(fh)
    except (OSError, ValueError):
        store = {}
    old = store.get(result["domain"])
    day = result["date"][:10]
    first = dict((old or {}).get("names", {}))
    for r in result["rows"]:
        r["new"] = old is not None and r["name"] not in first
        r["first"] = first.setdefault(r["name"], day)
    store[result["domain"]] = {"date": result["date"], "names": first}
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(store, fh, ensure_ascii=False, indent=1)
    os.replace(tmp, path)
    return result
