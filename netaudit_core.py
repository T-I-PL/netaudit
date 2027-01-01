#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NetAudit – silnik skanu bez interfejsu (wspólny dla aplikacji okienkowej i wersji serwerowej).
NetAudit – scan engine without a user interface (shared by the desktop app and the server edition).

Katalog danych: $XDG_DATA_HOME/netaudit (domyślnie ~/.local/share/netaudit); wersja serwerowa ustawia
XDG_DATA_HOME przed importem, np. na /var/lib.
"""
import netaudit_net as net
import concurrent.futures as cf
import datetime as dt
import fcntl
import json
import os
import pty
import re
import shutil
import select
import signal
import socket
import subprocess
import sys
import termios
import threading
import time
import uuid
import xml.etree.ElementTree as ET

APP_DIR = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, APP_DIR)
import netaudit as na  # noqa: E402
import netaudit_cvedb as cdb  # noqa: E402
import netaudit_external as ext  # noqa: E402
import netaudit_fingerprint as fp  # noqa: E402
import netaudit_exposure as exq  # noqa: E402
import netaudit_maildns as md  # noqa: E402
import netaudit_subdomains as sd  # noqa: E402

DATA_DIR = os.path.join(os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share"), "netaudit")
SCAN_DIR = os.path.join(DATA_DIR, "scans")
RAW_DIR = os.path.join(DATA_DIR, "raw")
SETTINGS = os.path.join(DATA_DIR, "settings.json")
DOMAINS = os.path.join(DATA_DIR, "domains.json")          # subdomains found earlier (netaudit_subdomains)
PROG_RX = re.compile(r"([A-Za-z][\w ]*?) Timing: About ([\d.]+)% done")
ETA_RX = re.compile(r"\((\d+:\d\d:\d\d) remaining\)")


def _direct(fn, *a):
    """Wywołanie zwrotne bez pętli GTK (wersja serwerowa) – od razu, w tym samym wątku."""
    fn(*a)
    return False


def nmap_path():
    p = shutil.which("nmap")
    return os.path.realpath(p) if p else None


def nmap_privileged():
    """Czy nmap może używać surowych gniazd (root albo setcap)."""
    if os.geteuid() == 0:
        return True
    nm = nmap_path()
    gc = shutil.which("getcap") or "/usr/sbin/getcap"
    if not nm or not os.path.exists(gc):
        return False
    try:
        out = subprocess.run([gc, nm], capture_output=True, text=True, timeout=5).stdout
    except Exception:
        return False
    return "cap_net_raw" in out


def ipkey(ip):
    parts = ip.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return ".".join(f"{int(p):03d}" for p in parts)
    return ip


def fkey(f):
    key = f"{f['ip']}|{f['port']}|{f['title']}"
    return f"{key}|{f['site']}" if f.get("site") else key      # several names on one address


def host_to_json(h):
    d = {k: v for k, v in h.items() if k not in ("hostscripts", "ports", "sites")}
    d["ports"] = [{k: v for k, v in p.items() if k != "scripts"} for p in h["ports"]]
    return d


def list_scans():
    out = []
    if not os.path.isdir(SCAN_DIR):
        return out
    for fn in os.listdir(SCAN_DIR):
        if fn.endswith(".json"):
            try:
                with open(os.path.join(SCAN_DIR, fn), encoding="utf-8") as fh:
                    out.append(json.load(fh))
            except Exception:
                pass
    out.sort(key=lambda s: s.get("started", ""), reverse=True)
    return out


def save_scan(scan):
    os.makedirs(SCAN_DIR, exist_ok=True)
    with open(os.path.join(SCAN_DIR, scan["id"] + ".json"), "w", encoding="utf-8") as fh:
        json.dump(scan, fh, ensure_ascii=False, indent=1)


def delete_scan(sid):
    p = os.path.join(SCAN_DIR, sid + ".json")
    if os.path.exists(p):
        os.remove(p)
    shutil.rmtree(os.path.join(RAW_DIR, sid), ignore_errors=True)


def compare_with_previous(scan):
    prev = next((s for s in list_scans()
                 if not s.get("incomplete") and s.get("target_key") == scan["target_key"] and s["id"] != scan["id"]), None)
    scan["compared_to"] = None
    scan["resolved"] = []
    if not prev:
        for f in scan["findings"]:
            f["new"] = False
        return
    old = {fkey(f) for f in prev["findings"]}
    cur = {fkey(f) for f in scan["findings"]}
    for f in scan["findings"]:
        f["new"] = fkey(f) not in old
    if not scan.get("incomplete"):
        scan["resolved"] = [f for f in prev["findings"] if fkey(f) not in cur]
    scan["compared_to"] = {"id": prev["id"], "date": prev["date"]}



def load_settings():
    try:
        with open(SETTINGS, encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return {}


def save_settings(d):
    """Zapisuje ustawienia, zachowując klucze, których d nie zawiera (np. język)."""
    os.makedirs(DATA_DIR, exist_ok=True)
    cur = load_settings()
    cur.update(d)
    with open(SETTINGS, "w", encoding="utf-8") as fh:
        json.dump(cur, fh, ensure_ascii=False, indent=1)


def hosts_pl(n):
    if n == 1:
        return "1 host"
    if n % 10 in (2, 3, 4) and n % 100 not in (12, 13, 14):
        return f"{n} hosty"
    return f"{n} hostów"


def num(n):
    return f"{n:,}".replace(",", " ")


def fmt_duration(sec):
    sec = int(sec)
    return f"{sec // 3600}:{sec % 3600 // 60:02d}:{sec % 60:02d}" if sec >= 3600 else f"{sec // 60}:{sec % 60:02d}"



PROFILES = os.path.join(DATA_DIR, "profiles.json")
PROFILE_KEYS = ("exposure", "name", "targets", "exclude", "ports", "custom_ports", "extra_ports", "timing", "os", "udp",
                "fingerprint", "cve_source", "cve", "vulners", "min_cvss", "dns", "dns_server", "discovery",
                "public", "context", "ipv6", "shodan", "tls", "http", "wp", "nuclei", "nuclei_sev", "nuclei_login",
                "script_timeout", "redact", "mail", "mail_domains", "mail_relay", "dkim_selectors",
                "full_names", "subdomains", "subdomains_ct")
MAX_TARGETS = 256


def load_profiles():
    try:
        with open(PROFILES, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return []


def save_profiles(profiles):
    os.makedirs(DATA_DIR, exist_ok=True)
    with open(PROFILES, "w", encoding="utf-8") as fh:
        json.dump(profiles, fh, ensure_ascii=False, indent=1)


def mail_domains(p):
    """Domains for the mail/DNS module: the explicit list, or names among the scan targets."""
    if not p.get("mail"):
        return []
    return list(p.get("mail_domains") or []) or md.domains_from_targets(p.get("targets") or [])


def target_key(p):
    """Key of "the same scan" for comparisons and history (mail/DNS domains count as targets)."""
    return " ".join(sorted(list(p.get("targets") or []) + ["mail:" + d for d in mail_domains(p)]))


def unknown_full_names(p):
    """Entries of "full tests only for" that are not scanned at all (a typo, or the targets have changed)."""
    targets = {t.lower() for t in p.get("targets") or []}
    ranges = any("/" in t or re.search(r"\d-\d", t) for t in targets)        # an address may belong to one of them
    return [n for n in p.get("full_names") or [] if n.lower() not in targets and (is_name(n) or not ranges)]


def wants_full_tests(p, host):
    """testssl and nuclei: every web page, or only the names and addresses listed in full_names."""
    if p.get("full_names") is None:
        return True
    chosen = {n.lower() for n in p["full_names"]}
    return (host.get("target_name") or "").lower() in chosen or (host["ip"] in chosen and not host.get("site_of"))


def estimate_minutes(addresses, names, full=0, testssl=True, nuclei=True):
    """Rough time of a scan of names: ports once per address, web pages per name, full tests per chosen name."""
    return round(3 * addresses + 0.5 * names + full * ((2 if testssl else 0) + (5 if nuclei else 0)))


def fmt_minutes(n):
    return f"{n} min" if n < 60 else f"{n // 60} h {n % 60:02d} min"


def profile_params(params):
    return {k: v for k, v in params.items() if k in PROFILE_KEYS}


def build_host_index(scans):
    """Zbiera wiedzę o hostach ze wszystkich skanów (od najstarszego do najnowszego)."""
    idx = {}
    for sc in sorted(scans, key=lambda s: s.get("started", "")):
        by_ip = {}
        for f in sc.get("findings", []):
            by_ip.setdefault(f["ip"], []).append(f)
        for h in sc.get("hosts", []):
            ip = h["ip"]
            e = idx.setdefault(ip, {"ip": ip, "names": [], "vendor": "", "os": "", "mac": "", "visits": [],
                                    "ports": {}})
            for name in [h.get("hostname"), *(h.get("names") or [])]:
                if name and name not in e["names"]:
                    e["names"].append(name)
            e["vendor"] = h.get("vendor") or e["vendor"]
            e["mac"] = h.get("mac") or e["mac"]
            if h.get("os"):
                e["os"] = f"{h['os'][0][0]} ({h['os'][0][1]}%)"
            fs = by_ip.get(ip, [])
            ports = []
            for p in h.get("ports", []):
                key = f"{p['port']}/{p['proto']}"
                svc = " ".join(x for x in (p.get("product"), p.get("version")) if x) or p.get("name", "")
                ports.append(key)
                pe = e["ports"].setdefault(key, {"port": key, "first": sc["date"], "last": sc["date"], "svc": svc,
                                                 "times": 0})
                pe["last"], pe["svc"], pe["times"] = sc["date"], svc or pe["svc"], pe["times"] + 1
            e["visits"].append({"id": sc["id"], "date": sc["date"], "name": sc.get("name") or " ".join(sc["targets"]),
                                "ports": ports, "findings": fs, "incomplete": sc.get("incomplete", False),
                                "counts": {s_: sum(1 for f in fs if f["sev"] == s_) for s_ in na.SEV}})
    for e in idx.values():
        last = e["visits"][-1]
        e["first"], e["last"] = e["visits"][0]["date"], last["date"]
        e["current"] = last["findings"]
        for pe in e["ports"].values():
            pe["now"] = pe["port"] in last["ports"]
        ranks = [na.SEV_RANK[f["sev"]] for f in last["findings"] if na.SEV_RANK[f["sev"]] <= 3]
        e["worst"] = na.SEV[min(ranks)] if ranks else None
    return idx


def _make_ctty():
    """W procesie potomnym: ustaw pseudoterminal jako terminal sterujący (jak robi to `script`)."""
    try:
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)
    except OSError:
        pass


class JobCancelled(Exception):
    pass


SCAN_WORK_SECONDS = 2 * 60 * 60


def _stop_group(proc):
    """Zamknij również potomków, nawet gdy lider grupy zakończył się wcześniej."""
    try:
        os.killpg(proc.pid, signal.SIGTERM)
        # Zachowaj PID lidera do wysłania ostatniego sygnału do grupy.
        time.sleep(0.25)
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    proc.wait(timeout=1)


def is_v6(t):
    return ":" in t


def is_name(t):
    return not is_v6(t) and bool(re.search(r"[A-Za-z]", t))


def first_address(name, v6=False):
    """The address nmap will scan for a name (the first one returned by the system), or None."""
    try:
        return socket.getaddrinfo(name, None, socket.AF_INET6 if v6 else socket.AF_INET,
                                  socket.SOCK_STREAM)[0][4][0]
    except (OSError, UnicodeError):
        return None


def group_names(targets, v6=False, resolve=first_address):
    """Names that point to one address: ports are scanned once, under the first name in alphabetical order (so the
    order of targets does not affect comparisons). Returns (targets for nmap, {first name: [other names]})."""
    names = sorted({t for t in targets if is_name(t) and "/" not in t})
    leader, groups = {}, {}
    skip = set()
    with cf.ThreadPoolExecutor(max_workers=16) as ex:
        ips = list(ex.map(lambda n: resolve(n, v6), names))
    for n, ip in zip(names, ips):
        if ip is None:
            continue                     # nmap reports the unresolved name
        if ip in leader:
            groups.setdefault(leader[ip], []).append(n)
            skip.add(n)
        else:
            leader[ip] = n
    return [t for t in dict.fromkeys(targets) if t not in skip], groups


class ScanJob(threading.Thread):
    def __init__(self, params, privileged, on_line, on_progress, on_done, dispatch=_direct):
        super().__init__(daemon=True)
        self._ui = dispatch
        self.p, self.priv = params, privileged
        self.on_line, self.on_progress, self.on_done = on_line, on_progress, on_done
        self.proc = None
        self.cancelled = False
        self.deadline = None
        self.incomplete = False
        self.id = dt.datetime.now().strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:4]
        self.raw = os.path.join(RAW_DIR, self.id)
        self.logbuf = [f"NetAudit {na.VERSION} – skan rozpoczęty {dt.datetime.now():%Y-%m-%d %H:%M:%S}\n"]
        self.pn = self.no_ping()
        self.groups = []                 # [(first name, [other names on the same address], ipv6)]

    def _mark_incomplete(self):
        self.incomplete = True

    def _time_up(self):
        return self.deadline is not None and time.monotonic() >= self.deadline

    def _stop_network(self):
        return self.cancelled or self._time_up()

    def _fail(self, msg):
        """Błąd lub brak wyników: log trafia na dysk, żeby dało się go później przejrzeć."""
        self._log(msg)
        path = self._save_log()
        if path:
            msg += f"\n\nLog zapisano w: {path}"
        self._ui(self.on_done, None, msg)

    def _save_log(self):
        try:
            os.makedirs(self.raw, exist_ok=True)
            path = os.path.join(self.raw, "scan.log")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("".join(self.logbuf).replace("\ue000", "").replace("\ue001", ""))      # NT() marks
            return path
        except OSError:
            return None

    def _log(self, line):
        self.logbuf.append(line if line.endswith("\n") else line + "\n")
        self._ui(self.on_line, self.logbuf[-1])

    def no_ping(self):
        """Czy pominąć wykrywanie hostów (-Pn). Automatycznie: gdy cele to pojedyncze adresy/nazwy albo
        adresy publiczne – zapory w internecie zwykle blokują ping i nmap uznałby host za wyłączony."""
        mode = self.p.get("discovery", "auto")
        if mode in ("pn", "ping"):
            return mode == "pn"
        for t in self.p["targets"]:
            single = "/" not in t and not re.search(r"\d-\d", t)
            ip = t.split("/")[0]
            if not single and not na.is_public(ip):
                return False
        return True

    def _dns(self):
        p = self.p
        if p.get("dns") == "none":
            return ["-n"]
        if p.get("dns") == "server" and p.get("dns_server"):
            return ["--dns-servers", p["dns_server"]]
        return []

    def _tcp_cmd(self, xml, v6=False, only_ports=None):
        """only_ports: known open web ports, for another name on an address that was already scanned."""
        p = self.p
        scripts = list(na.NSE_TCP)
        if p.get("cve_source") == "vulners":
            scripts.append("vulners")
        if p.get("tls") == "nmap" or (p.get("tls") == "testssl" and p.get("full_names") is not None):
            scripts += na.NSE_TLS            # names without the full test still get the basic one
        if p.get("http"):
            scripts += na.NSE_HTTP
        if p.get("wp"):
            scripts += na.NSE_WP
        if p.get("fingerprint", True):
            scripts.append("vmware-version")
        cmd = ["nmap", "-sV", f"-T{p['timing']}", "--open", "--stats-every", "5s",
               "--script", ",".join(scripts), "-oX", xml]
        if v6:
            cmd.append("-6")
        if self.priv and os.geteuid() != 0:
            cmd.append("--privileged")
        cmd += self._dns()
        if self.pn or only_ports:
            cmd.append("-Pn")
        if p.get("cve_source") == "vulners":
            cmd += ["--script-args", f"mincvss={p['min_cvss']}"]
        if only_ports:
            cmd += ["-p", ",".join(map(str, only_ports))]
        elif p["ports"] == "all":
            cmd += ["-p-"]
        elif p["ports"] == "custom":
            cmd += ["-p", p["custom_ports"]]
        else:
            extra = p.get("extra_ports", "")
            top = na.top_ports(int(p["ports"])) if extra else None
            if extra and top:
                cmd += ["-p", ",".join(map(str, top)) + "," + extra]
            else:
                cmd += ["--top-ports", p["ports"]]
        if self.priv and p["os"] and not only_ports:
            cmd += ["-O", "--osscan-limit"]
        if p.get("script_timeout"):
            cmd += ["--script-timeout", p["script_timeout"]]
        excl = [e for e in p["exclude"] if is_v6(e) == v6]
        if excl:
            cmd += ["--exclude", ",".join(excl)]
        return cmd

    def build_phases(self):
        p = self.p
        os.makedirs(self.raw, exist_ok=True)
        t4 = [t for t in p["targets"] if not is_v6(t)]
        t6 = [t for t in p["targets"] if is_v6(t)]
        if p.get("ipv6"):
            t6 += [t for t in p["targets"] if is_name(t)]
        t4, g4 = group_names(t4)
        t6, g6 = group_names(t6, v6=True)
        self.groups = [(n, o, False) for n, o in g4.items()] + [(n, o, True) for n, o in g6.items()]
        for first, others, _ in self.groups:
            self._log("Wspólny adres IP: " + ", ".join([first, *others])
                      + " – porty sprawdzane raz, strony WWW i certyfikaty osobno dla każdej nazwy.")
        phases = []
        if t4:
            xml = os.path.join(self.raw, "tcp.xml")
            phases.append(("porty TCP i usługi", self._tcp_cmd(xml) + t4, xml))
        if t6:
            xml = os.path.join(self.raw, "tcp6.xml")
            phases.append(("porty TCP i usługi (IPv6)", self._tcp_cmd(xml, v6=True) + t6, xml))
        if self.priv and p["udp"] and t4:
            xml = os.path.join(self.raw, "udp.xml")
            ucmd = ["nmap", "-sU", "-sV", "-p", "161,623", f"-T{p['timing']}", "--open",
                    "--stats-every", "5s", "--script", ",".join(na.NSE_UDP), "-oX", xml]
            if os.geteuid() != 0:
                ucmd.append("--privileged")
            ucmd += self._dns()
            if self.pn:
                ucmd.append("-Pn")
            excl = [e for e in p["exclude"] if not is_v6(e)]
            if excl:
                ucmd += ["--exclude", ",".join(excl)]
            phases.append(("SNMP i IPMI (UDP)", ucmd + t4, xml))
        return phases

    def _scan_sites(self, hosts):
        """Other names on an already scanned address: only its web and TLS ports, asked by name."""
        for i, (first, others, v6) in enumerate(self.groups, 1):
            if self._time_up():
                break
            host = next((h for h in hosts.values() if h.get("target_name") == first and is_v6(h["ip"]) == v6), None)
            ports = sorted({p for p, _ in fp.endpoints(host)} | set(ext.tls_endpoints(host))) if host else []
            if len(ports) > net.WEB_ENDPOINTS_PER_IP:
                self._mark_incomplete()
                self._log("Osiągnięto limit portów dla nazw pod wspólnym adresem: " + host["ip"])
                ports = ports[:net.WEB_ENDPOINTS_PER_IP]
            if not ports:
                self._log("Bez otwartych portów WWW i TLS, więc nie ma czego sprawdzać osobno dla nazw: "
                          + ", ".join(others))
                if host:
                    host["names"] = [first, *others]
                continue
            xml = os.path.join(self.raw, f"sites{i}.xml")
            try:
                rc = self._exec(f"Strony pod wspólnym adresem {host['ip']}: {', '.join(others)}",
                                self._tcp_cmd(xml, v6=v6, only_ports=ports) + others)
            except subprocess.TimeoutExpired:
                self._mark_incomplete()
                break
            try:
                if rc == 0:
                    na.parse_nmap_xml(xml, hosts)
            except (OSError, ET.ParseError):
                rc = 1
            if rc != 0:
                self._log("Uwaga: nmap nie sprawdził tych nazw osobno; testy stron WWW i tak zostaną wykonane.")
            done = {h.get("target_name") for h in na.web_views(hosts).values() if is_v6(h["ip"]) == v6}
            for name in others:
                if name not in done:
                    na.new_site(host, name, [dict(p, scripts={}) for p in host["ports"]
                                             if p["proto"] == "tcp" and p["port"] in ports])

    def _exec(self, stage, cmd, timeout=None):
        """Uruchamia polecenie w pseudoterminalu – nmap wypisuje postęp (procent, czas do końca)
        tylko wtedy, gdy pisze do terminala; przez zwykły potok milczy do końca skanu."""
        t0 = time.monotonic()
        if self.deadline is not None:
            left = self.deadline - t0
            timeout = left if timeout is None else min(left, timeout)

        def wait_interval():
            if self.cancelled:
                raise JobCancelled()
            if timeout is None:
                return 0.2
            remaining = timeout - (time.monotonic() - t0)
            if remaining <= 0:
                raise subprocess.TimeoutExpired(cmd, timeout)
            return min(0.2, remaining)

        wait_interval()
        self._ui(self.on_progress, stage, None)
        self._log("$ " + " ".join(cmd))
        master, slave = pty.openpty()
        try:
            self.proc = subprocess.Popen(cmd, stdin=slave, stdout=slave, stderr=slave,
                                         start_new_session=True, close_fds=True, preexec_fn=_make_ctty)
        except BaseException:
            os.close(master)
            raise
        finally:
            os.close(slave)
        buf = b""
        try:
            events = select.poll()
            events.register(master, select.POLLIN)
            while True:
                if not events.poll(max(1, int(1000 * wait_interval()))):
                    continue
                try:
                    data = os.read(master, 4096)
                except OSError:          # EIO: proces zakończył się i zamknął terminal
                    break
                if not data:
                    break
                buf += data
                while b"\n" in buf:
                    raw, buf = buf.split(b"\n", 1)
                    line = raw.decode("utf-8", errors="replace").replace("\r", "") + "\n"
                    self._log(line)
                    m = PROG_RX.search(line)
                    if m:
                        eta = ETA_RX.search(line)
                        pct = float(m.group(2))
                        hint = ""
                        if m.group(1).strip().startswith("NSE") and pct >= 99:
                            self._nse_since = getattr(self, "_nse_since", None) or time.time()
                            if time.time() - self._nse_since > 20:
                                hint = (" – kończą się ostatnie skrypty NSE; procent liczony jest według liczby "
                                        "skryptów, a nie czasu, więc jeden wolny skrypt (np. testy HTTP) potrafi "
                                        "trwać kilka minut")
                        else:
                            self._nse_since = None
                        self._ui(self.on_progress,
                                      f"{stage} — {m.group(1).strip()}"
                                      + (f" (zostało ok. {eta.group(1)})" if eta and not hint else "") + hint,
                                      pct / 100)
            if buf.strip():
                self._log(buf.decode("utf-8", errors="replace"))
            # Zamknięcie terminala nie oznacza jeszcze zakończenia procesu.
            while True:
                interval = wait_interval()
                try:
                    rc = self.proc.wait(timeout=interval)
                    break
                except subprocess.TimeoutExpired:
                    continue
        except BaseException:  # również Ctrl+C w wersji serwerowej
            if self.proc.returncode is None:
                _stop_group(self.proc)
            raise
        finally:
            os.close(master)
        self._log(f"Czas etapu: {fmt_duration(time.monotonic() - t0)}")
        if self.cancelled:
            raise JobCancelled()
        return rc

    def _run_extra_jobs(self, jobs):
        extra = []
        for i, (label, cmd, parse) in enumerate(jobs, 1):
            if self._time_up():
                self._mark_incomplete()
                break
            try:
                self._exec(f"Testy dodatkowe {i} z {len(jobs)}: {label}", cmd)
            except subprocess.TimeoutExpired:
                self._mark_incomplete()
                break
            extra += parse()
        return extra

    def run(self):
        self.deadline = time.monotonic() + SCAN_WORK_SECONDS
        started = dt.datetime.now()
        p = self.p
        mail_only = not p["targets"] and bool(mail_domains(p))
        ctx = p.get("context", "auto")
        try:
            phases = self.build_phases()
            finished_xml = []
            for i, (label, cmd, xml) in enumerate(phases, 1):
                try:
                    rc = self._exec(f"Etap {i} z {len(phases)}: {label}", cmd)
                except subprocess.TimeoutExpired:
                    self._mark_incomplete()
                    break
                if rc != 0:
                    self._fail(f"nmap zakończył się błędem (kod {rc}). Szczegóły w logu.")
                    return
                finished_xml.append(xml)

            hosts = {}
            for xml in finished_xml:
                if os.path.exists(xml):
                    na.parse_nmap_xml(xml, hosts)
            if not hosts and self._time_up():
                self._fail("Osiągnięto limit czasu skanu przed uzyskaniem wyników.")
                return
            if not hosts and not mail_only:
                hint = ("Żaden host nie odpowiedział na wykrywanie (ping, porty 80/443). Jeśli wiesz, że host działa – "
                        "zwłaszcza przy skanie z internetu – ustaw w polu „Hosty” opcję „Zawsze skanuj (pomiń ping, -Pn)”.") \
                    if not self.pn else \
                    ("Na żadnym celu nie znaleziono otwartych portów w sprawdzanym zakresie (ping był pominięty). "
                     "Możliwe przyczyny: usługi działają na portach spoza zakresu (np. panel na własnym porcie) – wybierz "
                     "„Wszystkie porty” albo wpisz je w polu dodatkowych portów; zapora blokuje Twój adres (np. po wcześniejszym skanie); ruch nie idzie przez tunel "
                     "albo nazwa domeny wskazuje inny adres. Szczegóły w logu.")
                self._fail(hint)
                return
            if self.pn:
                empty = [ip for ip, h in hosts.items() if not h["ports"]]
                if empty:
                    self._log("Bez otwartych portów (wszystkie filtrowane lub zamknięte): " + ", ".join(empty))
                    for ip in empty:
                        del hosts[ip]
                if not hosts and not mail_only:
                    hint = ("Na żadnym z celów nie znaleziono otwartych portów w sprawdzanym zakresie. Jeśli host ma "
                            "otwarte porty spoza listy, wybierz „Wszystkie porty” albo wpisz je ręcznie.")
                    self._fail(hint)
                    return

            self._scan_sites(hosts)
            views = na.web_views(hosts)

            # --- rozpoznawanie produktów (jak atakujący) i widok Shodana
            budget = net.WebBudget(self._log, self._mark_incomplete, self.deadline)
            detections, shodan = {}, {}
            if p.get("fingerprint", True):
                self._ui(self.on_progress, "Rozpoznawanie produktów na stronach WWW…", None)
                self._log("Rozpoznawanie produktów (strony WWW i nierozpoznane porty):")
                t0 = time.time()
                detections = fp.fingerprint_hosts(views, None, lambda: self.cancelled, log=self._log, budget=budget)
                if self.cancelled:
                    raise JobCancelled()
                n = sum(1 for v in detections.values() for d in v)
                self._log(f"Rozpoznane produkty: {n}")
                self._log(f"Czas etapu: {fmt_duration(time.time() - t0)}")
            exposure = []
            if p.get("exposure", True):
                self._ui(self.on_progress, "Sprawdzanie listowania katalogów i wystawionych plików…", None)
                self._log("Listowanie katalogów i wystawione pliki:")
                t0 = time.time()
                exposure = exq.check_hosts(views, detections, fp.endpoints,
                                           lambda ip: p.get("public", True) and na.is_public(ip),
                                           lambda: self.cancelled, log=self._log,
                                           mask=p.get("redact", True), budget=budget)
                if not p.get("redact", True):
                    self._log("  UWAGA: maskowanie haseł wyłączone – dowody w raporcie zawierają jawne hasła i klucze.")
                self._log(f"Czas etapu: {fmt_duration(time.time() - t0)}")
                if self.cancelled:
                    raise JobCancelled()
            if p.get("shodan"):
                for ip in hosts:
                    if self._time_up():
                        break
                    if na.is_public(ip):
                        self._ui(self.on_progress, f"Shodan InternetDB: {ip}", None)
                        shodan[ip] = fp.shodan_lookup(ip, timeout=min(10, max(0.01, self.deadline - time.monotonic())))

            # --- dodatkowe narzędzia (po nmapie, bo potrzebują listy portów)
            extra_jobs = []
            testssl = not self._time_up() and p.get("tls") == "testssl" and ext.testssl_path()
            nuclei = not self._time_up() and p.get("nuclei", "off") != "off" and ext.nuclei_path()
            full = {k: h for k, h in views.items() if wants_full_tests(p, h)}
            if (testssl or nuclei) and p.get("full_names") is not None:
                self._log("Pełne testy (testssl, nuclei) tylko dla wybranych: " + (", ".join(p["full_names"]) or "–"))
                seen = {(h.get("target_name") or "").lower() for h in full.values()} | {h["ip"] for h in full.values()}
                missed = [n for n in p["full_names"] if n.lower() not in seen]
                if missed:
                    self._log("Bez pełnych testów, bo nie znaleziono otwartych portów: " + ", ".join(missed))
            if testssl:
                extra_jobs += ext.plan_testssl(full, self.raw, testssl)
            if nuclei:
                extra_jobs += ext.plan_nuclei(full, self.raw, nuclei, p["nuclei"],
                                              p.get("nuclei_sev", "low"), p.get("nuclei_login", False))
            extra = self._run_extra_jobs(extra_jobs)
            if testssl and not self._time_up() and p.get("full_names") is not None:
                for h in full.values():
                    ext.drop_basic_tls(h, self.raw, na.NSE_TLS)

            mailf = self._mail_dns(hosts, ctx) if p.get("mail") and not self._time_up() else []
            watched, domainf = self._watch_subdomains() if not self._time_up() else ({}, [])
            if self.cancelled:
                raise JobCancelled()
            if self._time_up():
                self._mark_incomplete()
                self._log("Osiągnięto limit czasu skanu. Zapisano wyniki ukończonych etapów.")

            self._ui(self.on_progress, "Analiza wyników…", None)
            db, db_date = None, None
            use_local = p.get("cve_source", "local" if p.get("cve") else "none") == "local"
            info = cdb.info()
            if not info:
                self._log("Uwaga: brak lokalnej bazy CVE – bez sygnałów KEV, CVE i końca wsparcia z bazy.")
            elif not info.get("schema_ok", True):
                self._log("Uwaga: lokalna baza CVE jest w starym formacie – brak danych o firmware urządzeń "
                          "(np. Synology DSM). Kliknij „Aktualizuj” przy bazie.")
            if info and (use_local or p.get("fingerprint", True) or p.get("shodan")):
                self._ui(self.on_progress, "Dopasowywanie podatności z lokalnej bazy…", None)
                db = cdb.CveDB()
                db_date = info["synced"][:10] if use_local else None
            findings = []
            # biblioteki JS wykryte przy skanie kodu strony → dopasuj CVE z lokalnej bazy (markery __jslib__)
            libmarks = [f for f in exposure if f.get("title") == "__jslib__"]
            exposure = [f for f in exposure if f.get("title") != "__jslib__"]
            try:
                for key, h in views.items():
                    findings += na.analyze(h, p["min_cvss"], db if use_local else None,
                                           context=ctx, public=p.get("public", True))
                    pub = na.host_exposed(h["ip"], ctx, p.get("public", True))
                    findings += fp.findings_for(h, detections.get(key, []), db, p["min_cvss"], pub,
                                                na.add_local_cve_findings)
                    if key in shodan:
                        findings += fp.shodan_findings(h, shodan[key], db)
                for f in libmarks:                       # przestarzałe biblioteki JS → CVE
                    lib = f["lib"]
                    hits = []
                    if use_local and db is not None:
                        for prod in lib["products"]:
                            hits += db.lookup_product(prod, lib["version"])
                    if hits:
                        acc = []
                        na.jslib_findings(lambda s, pid, t, d, cves=None: acc.append(
                            {"ip": f["ip"], "hostname": f.get("hostname", ""), "port": f["port"],
                             "sev": s, "title": t, "detail": d + f" [{lib['loc']}]",
                             **({"cves": cves} if cves else {})}),
                            f["port"], f"{lib['name']} {lib['version']}", hits, p["min_cvss"])
                        findings += acc
            finally:
                if db:
                    db.close()
            findings += extra + exposure + mailf + domainf
            sites = {(h["ip"], h["target_name"]) for h in views.values() if h.get("site_of")}
            for f in findings:
                if (f["ip"], f.get("hostname")) in sites:
                    f["site"] = f["hostname"]
            if ctx == "lan":
                na.soften_lan(findings)
            findings.sort(key=lambda f: (na.SEV_RANK[f["sev"]], ipkey(f["ip"]), str(f["port"])))
            finished = dt.datetime.now()
            scan = {
                "id": self.id, "name": p["name"],
                "date": started.strftime("%Y-%m-%d %H:%M"),
                "started": started.isoformat(timespec="seconds"),
                "duration": (finished - started).total_seconds(),
                "targets": p["targets"] or ["mail:" + d for d in mail_domains(p)], "target_key": target_key(p),
                "params": p, "privileged": self.priv, "cve_db_date": db_date, "app_version": na.VERSION,
                "profile_id": p.get("profile_id"), "category": p.get("category", ""),
                "hosts": sorted((host_to_json(h) for h in hosts.values()), key=lambda h: ipkey(h["ip"])),
                "findings": findings,
            }
            if watched:
                scan["subdomains"] = watched
            if self.incomplete:
                scan["incomplete"] = True
            compare_with_previous(scan)
            self._save_log()
            save_scan(scan)
            self._ui(self.on_done, scan, None)
        except JobCancelled:
            self._fail("Skan został zatrzymany.")
        except FileNotFoundError as e:
            self._fail(f"Nie znaleziono programu: {e.filename}")
        except Exception as e:  # noqa: BLE001
            self._fail(f"Nieoczekiwany błąd: {e}")

    def _mail_dns(self, hosts, ctx):
        """Mail/DNS module: SPF, DMARC, DKIM, AXFR, open resolver and (optionally) open relay per domain."""
        p = self.p
        domains = mail_domains(p)
        if not domains:
            self._log("Poczta i DNS: brak domen do sprawdzenia – wpisz domenę w ustawieniach modułu.")
            return []
        self._ui(self.on_progress, "Poczta i DNS: " + ", ".join(domains), None)
        self._log("Poczta i DNS (SPF, DMARC, DKIM, AXFR, otwarty resolver"
                  + (", open relay" if p.get("mail_relay") else "") + "): " + ", ".join(domains))
        t0 = time.time()
        servers = None
        if p.get("dns") == "server" and p.get("dns_server"):
            servers = [x for x in p["dns_server"].split(",") if x]
        dns_hosts = [(ip, h.get("hostname") or "") for ip, h in hosts.items()
                     if any(pt["port"] == 53 for pt in h.get("ports", []))]
        out = md.check_domains(domains, servers=servers, relay=p.get("mail_relay", False),
                               extra_selectors=p.get("dkim_selectors") or [],
                               exposed=lambda ip: na.host_exposed(ip, ctx, p.get("public", True)),
                               cancelled=self._stop_network, log=self._log, dns_hosts=dns_hosts)
        self._log(f"Czas etapu: {fmt_duration(time.time() - t0)}")
        if self.cancelled:
            raise JobCancelled()
        return out

    def _watch_subdomains(self):
        """Lists the subdomains of watched domains. New names are only reported, never added to the scan, so results
        stay comparable. Returns ({domain: {"names", "known", "new"}}, findings about abandoned names)."""
        p, out, findings = self.p, {}, []
        domains = p.get("subdomains") or []
        if not domains:
            return out, findings
        if not md.HAVE_DNS:
            self._log("Szukanie subdomen pominięte: brak biblioteki dnspython.")
            return out, findings
        scans = list_scans()
        earlier = [s for s in scans if s.get("target_key") == target_key(p)]
        servers = [x for x in p.get("dns_server", "").split(",") if x] if p.get("dns") == "server" else None
        sources = ["dict", "axfr", "scans"] + (["ct"] if p.get("subdomains_ct") else [])
        targets = {t.lower() for t in p["targets"]}
        try:
            own = sd.parse_own(load_settings().get("own_addresses", []))
        except ValueError:
            own = []
        for domain in domains:
            if self._time_up():
                break
            self._ui(self.on_progress, f"Szukanie subdomen: {domain}", None)
            self._log(f"Szukanie subdomen: {domain}")
            t0 = time.time()
            try:
                res = sd.discover(domain, own, sources, [], RAW_DIR, scans, servers or None,
                                  log=lambda m: self._log("  " + m), cancelled=self._stop_network)
            except sd.Cancelled:
                if self._time_up() and not self.cancelled:
                    break
                raise JobCancelled() from None
            except ValueError as e:              # the rest of the scan is still worth saving
                self._log(f"  Nie udało się sprawdzić subdomen: {e}")
                continue
            live = {r["name"]: r for r in res["rows"] if r["status"] not in ("gone", "error")}
            before = next((s["subdomains"][domain] for s in earlier if domain in s.get("subdomains", {})), None)
            known = set(before["known"]) if before else set(live)
            new = sorted(n for n in live if n not in known and n not in targets)
            out[domain] = {"names": sorted(live), "known": sorted(known | set(live)),
                           "new": [{"name": n, "addrs": live[n]["addrs"], "status": live[n]["status"]} for n in new]}
            findings += sd.dangling_findings(domain, res["rows"])
            if new:
                self._log("  Nowe subdomeny (nie są skanowane): " + ", ".join(new))
            self._log(f"Czas etapu: {fmt_duration(time.time() - t0)}")
        return out, findings

    def cancel(self):
        self.cancelled = True


class CveUpdateJob(threading.Thread):
    def __init__(self, on_line, on_progress, on_done, dispatch=_direct):
        super().__init__(daemon=True)
        self._ui = dispatch
        self.on_line, self.on_progress, self.on_done = on_line, on_progress, on_done
        self.cancelled = False
        self._last = 0.0

    def _prog(self, text, frac):
        now = time.monotonic()
        if now - self._last >= 0.2:
            self._last = now
            self._ui(self.on_progress, text, frac)

    def run(self):
        try:
            info = cdb.update(progress=self._prog, log=lambda m: self._ui(self.on_line, m + "\n"),
                              cancelled=lambda: self.cancelled)
            self._ui(self.on_done, info, None)
        except cdb.Cancelled:
            self._ui(self.on_done, None, "Przerwano – poprzednia baza została bez zmian.")
        except Exception as e:  # noqa: BLE001
            self._ui(self.on_done, None, f"Nie udało się zaktualizować bazy CVE: {e}")

    def cancel(self):
        self.cancelled = True



def safe_name(s, maxlen=60):
    """Fragment nazwy pliku: litery, cyfry, kropki, myślniki; reszta → „_”."""
    s = re.sub(r"[^\w.-]+", "_", (s or "").strip(), flags=re.UNICODE).strip("._")
    return s[:maxlen].rstrip("._") or "netaudit"


def report_basename(scan):
    """Nazwa pliku raportu: nazwa skanu (albo cele)_RRRR-MM-DD_GGMM, np. Serwery_publiczne_2026-12-15_0300."""
    who = scan.get("name") or "_".join(scan.get("targets", []))
    when = (scan.get("started") or "")[:16].replace("T", "_").replace(":", "") or \
        (scan.get("date") or "").replace(" ", "_").replace(":", "")
    return f"{safe_name(who)}_{when}"


def host_report_basename(e):
    """Nazwa pliku raportu hosta: nazwa hosta (albo adres)_data_godzina ostatniego skanu."""
    who = (e.get("names") or [None])[0] or e["ip"].replace(":", "_")
    return f"{safe_name(who)}_{(e.get('last') or '').replace(' ', '_').replace(':', '')}".rstrip("_")


def trend_rows(scan, scans=None):
    """Wiersze trendu: wszystkie skany tych samych celów (od najnowszego)."""
    rows = []
    for s_ in (scans if scans is not None else list_scans()):
        if s_.get("target_key") != scan.get("target_key"):
            continue
        rows.append({"date": s_["date"], "name": s_.get("name") or " ".join(s_["targets"]),
                     "hosts": len(s_["hosts"]),
                     "counts": {k: sum(1 for f in s_["findings"] if f["sev"] == k) for k in na.SEV},
                     "new": sum(1 for f in s_["findings"] if f.get("new")) if s_.get("compared_to") else "",
                     "resolved": len(s_.get("resolved", [])) if s_.get("compared_to") else ""})
    return rows


def new_subdomains(scan):
    """Names that appeared since the previous scan of the same targets: [{"name", "addrs", "status"}]."""
    return [n for d in (scan.get("subdomains") or {}).values() for n in d["new"]]


def report_meta(scan, scans=None):
    """Metadane raportu HTML skanu (to samo w aplikacji i w wersji serwerowej)."""
    return {"date": scan["date"], "targets": scan["targets"], "name": scan.get("name"),
            "app_version": scan.get("app_version") or "przed 0.9.0",
            "trend": trend_rows(scan, scans),
            "duration": scan.get("duration"), "compared_to": scan.get("compared_to"),
            "incomplete": scan.get("incomplete", False),
            "context": scan.get("params", {}).get("context", "auto"),
            "redact": scan.get("params", {}).get("redact", True),
            "resolved": scan.get("resolved", []), "new_subdomains": new_subdomains(scan)}
