"""Ograniczenia adresów i nazw dla pojedynczego zadania."""
import ipaddress
import re
import socket
import threading


def _networks(values):
    for value in values:
        try:
            yield ipaddress.ip_network(value, strict=False)
        except ValueError:
            match = re.fullmatch(r"((?:[0-9]{1,3}\.){3})([0-9]{1,3})-([0-9]{1,3})", value)
            if match:
                prefix, lo, hi = match.groups()
                try:
                    yield from ipaddress.summarize_address_range(ipaddress.ip_address(prefix + lo),
                                                                 ipaddress.ip_address(prefix + hi))
                except ValueError:
                    pass


def _octet_ranges(value):
    """Granice czterech oktetów bez rozwijania zakresów na poszczególne adresy."""
    parts = value.split(".")
    if len(parts) != 4 or "-" not in value:
        return None
    bounds = []
    for part in parts:
        if not re.fullmatch(r"[0-9]{1,3}(?:-[0-9]{1,3})?", part):
            return None
        first, _, last = part.partition("-")
        lo, hi = int(first), int(last or first)
        if not 0 <= lo <= hi <= 255:
            return None
        bounds.append(range(lo, hi + 1))
    return tuple(bounds)


def _effective(addr):
    return getattr(addr, "ipv4_mapped", None) or addr


class ScanScope:
    """Nazwy podane przez DNS nie stanowią zgody na połączenia z siecią lokalną."""
    def __init__(self, targets=(), exclude=()):
        self.allowed = tuple(_networks(targets))
        self.denied = []
        self.ranges = []
        self.names = set()
        self._hosts = []
        self._lock = threading.Lock()
        self._addresses = None
        self._invalid = False
        for value in dict.fromkeys(exclude):
            try:
                self.denied.append(ipaddress.ip_network(value, strict=False))
            except ValueError:
                bounds = _octet_ranges(value)
                if bounds:
                    self.ranges.append(bounds)
                elif re.fullmatch(r"[a-zA-Z0-9.-]{1,254}", value) and re.search("[a-zA-Z]", value):
                    self._hosts.append(value)
                    self.names.add(value.lower().rstrip("."))
                else:
                    self._invalid = True

    def exclusion_addresses(self):
        """Rozwiąż tylko wykluczenia, raz na zadanie i poza wątkiem GUI."""
        with self._lock:
            if self._addresses is None and not self._invalid:
                denied = set()
                try:
                    for host in self._hosts:
                        answers = socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
                        if not answers:
                            self._invalid = True
                            return None
                        for item in answers:
                            denied.add(_effective(ipaddress.ip_address(item[4][0])))
                except (OSError, ValueError):
                    self._invalid = True
                    return None
                self._addresses = frozenset(denied)
            return self._addresses

    @staticmethod
    def _in(addr, networks):
        mapped = getattr(addr, "ipv4_mapped", None)
        return any(addr in net or (mapped is not None and mapped in net) for net in networks)

    def excluded(self, ip, name=""):
        if (name or "").lower().rstrip(".") in self.names:
            return True
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return True
        if self._in(addr, self.denied):
            return True
        effective = _effective(addr)
        if effective.version == 4 and any(all(n in interval for n, interval in zip(effective.packed, bounds))
                                          for bounds in self.ranges):
            return True
        # Niepełna lista wykluczeń nie pozwala potwierdzić, że adres jest dozwolony.
        denied = self.exclusion_addresses()
        return denied is None or effective in denied

    def allows_dns(self, ip, name=""):
        if not isinstance(ip, str):
            return False
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        effective = _effective(addr)
        if effective.is_multicast or effective.is_unspecified or self.excluded(ip, name):
            return False
        public = (effective.is_global and not effective.is_loopback and not effective.is_link_local
                  and not getattr(effective, "is_site_local", False))
        return public or self._in(addr, self.allowed)


DEFAULT_SCOPE = ScanScope()
