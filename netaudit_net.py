"""Ograniczenia adresów i nazw dla pojedynczego zadania."""
import ipaddress
import re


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


class ScanScope:
    """Nazwy podane przez DNS nie stanowią zgody na połączenia z siecią lokalną."""
    def __init__(self, targets=(), exclude=()):
        self.allowed = tuple(_networks(targets))
        self.denied = tuple(_networks(exclude))
        self.names = {name.lower().rstrip(".") for name in exclude}

    @staticmethod
    def _in(addr, networks):
        mapped = getattr(addr, "ipv4_mapped", None)
        return any(addr in net or (mapped is not None and mapped in net) for net in networks)

    def excluded(self, ip, name=""):
        if (name or "").lower().rstrip(".") in self.names:
            return True
        return self._in(ipaddress.ip_address(ip), self.denied)

    def allows_dns(self, ip, name=""):
        if not isinstance(ip, str):
            return False
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        effective = getattr(addr, "ipv4_mapped", None) or addr
        if effective.is_multicast or effective.is_unspecified or self.excluded(ip, name):
            return False
        public = (effective.is_global and not effective.is_loopback and not effective.is_link_local
                  and not getattr(effective, "is_site_local", False))
        return public or self._in(addr, self.allowed)


DEFAULT_SCOPE = ScanScope()
