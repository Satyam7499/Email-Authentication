"""DNS access layer.

Two interchangeable resolvers share one interface so the same verification
code runs against the real Internet (LiveResolver) or against a local lab
zone (ZoneResolver). The lab zone lets the whole assignment run offline.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Protocol


class DnsError(Exception):
    """Temporary DNS failure (timeout, SERVFAIL)."""


class Resolver(Protocol):
    def txt(self, name: str) -> list[str]: ...
    def a(self, name: str) -> list[str]: ...
    def aaaa(self, name: str) -> list[str]: ...
    def mx(self, name: str) -> list[str]: ...


def _norm(name: str) -> str:
    return name.rstrip(".").lower()


class ZoneResolver:
    """Resolver backed by a JSON zone file: {"name": {"TXT": [...], "A": [...]}}."""

    def __init__(self, zone: dict[str, dict[str, list[str]]]):
        self._zone = {_norm(k): v for k, v in zone.items()}

    @classmethod
    def from_file(cls, path: str | Path) -> "ZoneResolver":
        return cls(json.loads(Path(path).read_text()))

    def _get(self, name: str, rtype: str) -> list[str]:
        return list(self._zone.get(_norm(name), {}).get(rtype, []))

    def txt(self, name): return self._get(name, "TXT")
    def a(self, name): return self._get(name, "A")
    def aaaa(self, name): return self._get(name, "AAAA")
    def mx(self, name): return self._get(name, "MX")


class LiveResolver:
    """Resolver that queries real DNS through dnspython."""

    def __init__(self, timeout: float = 5.0):
        import dns.resolver
        self._dns = dns.resolver
        self._r = dns.resolver.Resolver()
        self._r.lifetime = timeout

    def _query(self, name: str, rtype: str):
        try:
            return self._r.resolve(name, rtype)
        except (self._dns.NXDOMAIN, self._dns.NoAnswer):
            return []
        except Exception as exc:  # timeout, SERVFAIL, no nameservers
            raise DnsError(str(exc)) from exc

    def txt(self, name):
        return ["".join(s.decode() for s in r.strings) for r in self._query(name, "TXT")]

    def a(self, name): return [r.address for r in self._query(name, "A")]
    def aaaa(self, name): return [r.address for r in self._query(name, "AAAA")]
    def mx(self, name): return [_norm(str(r.exchange)) for r in self._query(name, "MX")]
