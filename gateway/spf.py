"""RFC 7208 SPF evaluator (ip4, ip6, a, mx, include, redirect, all)."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

from .dns_resolver import DnsError, Resolver

MAX_DNS_LOOKUPS = 10  # RFC 7208 section 4.6.4
QUALIFIER_RESULT = {"+": "pass", "-": "fail", "~": "softfail", "?": "neutral"}


@dataclass
class SpfResult:
    result: str          # pass | fail | softfail | neutral | none | permerror | temperror
    reason: str = ""


class _PermError(Exception):
    pass


class SpfEvaluator:
    def __init__(self, resolver: Resolver):
        self.dns = resolver
        self.lookups = 0

    def check(self, ip: str, domain: str) -> SpfResult:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return SpfResult("permerror", f"invalid client IP {ip!r}")
        self.lookups = 0
        try:
            return self._evaluate(addr, domain.lower())
        except _PermError as exc:
            return SpfResult("permerror", str(exc))
        except DnsError as exc:
            return SpfResult("temperror", str(exc))

    # -- internals ---------------------------------------------------------
    def _count_lookup(self) -> None:
        self.lookups += 1
        if self.lookups > MAX_DNS_LOOKUPS:
            raise _PermError("more than 10 DNS lookups")

    def _record(self, domain: str) -> str | None:
        records = [t for t in self.dns.txt(domain) if t.lower().startswith("v=spf1")]
        if len(records) > 1:
            raise _PermError(f"multiple SPF records for {domain}")
        return records[0] if records else None

    def _evaluate(self, ip, domain: str) -> SpfResult:
        record = self._record(domain)
        if record is None:
            return SpfResult("none", f"no SPF record for {domain}")

        redirect = None
        for term in record.split()[1:]:
            if term.lower().startswith("redirect="):
                redirect = term.split("=", 1)[1]
                continue
            qualifier = term[0] if term[0] in QUALIFIER_RESULT else "+"
            body = term.lstrip("+-~?")
            name, _, arg = body.partition(":")
            name = name.lower()
            if name == "all":
                return SpfResult(QUALIFIER_RESULT[qualifier], f"matched '{term}'")
            if self._matches(name, arg, ip, domain):
                return SpfResult(QUALIFIER_RESULT[qualifier], f"matched '{term}'")

        if redirect:
            self._count_lookup()
            result = self._evaluate(ip, redirect)
            return SpfResult("permerror" if result.result == "none" else result.result,
                             result.reason)
        return SpfResult("neutral", "no mechanism matched")

    def _matches(self, name: str, arg: str, ip, domain: str) -> bool:
        if name in ("ip4", "ip6"):
            try:
                return ip in ipaddress.ip_network(arg, strict=False)
            except ValueError as exc:
                raise _PermError(f"bad {name} value {arg!r}") from exc
        if name == "include":
            self._count_lookup()
            sub = self._evaluate(ip, arg)
            if sub.result == "pass":
                return True
            if sub.result in ("none", "permerror"):
                raise _PermError(f"include:{arg} returned {sub.result}")
            return False
        if name in ("a", "mx"):
            self._count_lookup()
            host, _, prefix = arg.partition("/")
            if not host and arg.startswith("/"):
                host, prefix = domain, arg[1:]
            host = host or domain
            hosts = self.dns.mx(host) if name == "mx" else [host]
            return any(self._host_contains(h, ip, prefix) for h in hosts)
        raise _PermError(f"unsupported mechanism {name!r}")

    def _host_contains(self, host: str, ip, prefix: str) -> bool:
        addrs = self.dns.a(host) if ip.version == 4 else self.dns.aaaa(host)
        default = 32 if ip.version == 4 else 128
        length = int(prefix) if re.fullmatch(r"\d+", prefix or "") else default
        return any(ip in ipaddress.ip_network(f"{a}/{length}", strict=False) for a in addrs)


def check_spf(ip: str, domain: str, resolver: Resolver) -> SpfResult:
    return SpfEvaluator(resolver).check(ip, domain)
