"""DMARC policy discovery, identifier alignment and evaluation (RFC 7489)."""
from __future__ import annotations

from dataclasses import dataclass

from .dns_resolver import Resolver

# Minimal public-suffix hints. Production code should use the Public Suffix List.
_TWO_LEVEL_SUFFIXES = {"co.uk", "org.uk", "ac.uk", "co.in", "ac.in", "com.au", "co.jp"}


def organizational_domain(domain: str) -> str:
    labels = domain.lower().rstrip(".").split(".")
    keep = 3 if ".".join(labels[-2:]) in _TWO_LEVEL_SUFFIXES else 2
    return ".".join(labels[-keep:])


def is_aligned(from_domain: str, auth_domain: str | None, mode: str = "r") -> bool:
    """Strict: exact match. Relaxed: same organizational domain."""
    if not auth_domain:
        return False
    a, b = from_domain.lower(), auth_domain.lower()
    if mode == "s":
        return a == b
    return organizational_domain(a) == organizational_domain(b)


def parse_dmarc(record: str) -> dict[str, str]:
    tags = {}
    for part in record.split(";"):
        key, sep, value = part.strip().partition("=")
        if sep:
            tags[key.strip().lower()] = value.strip()
    return tags


def lookup_dmarc(from_domain: str, resolver: Resolver) -> tuple[dict[str, str] | None, str]:
    """Return (tags, domain the policy was found at); falls back to org domain."""
    for candidate in dict.fromkeys([from_domain, organizational_domain(from_domain)]):
        records = [t for t in resolver.txt(f"_dmarc.{candidate}")
                   if t.lower().startswith("v=dmarc1")]
        if len(records) == 1:
            return parse_dmarc(records[0]), candidate
    return None, from_domain


@dataclass
class DmarcResult:
    result: str                 # pass | fail | none
    policy: str = "none"        # policy that applies to this message
    disposition: str = "none"   # none | quarantine | reject (what a receiver should do)
    spf_aligned: bool = False
    dkim_aligned: bool = False
    reason: str = ""


def evaluate_dmarc(from_domain: str, spf_result: str, spf_domain: str | None,
                   dkim_results: list[tuple[str, str]], resolver: Resolver) -> DmarcResult:
    """dkim_results is a list of (result, d=domain) pairs."""
    tags, found_at = lookup_dmarc(from_domain, resolver)
    if tags is None:
        return DmarcResult("none", reason=f"no DMARC record for {from_domain}")

    spf_ok = spf_result == "pass" and is_aligned(from_domain, spf_domain, tags.get("aspf", "r"))
    dkim_ok = any(r == "pass" and is_aligned(from_domain, d, tags.get("adkim", "r"))
                  for r, d in dkim_results)

    policy = tags.get("p", "none")
    if found_at != from_domain and "sp" in tags:
        policy = tags["sp"]  # subdomain policy applies when inheriting from org domain

    if spf_ok or dkim_ok:
        return DmarcResult("pass", policy, "none", spf_ok, dkim_ok, "aligned SPF or DKIM passed")
    return DmarcResult("fail", policy, policy, spf_ok, dkim_ok,
                       "neither SPF nor DKIM passed with alignment")
