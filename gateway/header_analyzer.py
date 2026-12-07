"""Parse an existing raw email header into a readable authentication summary.

This does not re-run DNS checks: it interprets the results that the
receiving server already recorded, and cross-checks identifier alignment.
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from email.parser import HeaderParser
from email.utils import parseaddr

from .dmarc import is_aligned

_METHODS = ("spf", "dkim", "dmarc", "arc")
_RESULT_RE = re.compile(r"\b(" + "|".join(_METHODS) + r")=(\w+)", re.I)
_PROP_RE = re.compile(r"\b((?:smtp|header|policy)\.[\w-]+)=([^\s;()]+)", re.I)


@dataclass
class MethodResult:
    method: str
    result: str
    properties: dict[str, str] = field(default_factory=dict)


@dataclass
class HeaderSummary:
    from_address: str = ""
    from_domain: str = ""
    return_path_domain: str = ""
    reply_to_domain: str = ""
    received_hops: int = 0
    results: list[MethodResult] = field(default_factory=list)
    dkim_signatures: list[dict[str, str]] = field(default_factory=list)
    findings: list[str] = field(default_factory=list)
    verdict: str = "unknown"

    def result_of(self, method: str) -> str:
        return next((r.result for r in self.results if r.method == method), "none")

    def to_dict(self) -> dict:
        return asdict(self)


def _domain(address_header: str) -> str:
    return parseaddr(address_header)[1].rpartition("@")[2].lower()


def _parse_auth_results(values: list[str]) -> list[MethodResult]:
    out = []
    for value in values:
        for clause in value.replace("\n", " ").split(";")[1:]:
            match = _RESULT_RE.search(clause)
            if match:
                props = {k.lower(): v for k, v in _PROP_RE.findall(clause)}
                out.append(MethodResult(match[1].lower(), match[2].lower(), props))
    return out


def _parse_dkim_signatures(values: list[str]) -> list[dict[str, str]]:
    sigs = []
    for value in values:
        tags = dict(t.strip().split("=", 1) for t in re.sub(r"\s+", " ", value).split(";") if "=" in t)
        sigs.append({k: tags.get(k, "").replace(" ", "") for k in ("d", "s", "a", "c", "h", "t")})
    return sigs


def analyze_header(raw_header: str) -> HeaderSummary:
    msg = HeaderParser().parsestr(raw_header.replace("\r\n", "\n"))
    s = HeaderSummary()
    s.from_address = parseaddr(msg.get("From", ""))[1]
    s.from_domain = _domain(msg.get("From", ""))
    s.return_path_domain = _domain(msg.get("Return-Path", ""))
    s.reply_to_domain = _domain(msg.get("Reply-To", ""))
    s.received_hops = len(msg.get_all("Received", []))
    s.results = _parse_auth_results(msg.get_all("Authentication-Results", []))
    s.dkim_signatures = _parse_dkim_signatures(msg.get_all("DKIM-Signature", []))

    spf, dkim, dmarc = (s.result_of(m) for m in ("spf", "dkim", "dmarc"))
    if not s.from_domain:
        s.findings.append("No parsable From header found.")
    if not s.results:
        s.findings.append("No Authentication-Results header: the receiver recorded no verdicts.")
    if s.return_path_domain and s.from_domain and not is_aligned(s.from_domain, s.return_path_domain):
        s.findings.append(f"Return-Path domain ({s.return_path_domain}) is not aligned with "
                          f"From domain ({s.from_domain}): SPF cannot satisfy DMARC.")
    for sig in s.dkim_signatures:
        if sig["d"] and s.from_domain and not is_aligned(s.from_domain, sig["d"]):
            s.findings.append(f"DKIM signing domain d={sig['d']} is not aligned with From domain.")
    if s.reply_to_domain and s.reply_to_domain != s.from_domain:
        s.findings.append(f"Reply-To domain ({s.reply_to_domain}) differs from From domain: "
                          "common phishing trait.")
    if spf == "pass" and dkim != "pass" and dmarc != "pass":
        s.findings.append("SPF passed but DMARC did not: SPF domain is likely not aligned.")

    if dmarc == "pass":
        s.verdict = "authenticated"
    elif dmarc == "fail" or "fail" in (spf, dkim):
        s.verdict = "suspicious"
    elif spf == dkim == dmarc == "none":
        s.verdict = "unauthenticated"
    else:
        s.verdict = "inconclusive"
    return s
