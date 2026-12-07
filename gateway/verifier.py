"""Run SPF + DKIM + DMARC on a raw message and build Authentication-Results."""
from __future__ import annotations

from dataclasses import dataclass, field
from email.utils import parseaddr

import dkim
from dkim.util import parse_tag_value

from .dmarc import DmarcResult, evaluate_dmarc
from .dns_resolver import DnsError, Resolver
from .spf import SpfResult, check_spf


@dataclass
class DkimSignatureResult:
    result: str      # pass | fail | none
    domain: str
    selector: str
    reason: str = ""


@dataclass
class VerificationReport:
    mail_from: str
    from_domain: str
    spf: SpfResult
    spf_domain: str
    dkim: list[DkimSignatureResult] = field(default_factory=list)
    dmarc: DmarcResult = field(default_factory=lambda: DmarcResult("none"))

    def authentication_results(self, hostname: str = "gateway.local") -> str:
        dkim_parts = [f"dkim={d.result} header.d={d.domain} header.s={d.selector}"
                      for d in self.dkim] or ["dkim=none"]
        dmarc = (f"dmarc={self.dmarc.result} (p={self.dmarc.policy.upper()} "
                 f"dis={self.dmarc.disposition.upper()}) header.from={self.from_domain}")
        return "; ".join([f"Authentication-Results: {hostname}",
                          f"spf={self.spf.result} smtp.mailfrom={self.mail_from or 'null'}",
                          *dkim_parts, dmarc])


def _dkim_dns(resolver: Resolver):
    """Adapter: dkimpy expects dnsfunc(name, timeout) -> TXT bytes or None."""
    def lookup(name, timeout=5):
        text = name.decode() if isinstance(name, bytes) else name
        try:
            records = resolver.txt(text.rstrip("."))
        except DnsError:
            return None
        return records[0].encode() if records else None
    return lookup


def verify_dkim(raw: bytes, resolver: Resolver) -> list[DkimSignatureResult]:
    headers, _ = dkim.rfc822_parse(raw)
    signatures = [v for k, v in headers if k.lower() == b"dkim-signature"]
    results = []
    for idx, value in enumerate(signatures):
        tags = parse_tag_value(value)
        domain = tags.get(b"d", b"").decode()
        selector = tags.get(b"s", b"").decode()
        try:
            ok = dkim.DKIM(raw).verify(idx=idx, dnsfunc=_dkim_dns(resolver))
            results.append(DkimSignatureResult("pass" if ok else "fail", domain, selector))
        except dkim.DKIMException as exc:
            results.append(DkimSignatureResult("fail", domain, selector, str(exc)))
    return results


def verify_message(raw: bytes, client_ip: str, mail_from: str, resolver: Resolver) -> VerificationReport:
    """mail_from is the SMTP envelope sender (the identity SPF authenticates)."""
    headers, _ = dkim.rfc822_parse(raw)
    from_header = next((v.decode(errors="replace") for k, v in headers if k.lower() == b"from"), "")
    from_domain = parseaddr(from_header)[1].rpartition("@")[2].lower()
    spf_domain = mail_from.rpartition("@")[2].lower() or from_domain

    spf = check_spf(client_ip, spf_domain, resolver)
    dkim_results = verify_dkim(raw, resolver)
    dmarc = evaluate_dmarc(from_domain, spf.result, spf_domain,
                           [(d.result, d.domain) for d in dkim_results], resolver)
    return VerificationReport(mail_from, from_domain, spf, spf_domain, dkim_results, dmarc)
