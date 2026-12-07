"""Builders for SPF / DKIM / DMARC DNS records and zone output."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

DMARC_POLICIES = ("none", "quarantine", "reject")


def build_spf(ips: list[str], use_mx: bool = True, includes: list[str] | None = None,
              enforce: bool = False) -> str:
    """SPF record. '~all' (softfail) while testing, '-all' (fail) when enforcing."""
    terms = ["v=spf1"]
    for ip in ips:
        terms.append(("ip6:" if ":" in ip else "ip4:") + ip)
    if use_mx:
        terms.append("mx")
    terms += [f"include:{d}" for d in includes or []]
    terms.append("-all" if enforce else "~all")
    return " ".join(terms)


def build_dmarc(policy: str = "none", rua: str | None = None, ruf: str | None = None,
                adkim: str = "r", aspf: str = "r", pct: int = 100,
                subdomain_policy: str | None = None) -> str:
    if policy not in DMARC_POLICIES:
        raise ValueError(f"policy must be one of {DMARC_POLICIES}")
    if not 0 <= pct <= 100:
        raise ValueError("pct must be 0-100")
    parts = ["v=DMARC1", f"p={policy}"]
    if subdomain_policy:
        parts.append(f"sp={subdomain_policy}")
    if rua:
        parts.append(f"rua=mailto:{rua}")
    if ruf:
        parts.append(f"ruf=mailto:{ruf}")
    parts += [f"adkim={adkim}", f"aspf={aspf}", f"pct={pct}"]
    return "; ".join(parts)


def _bind_txt(value: str) -> str:
    """Split into <=255-byte quoted chunks as required by DNS TXT strings."""
    chunks = [value[i:i + 255] for i in range(0, len(value), 255)]
    return " ".join(f'"{c}"' for c in chunks)


@dataclass
class Zone:
    domain: str
    ip: str
    mail_host: str = ""
    txt: dict[str, list[str]] = field(default_factory=dict)

    def __post_init__(self):
        self.mail_host = self.mail_host or f"mail.{self.domain}"

    def add_txt(self, name: str, value: str) -> None:
        self.txt.setdefault(name, []).append(value)

    def to_json_dict(self) -> dict:
        zone: dict[str, dict[str, list[str]]] = {
            self.domain: {"MX": [self.mail_host], "TXT": []},
            self.mail_host: {"A": [self.ip]},
        }
        for name, values in self.txt.items():
            zone.setdefault(name, {}).setdefault("TXT", []).extend(values)
        return zone

    def to_bind(self) -> str:
        lines = [f"$ORIGIN {self.domain}.", "$TTL 3600",
                 f"@ IN MX 10 {self.mail_host}.", f"{self.mail_host}. IN A {self.ip}"]
        for name, values in self.txt.items():
            label = "@" if name == self.domain else name.removesuffix("." + self.domain)
            lines += [f"{label} IN TXT {_bind_txt(v)}" for v in values]
        return "\n".join(lines) + "\n"

    def write(self, out_dir: str | Path) -> tuple[Path, Path]:
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        json_path, bind_path = out / "zone.json", out / "zone.bind"
        json_path.write_text(json.dumps(self.to_json_dict(), indent=2))
        bind_path.write_text(self.to_bind())
        return json_path, bind_path
