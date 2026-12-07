"""Command-line interface.  Usage: python -m gateway <command> --help"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .dns_resolver import LiveResolver, ZoneResolver
from .header_analyzer import analyze_header
from .keys import dkim_public_value, generate_keypair
from .records import DMARC_POLICIES, Zone, build_dmarc, build_spf
from .signer import build_test_message, sign_message
from .verifier import verify_message


def _resolver(args):
    return ZoneResolver.from_file(args.zone) if args.zone else LiveResolver()


def cmd_genkey(args):
    priv, pub = generate_keypair(args.out, args.selector, args.bits)
    print(f"private key : {priv}  (keep secret)\npublic key  : {pub}")
    print(f"\nDNS TXT at {args.selector}._domainkey:\n{dkim_public_value(pub)}")


def cmd_records(args):
    zone = Zone(args.domain, args.ip)
    zone.add_txt(args.domain, build_spf([args.ip], enforce=args.enforce_spf))
    zone.add_txt(f"{args.selector}._domainkey.{args.domain}",
                 dkim_public_value(Path(args.keys) / f"{args.selector}.public.pem"))
    zone.add_txt(f"_dmarc.{args.domain}",
                 build_dmarc(args.policy, rua=args.rua or f"dmarc@{args.domain}", pct=args.pct))
    json_path, bind_path = zone.write(args.out)
    print(zone.to_bind())
    print(f"written: {json_path}, {bind_path}")


def cmd_sign(args):
    raw = (Path(args.infile).read_bytes() if args.infile else
           build_test_message(args.sender, args.to))
    signed = sign_message(raw, args.domain, args.selector,
                          Path(args.keys) / f"{args.selector}.private.pem")
    Path(args.outfile).write_bytes(signed)
    print(f"signed message written to {args.outfile}")


def cmd_verify(args):
    raw = Path(args.message).read_bytes()
    report = verify_message(raw, args.ip, args.mail_from, _resolver(args))
    print(f"SPF   : {report.spf.result:<9} ({report.spf.reason})")
    for sig in report.dkim or []:
        print(f"DKIM  : {sig.result:<9} d={sig.domain} s={sig.selector} {sig.reason}")
    if not report.dkim:
        print("DKIM  : none      (no signature)")
    d = report.dmarc
    print(f"DMARC : {d.result:<9} policy={d.policy} disposition={d.disposition} "
          f"(spf_aligned={d.spf_aligned}, dkim_aligned={d.dkim_aligned})")
    print("\n" + report.authentication_results())
    return 0 if d.result == "pass" else 1


def cmd_analyze(args):
    text = Path(args.header).read_text(errors="replace") if args.header != "-" else sys.stdin.read()
    summary = analyze_header(text)
    if args.json:
        print(json.dumps(summary.to_dict(), indent=2))
        return 0
    print(f"From        : {summary.from_address}\nReturn-Path : {summary.return_path_domain or '-'}")
    for r in summary.results:
        props = " ".join(f"{k}={v}" for k, v in r.properties.items())
        print(f"{r.method.upper():<6}: {r.result:<9} {props}")
    for finding in summary.findings:
        print(f"  ! {finding}")
    print(f"\nVerdict: {summary.verdict.upper()}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="gateway", description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("genkey", help="generate a DKIM RSA key pair")
    s.add_argument("--selector", default="default")
    s.add_argument("--out", default="keys")
    s.add_argument("--bits", type=int, default=2048)
    s.set_defaults(func=cmd_genkey)

    s = sub.add_parser("records", help="build SPF/DKIM/DMARC records and zone files")
    s.add_argument("--domain", required=True)
    s.add_argument("--ip", required=True, help="authorized sending IP")
    s.add_argument("--selector", default="default")
    s.add_argument("--keys", default="keys")
    s.add_argument("--policy", choices=DMARC_POLICIES, default="none",
                   help="none = monitoring, quarantine/reject = enforcement")
    s.add_argument("--pct", type=int, default=100)
    s.add_argument("--rua", help="aggregate report mailbox")
    s.add_argument("--enforce-spf", action="store_true", help="use -all instead of ~all")
    s.add_argument("--out", default="dns")
    s.set_defaults(func=cmd_records)

    s = sub.add_parser("sign", help="DKIM-sign a message (or a generated test email)")
    s.add_argument("--domain", required=True)
    s.add_argument("--selector", default="default")
    s.add_argument("--keys", default="keys")
    s.add_argument("--sender", help="From address for generated test email")
    s.add_argument("--to", default="user@example.net")
    s.add_argument("--in", dest="infile", help="existing .eml to sign")
    s.add_argument("--out", dest="outfile", default="signed.eml")
    s.set_defaults(func=cmd_sign)

    s = sub.add_parser("verify", help="run SPF + DKIM + DMARC on a message")
    s.add_argument("message")
    s.add_argument("--ip", required=True, help="IP of the connecting client")
    s.add_argument("--mail-from", required=True, help="SMTP envelope sender")
    s.add_argument("--zone", help="local zone.json (omit to use real DNS)")
    s.set_defaults(func=cmd_verify)

    s = sub.add_parser("analyze", help="summarize authentication results in a raw header")
    s.add_argument("header", help="file with the raw header, or - for stdin")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_analyze)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "sign" and not args.infile and not args.sender:
        args.sender = f"alice@{args.domain}"
    return args.func(args) or 0


if __name__ == "__main__":
    sys.exit(main())
