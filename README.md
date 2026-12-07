# Secure Email Authentication Gateway (SPF, DKIM, DMARC)

A toolkit that builds the DNS records, signs mail, verifies SPF/DKIM/DMARC with
alignment, and analyzes raw email headers (CLI and web UI).
It runs fully offline against a local lab zone, and can switch to real DNS.

## Structure
| Path | Purpose |
|---|---|
| `gateway/keys.py` | RSA key pair generation (private key chmod 600), DKIM TXT value |
| `gateway/records.py` | SPF / DMARC builders, BIND zone + JSON zone output |
| `gateway/signer.py` | Test-email creation and DKIM signing |
| `gateway/spf.py` | RFC 7208 evaluator (ip4, ip6, a, mx, include, redirect, all, 10-lookup limit) |
| `gateway/dmarc.py` | Policy discovery, strict/relaxed alignment, disposition |
| `gateway/verifier.py` | Runs all three checks, builds `Authentication-Results` |
| `gateway/header_analyzer.py` | Parses a raw header into a summary + findings |
| `gateway/dns_resolver.py` | `ZoneResolver` (offline lab) and `LiveResolver` (real DNS) |
| `webapp/` | Flask web tool |
| `tests/` | 13 pytest tests |

## Setup
```bash
pip install -r requirements.txt
```

## Quick demo (everything, offline)
```bash
./demo.sh
pytest -q
```

## Step by step
```bash
# 1. DKIM key pair
python -m gateway genkey --selector default

# 2. Records, phase 1: monitoring (p=none, SPF ~all)
python -m gateway records --domain example.test --ip 198.51.100.10 --policy none
#    -> dns/zone.bind (publish at your DNS host) and dns/zone.json (lab)

# 3. Sign a test email
python -m gateway sign --domain example.test --out signed.eml

# 4. Verify (lab zone) - exit code 0 only if DMARC passes
python -m gateway verify signed.eml --ip 198.51.100.10 \
    --mail-from alice@example.test --zone dns/zone.json
#    omit --zone to verify against real DNS

# 5. Phase 2: enforce after reviewing DMARC aggregate (rua) reports
python -m gateway records --domain example.test --ip 198.51.100.10 \
    --policy quarantine --pct 25 --enforce-spf     # ramp up pct, then --policy reject

# 6. Analyze a header
python -m gateway analyze samples/spoofed_header.txt [--json]
```

## Web tool
```bash
python webapp/app.py        # http://127.0.0.1:5000
```
Paste a raw header and get verdict, SPF/DKIM/DMARC table, DKIM signature tags and
findings. JSON API: `POST /api/analyze` with `{"header": "..."}`.

## Rollout plan (monitoring to enforcement)
1. Publish SPF (`~all`), DKIM and `DMARC p=none; rua=...`.
2. Collect aggregate reports for 2-4 weeks; confirm every legitimate sender
   passes with **aligned** SPF or DKIM.
3. Move to `p=quarantine; pct=25`, raise pct gradually, then `p=reject`; change SPF to `-all`.

## How the layers interact
* **SPF** authorizes the sending IP for the envelope domain (Return-Path).
* **DKIM** proves the message body/headers were signed by the domain's key and not altered.
* **DMARC** requires SPF *or* DKIM to pass **and align** with the visible From domain,
  and tells receivers what to do on failure. SPF alone can pass for a spoofed From
  (attacker uses their own Return-Path), which is exactly what alignment catches.

## Design notes and limits
* Organizational domain uses a small suffix list; production should use the Public Suffix List.
* The header analyzer interprets results recorded by the receiving server; it does not re-query DNS.
  Use `verify` for live checks.
* Never commit `keys/*.private.pem`.
