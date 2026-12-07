import pytest

from gateway.dmarc import is_aligned, organizational_domain
from gateway.dns_resolver import ZoneResolver
from gateway.header_analyzer import analyze_header
from gateway.records import build_dmarc, build_spf
from gateway.signer import build_test_message, sign_message
from gateway.spf import check_spf
from gateway.verifier import verify_message

from conftest import DOMAIN, IP


# ---- SPF -----------------------------------------------------------------
def test_spf_pass_and_fail(lab):
    make, _ = lab
    r = make()
    assert check_spf(IP, DOMAIN, r).result == "pass"
    assert check_spf("203.0.113.5", DOMAIN, r).result == "fail"


def test_spf_none_without_record():
    assert check_spf("1.2.3.4", "nodomain.test", ZoneResolver({})).result == "none"


def test_spf_include_and_softfail():
    r = ZoneResolver({
        "a.test": {"TXT": ["v=spf1 include:b.test ~all"]},
        "b.test": {"TXT": ["v=spf1 ip4:10.0.0.0/24 -all"]},
    })
    assert check_spf("10.0.0.7", "a.test", r).result == "pass"
    assert check_spf("10.9.0.7", "a.test", r).result == "softfail"


def test_spf_lookup_limit_is_permerror():
    zone = {f"d{i}.test": {"TXT": [f"v=spf1 include:d{i+1}.test -all"]} for i in range(12)}
    assert check_spf("1.1.1.1", "d0.test", ZoneResolver(zone)).result == "permerror"


# ---- DKIM + DMARC end to end --------------------------------------------
def _signed(lab, sender=f"alice@{DOMAIN}"):
    _, priv = lab
    return sign_message(build_test_message(sender, "bob@example.net"), DOMAIN, "default", priv)


def test_legit_message_passes_all(lab):
    make, _ = lab
    report = verify_message(_signed(lab), IP, f"alice@{DOMAIN}", make("reject"))
    assert report.spf.result == "pass"
    assert report.dkim[0].result == "pass"
    assert report.dmarc.result == "pass"


def test_tampered_body_breaks_dkim(lab):
    make, _ = lab
    tampered = _signed(lab).replace(b"signed test email", b"send me money")
    report = verify_message(tampered, "203.0.113.5", "x@evil.test", make("reject"))
    assert report.dkim[0].result == "fail"
    assert report.dmarc.result == "fail"
    assert report.dmarc.disposition == "reject"


def test_spoof_unsigned_from_bad_ip_fails_dmarc(lab):
    make, _ = lab
    raw = build_test_message(f"ceo@{DOMAIN}", "bob@example.net")
    report = verify_message(raw, "203.0.113.5", f"ceo@{DOMAIN}", make("quarantine"))
    assert (report.spf.result, report.dmarc.result) == ("fail", "fail")
    assert report.dmarc.disposition == "quarantine"


def test_monitoring_mode_reports_but_does_not_act(lab):
    make, _ = lab
    raw = build_test_message(f"ceo@{DOMAIN}", "bob@example.net")
    report = verify_message(raw, "203.0.113.5", f"ceo@{DOMAIN}", make("none"))
    assert report.dmarc.result == "fail" and report.dmarc.disposition == "none"


def test_spf_pass_but_unaligned_fails_dmarc(lab):
    make, _ = lab
    zone = make()._zone
    zone["evil.test"] = {"TXT": ["v=spf1 ip4:203.0.113.5 -all"]}
    raw = build_test_message(f"ceo@{DOMAIN}", "bob@example.net")
    report = verify_message(raw, "203.0.113.5", "bounce@evil.test", ZoneResolver(zone))
    assert report.spf.result == "pass" and report.dmarc.result == "fail"
    assert not report.dmarc.spf_aligned


# ---- alignment, records ---------------------------------------------------
def test_alignment_modes():
    assert is_aligned("mail.example.com", "example.com", "r")
    assert not is_aligned("mail.example.com", "example.com", "s")
    assert organizational_domain("a.b.example.co.uk") == "example.co.uk"


def test_record_builders():
    assert build_spf(["1.2.3.4"], use_mx=False) == "v=spf1 ip4:1.2.3.4 ~all"
    assert "p=quarantine" in build_dmarc("quarantine", rua="r@example.test")
    with pytest.raises(ValueError):
        build_dmarc("block")


# ---- header analyzer ------------------------------------------------------
def test_analyzer_flags_spoof():
    text = open("samples/spoofed_header.txt").read()
    s = analyze_header(text)
    assert s.verdict == "suspicious"
    assert s.result_of("spf") == "pass" and s.result_of("dmarc") == "fail"
    assert any("Return-Path" in f for f in s.findings)
    assert any("Reply-To" in f for f in s.findings)


def test_analyzer_handles_garbage():
    assert analyze_header("not a header").verdict == "unauthenticated"
