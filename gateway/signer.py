"""DKIM signing and test-message creation."""
from __future__ import annotations

from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from pathlib import Path

import dkim

# Headers covered by the signature. Signing From is mandatory per RFC 6376.
SIGNED_HEADERS = [b"from", b"to", b"subject", b"date", b"message-id", b"mime-version"]


def build_test_message(sender: str, recipient: str, subject: str = "DKIM test message",
                       body: str = "This is a signed test email.\n") -> bytes:
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = sender, recipient, subject
    msg["Date"] = formatdate(localtime=False)
    msg["Message-ID"] = make_msgid(domain=sender.split("@")[-1].strip("> "))
    msg.set_content(body)
    return msg.as_bytes()


def sign_message(raw: bytes, domain: str, selector: str, private_key: str | Path) -> bytes:
    """Return the message with a DKIM-Signature header prepended."""
    key = Path(private_key).read_bytes()
    signature = dkim.sign(raw, selector.encode(), domain.encode(), key,
                          include_headers=SIGNED_HEADERS, canonicalize=(b"relaxed", b"relaxed"))
    return signature + raw
