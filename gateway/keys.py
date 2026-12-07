"""DKIM key management: generate an RSA key pair and format the DNS value."""
from __future__ import annotations

import base64
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def generate_keypair(out_dir: str | Path, selector: str, bits: int = 2048) -> tuple[Path, Path]:
    """Create <selector>.private.pem (0600) and <selector>.public.pem."""
    if bits < 1024:
        raise ValueError("RSA keys under 1024 bits are rejected by receivers")
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)

    priv_path = out / f"{selector}.private.pem"
    pub_path = out / f"{selector}.public.pem"
    priv_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption()))
    os.chmod(priv_path, 0o600)  # private key must never be world-readable
    pub_path.write_bytes(key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo))
    return priv_path, pub_path


def dkim_public_value(public_pem: str | Path) -> str:
    """Return the DKIM TXT value (v=DKIM1; k=rsa; p=...) for a public key file."""
    key = serialization.load_pem_public_key(Path(public_pem).read_bytes())
    der = key.public_bytes(serialization.Encoding.DER,
                           serialization.PublicFormat.SubjectPublicKeyInfo)
    return f"v=DKIM1; k=rsa; p={base64.b64encode(der).decode()}"
