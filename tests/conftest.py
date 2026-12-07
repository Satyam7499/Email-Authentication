import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gateway.dns_resolver import ZoneResolver
from gateway.keys import dkim_public_value, generate_keypair
from gateway.records import Zone, build_dmarc, build_spf

DOMAIN, IP = "example.test", "198.51.100.10"


@pytest.fixture
def lab(tmp_path):
    """A signed-ready lab: keys + zone for example.test, DMARC configurable."""
    priv, pub = generate_keypair(tmp_path, "default", 1024)

    def make(policy="none"):
        zone = Zone(DOMAIN, IP)
        zone.add_txt(DOMAIN, build_spf([IP], enforce=True))
        zone.add_txt(f"default._domainkey.{DOMAIN}", dkim_public_value(pub))
        zone.add_txt(f"_dmarc.{DOMAIN}", build_dmarc(policy))
        return ZoneResolver(zone.to_json_dict())

    return make, priv
