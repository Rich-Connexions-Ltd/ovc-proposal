"""The fixed example in signed-example/. Any other program that checks a trust registry can be tried on the same files."""
import pathlib

import pytest
from cryptography import x509

from ovc_verify import Refused
from ovc_verify.certificates import Root, read_revocation_list
from ovc_verify.definitions import Definition
from ovc_verify.trust_registry import read_trust_registry
from signing_kit import DEFINITIONS, NOW

HERE = pathlib.Path(__file__).parent / "signed-example"


def read(name):
    root = x509.load_pem_x509_certificate((HERE / "root.crt").read_bytes())
    revoked = read_revocation_list((HERE / "root.crl").read_bytes(), root, NOW)
    return read_trust_registry((HERE / name).read_text(), [Root(root, revoked)], NOW, Definition(DEFINITIONS / "api/trust-registry.yaml"))


def test_the_good_list_is_accepted():
    registry = read("trust-registry.jws")
    assert sorted(registry.parties) == ["https://numbers.example", "https://platform.example", "https://vceo.example", "https://vetter.example"]
    assert registry.is_accredited("https://vceo.example", "vce-o", "GB", NOW.date())


def test_the_changed_list_is_refused():
    with pytest.raises(Refused, match="signature is wrong"):
        read("trust-registry-changed.jws")
