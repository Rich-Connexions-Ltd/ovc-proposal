"""Makes what the tests check: roots, certificates, lists of revoked certificates and signed lists, right or wrong.

It shares no code with `ovc_verify`. If it did, one mistake could be made in both and no test would see it.
"""
import base64
import json
import pathlib
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import NameOID

# The one place that says where the definitions and examples are. They will move in beside this folder.
DEFINITIONS = pathlib.Path(__file__).parents[1]

CALLS, REGISTRY = "2.25.152158540317708001564378864431250567115", "2.25.201436485424896949670326683727079546747"
NOW = datetime(2027, 3, 1, 10, tzinfo=timezone.utc)
DAY = timedelta(days=1)


def new_key():
    return ec.generate_private_key(ec.SECP256R1())


def base64url(raw):
    return base64.urlsafe_b64encode(raw).decode().replace("=", "")


def sign(payload, key, header):
    text = ".".join(base64url(json.dumps(part).encode()) for part in (header, payload))
    r, s = decode_dss_signature(key.sign(text.encode(), ec.ECDSA(hashes.SHA256())))
    return f"{text}.{base64url(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


def name(text):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])


def certificate(subject, key, issuer, issuer_key, purpose=None, authority=False, start=NOW - DAY, end=NOW + 80 * DAY):
    made = (x509.CertificateBuilder().subject_name(name(subject)).issuer_name(name(issuer)).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(start).not_valid_after(end)
            .add_extension(x509.BasicConstraints(ca=authority, path_length=None), critical=True))
    if purpose:
        made = made.add_extension(x509.CertificatePolicies([x509.PolicyInformation(x509.ObjectIdentifier(purpose), None)]), critical=False)
    return made.sign(issuer_key, hashes.SHA256())


def revocation_list(issuer, key, revoked=(), start=NOW - DAY, end=NOW + 30 * DAY, rule=None):
    made = x509.CertificateRevocationListBuilder().issuer_name(name(issuer)).last_update(start).next_update(end)
    for each in revoked:
        made = made.add_revoked_certificate(
            x509.RevokedCertificateBuilder().serial_number(each.serial_number).revocation_date(start).build())
    if rule:
        made = made.add_extension(rule, critical=True)
    return made.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


class Signer:
    """A root, and somebody whom it certified for signing the trust registry."""

    def __init__(self):
        self.root_key, self.key = new_key(), new_key()
        self.root = certificate("Example Root", self.root_key, "Example Root", self.root_key, authority=True, end=NOW + 3650 * DAY)
        self.certificate = self.certify()

    def certify(self, key=None, purpose=REGISTRY, **change):
        return certificate("Example Registry Signer", key or self.key, "Example Root", self.root_key, purpose, **change)

    def sign_list(self, parties, certificate=None, key=None, header=None, issued=NOW - timedelta(hours=1), expires=NOW + 30 * DAY, **more):
        der = (certificate or self.certificate).public_bytes(serialization.Encoding.DER)
        return sign({"iat": int(issued.timestamp()), "exp": int(expires.timestamp()), "parties": parties, **more}, key or self.key,
                    {"alg": "ES256", "typ": "ovc-trust-registry-v0.21+jwt", "x5c": [base64.b64encode(der).decode()], **(header or {})})
