"""Chapter 1. Is this message the one that this key signed?

Every signed message is a JSON Web Signature in compact form (RFC 7515): three parts with dots between them.

    header.payload.signature

Each part is in base64url. The header and the payload are JSON. The signature covers the first two parts exactly as they
were sent, so they are checked as text and never written out again first.

There is one algorithm, ES256: ECDSA on the P-256 curve with SHA-256.
"""
import base64
import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from ovc_verify import Refused


def read_unchecked(message):
    """The header and payload of a message, before anybody has checked who signed it.

    Use this only to find out which key to check with. Until `verify` has passed, a stranger may have written all of it.
    """
    try:
        header, payload, _ = message.split(".")
        header, payload = json.loads(from_base64url(header)), json.loads(from_base64url(payload))
    except (ValueError, RecursionError):  # the second is for JSON nested so deeply that Python gives up
        raise Refused("it is not a signed message") from None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise Refused("it is not a signed message")
    return header, payload


def verify(message, key):
    """The payload of a message, if this public key signed it."""
    header, payload = read_unchecked(message)

    # The algorithm is fixed here and not taken from the message. A sender who could choose it could choose "none".
    if header.get("alg") != "ES256":
        raise Refused("it is not signed with ES256")
    # "crit" lists rules that the reader has to understand. We know of none, so we cannot follow them (RFC 7515, 4.1.11).
    if "crit" in header:
        raise Refused("its header has a rule that is not known here")

    signed, _, signature = message.rpartition(".")
    try:
        key.verify(_to_der(signature), signed.encode(), ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise Refused("its signature is wrong") from None
    return payload


def _to_der(signature):
    """An ECDSA signature is two numbers, r and s. JWS puts them side by side in 32 bytes each. The `cryptography` package
    wants them in DER, as X.509 has them."""
    try:
        raw = from_base64url(signature)
    except ValueError:
        raise Refused("its signature cannot be read") from None
    if len(raw) != 64:
        raise Refused("its signature cannot be read")
    return encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))


def public_key(jwk):
    """The key in a JSON Web Key (RFC 7517). Raises ValueError if its point is not on the P-256 curve."""
    x, y = (int.from_bytes(from_base64url(jwk[name]), "big") for name in ("x", "y"))
    return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()


def from_base64url(text):
    """The bytes that this text stands for. Raises ValueError unless it is the one correct way to write them.

    Python's decoder passes over characters that do not belong. Two different texts could then mean the same bytes.
    """
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if to_base64url(raw) != text:
        raise ValueError("not base64url without padding")
    return raw


def to_base64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def digest(message):
    """What a message is known by elsewhere: the SHA-256 of its text, in base64url."""
    return to_base64url(hashlib.sha256(message.encode()).digest())
