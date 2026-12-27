"""Chapter 5. What does the call say, and does its certificate permit that?

A signed call is a PASSporT (RFC 8225): a signed message that says who calls whom, when, and what to show. Its payload:

    {"orig": {"tn": "442079460101"}, "dest": {"tn": ["447700900123"]}, "iat": 1803895200, "rcd": {"nam": "Example Trading"}}

`rcd` is what to show (RFC 9795): the name in `nam` and, if there is a logo, its address in `icn`. With a logo comes `rcdi`,
the digests of both, so that nobody can put another picture at that address.

A good signature shows only that somebody with the AP's key wrote this. `read_signed_call` also asks whether that key may
say it, by the certificate from chapter 4:

1. the certificate's key signed it, and it is a call of this kind;
2. it was signed in the last minute;
3. the calling number is one that the certificate lists;
4. the name is one that the certificate lists, character by character;
5. so are the digests, and they belong to that name and logo.

Most software for signed calls stops after the first two. The limits in the certificate are in an extension that such
software may pass over, so you have to apply them yourself.
"""
import base64
import hashlib
import json
from dataclasses import dataclass
from datetime import datetime

from ovc_verify import Refused
from ovc_verify.signed_message import digest, read_unchecked, verify

LONGEST_AGE, CLOCK_AHEAD = 60, 5  # seconds. A call that is older may be a recording


@dataclass(frozen=True)
class Logo:
    address: str
    digest: str  # sha256- and the digest in base64, as `rcdi` has it

    def check(self, image):
        """Refuses the bytes found at the address if they are not the logo that was signed for. Then show the name alone."""
        if _digest(image) != self.digest:
            raise Refused("the image is not the logo that was signed for")

    def digest_in_base64url(self):
        """The digest as approvals and vets have it. They use base64url and calls use base64, which differ in two characters."""
        return "sha256-" + self.digest.removeprefix("sha256-").replace("+", "-").replace("/", "_")


@dataclass(frozen=True)
class SignedCall:
    """A call that passed every check here. Make one with `read_signed_call`."""
    calling: str
    called: str
    name: str
    logo: Logo | None
    signed_at: int  # in seconds since 1970, as `iat` has it
    digest: str  # of the whole PASSporT. The call is known by it elsewhere
    signed_text: str  # the PASSporT without its signature. See `call_announcement` for its use


def read_signed_call(passport, certificate, now):
    """The call in this PASSporT. Raises Refused if this `CallCertificate` does not permit all of it."""
    header, _ = read_unchecked(passport)  # step 1
    if (header.get("typ"), header.get("ppt")) != ("passport", "rcd"):
        raise Refused("it is not a signed call with a name")
    payload = verify(passport, certificate.key)
    calling, called, signed_at, shown = _claims(payload)

    check_recent(signed_at, now)  # step 2

    if calling not in certificate.numbers:  # step 3
        raise Refused("the calling number is not in the call certificate")

    if one_form(shown) not in certificate.names:  # step 4
        raise Refused("the name is not one that the call certificate permits")

    digests = payload.get("rcdi")  # step 5
    if digests is not None or certificate.digests:
        _check_digests(digests, shown, certificate)

    logo = Logo(shown["icn"], digests["/icn"]) if "icn" in shown else None
    return SignedCall(calling, called, shown["nam"], logo, signed_at, digest(passport), passport.rpartition(".")[0])


def _claims(payload):
    """Who calls whom, when, and what to show. A PASSporT has numbers without the plus sign."""
    try:
        calling, [called] = payload["orig"]["tn"], payload["dest"]["tn"]
        signed_at, shown = payload["iat"], payload["rcd"]
    except (KeyError, TypeError, ValueError):
        raise Refused("the signed call lacks a claim, or has it in another form") from None
    if not (isinstance(calling, str) and isinstance(called, str) and type(signed_at) is int and isinstance(shown, dict)):
        raise Refused("the signed call lacks a claim, or has it in another form")
    return f"+{calling}", f"+{called}", signed_at, shown


def check_recent(signed_at, now: datetime):
    """Refuses what was not signed in the last minute."""
    if not -CLOCK_AHEAD <= now.timestamp() - signed_at <= LONGEST_AGE:
        raise Refused("it was not signed in the last minute")


def one_form(value):
    """JSON written in the one form that signer and certificate both use, so that the two can be compared as text: members in
    order, no spaces (RFC 8225, section 9), and letters such as é as they are."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def digest_of_name(name):
    """A name's digest in `rcdi`. It is over the name as JSON, so the quotation marks count (RFC 9795, section 6)."""
    return _digest(json.dumps(name, ensure_ascii=False).encode())


def _digest(raw):
    return "sha256-" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")


def _check_digests(digests, shown, certificate):
    if one_form(digests) not in certificate.digests:
        raise Refused("the digests of the name and logo are not ones that the call certificate permits")
    # The certificate lists names and digests side by side and does not pair them. Without this check, one permitted name
    # could be signed with the logo of another.
    if not isinstance(digests, dict) or digests.get("/nam") != digest_of_name(shown["nam"]) or ("/icn" in digests) != ("icn" in shown):
        raise Refused("the digests do not belong to the name and logo of the call")
