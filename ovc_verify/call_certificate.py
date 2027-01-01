"""Chapter 4. Which numbers and names may this key sign calls for?

The VCE-O signs each call with a key that it holds for the AP, the company that is calling. A Call-Signing CA certified
that key, after it had looked up which vets the AP has. So the certificate is where the vetting reaches the call: it lists
the numbers that may be called from and the names that may be shown, and nothing else may be signed with it. It lasts a day
at most.

The certificate comes with every call, together with that of its issuer. `read_call_certificate` checks them in five steps:

1. the issuer is a Call-Signing CA on the trust registry;
2. the issuer signed the certificate, and both are in date;
3. a root that you hold certified the issuer for signing calls, and the certificate is for signing calls too;
4. the certificate has the three extensions of a call certificate, in the form defined for them;
5. it names the VCE-O that sent it to you.

Steps 1 and 3 are different questions. The root says that this authority exists. The trust registry says that it takes
part here. You need both.

A VCE-O may be its own Call-Signing CA. Then nobody but the VCE-O looked at the vets, and `needs_vets` is True: the certificate
shows no more than what the VCE-O says. You have to look at the vets yourself before you show the name (chapters 8 and 9).
"""
import base64
import hashlib
import json
from dataclasses import dataclass

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ObjectIdentifier

from ovc_verify import Refused, der
from ovc_verify.certificates import SIGNS_CALLS, check_certified, is_authority, is_for
from ovc_verify.signed_message import to_base64url

NUMBERS = ObjectIdentifier("1.3.6.1.5.5.7.1.26")  # TNAuthList (RFC 8226)
CLAIM_LIMITS = ObjectIdentifier("1.3.6.1.5.5.7.1.33")  # Enhanced JWT Claim Constraints (RFC 9118)
OLD_CLAIM_LIMITS = ObjectIdentifier("1.3.6.1.5.5.7.1.27")  # what RFC 9118 replaced. A certificate must not have it
# DRAFT: nobody has assigned an identifier for this extension yet, so this one is temporary. Pass yours in.
NAMES_VCE_O = "2.25.300851923440617528334150236907715183842"


@dataclass(frozen=True)
class CallCertificate:
    """A call certificate that passed every check. Make one with `read_call_certificate`."""
    ap_id: str  # the company, such as EUID:GBCH.01234567
    vce_o: str  # who holds the key and signs with it
    numbers: tuple  # such as +442079460101
    names: tuple  # each permitted `rcd` value, exactly as the certificate has it. See `signed_call`
    digests: tuple  # each permitted `rcdi` value. Empty if no name comes with a logo
    key: ec.EllipticCurvePublicKey
    certificate: x509.Certificate
    needs_vets: bool  # True if the VCE-O issued it itself

    def shown_names(self):
        """The permitted names by themselves, such as Example Trading."""
        return [json.loads(value)["nam"] for value in self.names]


def read_call_certificate(chain, sender, registry, roots, now, purpose=SIGNS_CALLS, names_vce_o=NAMES_VCE_O):
    """What this certificate permits. Raises Refused if it may not be relied on.

    chain     the certificate and its issuer's, each as base64 of its DER form
    sender    the VCE-O that sent it, known by its own certificate on the connection
    registry  the `TrustRegistry` that you hold
    """
    certificate, issuer = _read_chain(chain)
    provider = _call_signing_ca(issuer, registry)  # step 1

    _check_issued(certificate, issuer, now)  # step 2

    check_certified(issuer, purpose, roots, now)  # step 3
    if not is_for(certificate, purpose):
        raise Refused("the call certificate does not say that it is for signing calls")

    try:  # step 4
        ap_id, vce_o, numbers, names, digests = _read_contents(certificate, ObjectIdentifier(names_vce_o))
    except (ValueError, LookupError, TypeError, AttributeError, RecursionError, x509.DuplicateExtension, x509.ExtensionNotFound):
        raise Refused("the call certificate lacks something that it must have, or has it in another form") from None

    if vce_o != sender:  # step 5
        raise Refused("the call certificate names a different VCE-O")
    return CallCertificate(ap_id, vce_o, numbers, names, digests, certificate.public_key(), certificate, needs_vets=vce_o == provider)


def _read_chain(chain):
    try:
        certificate, issuer = (x509.load_der_x509_certificate(base64.b64decode(each, validate=True)) for each in chain)
        authorities = is_authority(certificate), is_authority(issuer)
        key = certificate.public_key()
    except Exception:  # the package has many errors for a malformed certificate, and each means the same here
        raise Refused("the call certificate and its issuer's cannot be read") from None
    if authorities != (False, True):
        raise Refused("the call certificate has to be that of a company, and its issuer's that of an authority")
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise Refused("the key in the call certificate is not on the P-256 curve")
    return certificate, issuer


def _call_signing_ca(issuer, registry):
    """Who signs with this certificate. The trust registry lists it by the SHA-256 of its DER form."""
    thumbprint = to_base64url(hashlib.sha256(issuer.public_bytes(serialization.Encoding.DER)).digest())
    for party in registry.parties.values():
        if "call-signing-ca" in party.roles and thumbprint in party.entry.get("issuingCertificates", ()):
            return party.id
    raise Refused("the issuer of the call certificate is not a Call-Signing CA on the trust registry")


def _check_issued(certificate, issuer, now):
    try:
        certificate.verify_directly_issued_by(issuer)
    except (InvalidSignature, ValueError, TypeError):
        raise Refused("the call certificate was not signed by its issuer") from None
    if not all(each.not_valid_before_utc <= now < each.not_valid_after_utc for each in (certificate, issuer)):
        raise Refused("the call certificate or its issuer's is outside its dates")


def _read_contents(certificate, names_vce_o):
    """What the certificate says. Raises one of several errors if a part is missing or is not as defined."""
    extensions = {extension.oid: extension for extension in certificate.extensions}
    if OLD_CLAIM_LIMITS in extensions:
        raise ValueError("a reader could follow the one and overlook the other")

    [company] = certificate.subject.get_attributes_for_oid(NameOID.ORGANIZATION_IDENTIFIER)

    # An extension that is critical has to be understood by every reader. This one is not, because others read these
    # certificates too.
    if extensions[names_vce_o].critical:
        raise ValueError("this extension must not be critical")
    vce_o = der.only(extensions[names_vce_o].value.value, der.UTF8_TEXT).decode()

    names, digests = _permitted(extensions[CLAIM_LIMITS].value.value)
    return company.value, vce_o, _numbers(extensions[NUMBERS].value.value), names, digests


def _numbers(raw):
    """RFC 8226 can also permit ranges of numbers and whole providers. A call certificate has single numbers only."""
    single = der.contents(der.only(raw, der.SEQUENCE), der.choice(2))
    return tuple("+" + der.only(each, der.ASCII_TEXT).decode("ascii") for each in single)


def _permitted(raw):
    """The values that a call may have for `rcd`, which holds the name, and `rcdi`, which holds the digests of a name and logo.

    The extension has two parts: the claims that a call must have, and the values permitted for each. The two have to name
    the same claims. If one were only in the second part, a call could leave it out and break no rule.
    """
    limits = dict(der.items(der.only(raw, der.SEQUENCE)))
    required = [each.decode("ascii") for each in der.contents(der.only(limits.pop(der.choice(0)), der.SEQUENCE), der.ASCII_TEXT)]
    permitted = {}
    for pair in der.contents(der.only(limits.pop(der.choice(1)), der.SEQUENCE), der.SEQUENCE):
        (tag, claim), (kind, values) = der.items(pair)
        if (tag, kind) != (der.ASCII_TEXT, der.SEQUENCE):
            raise ValueError("a claim and its values are not as defined")
        permitted[claim.decode("ascii")] = tuple(each.decode() for each in der.contents(values, der.UTF8_TEXT))
    if limits:
        raise ValueError("it has a limit that is not known here")

    shown = [json.loads(value) for value in permitted["rcd"]]
    if not all(isinstance(each["nam"], str) and isinstance(each.get("icn", ""), str) for each in shown):
        raise ValueError("a permitted name is not a text")
    claims = ["rcd", "rcdi"] if any("icn" in each for each in shown) else ["rcd"]
    if required != claims or sorted(permitted) != claims or not all(permitted.values()):
        raise ValueError("it has to limit the name, and the digests if there is a logo, and nothing else")
    return permitted["rcd"], permitted.get("rcdi", ())
