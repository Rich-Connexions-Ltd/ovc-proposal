"""Chapter 2. May this certificate be used for this purpose?

You start from one or more root certificates that somebody gave you directly. A root signs two kinds of certificate that
matter here: that of the authority which certifies calls, and that of whoever signs the trust registry.

Leading to a root is not enough. A root may also certify companies that have nothing to do with calls. So four things
have to hold, and `check_certified` checks them in this order:

1. a root that you hold signed the certificate directly;
2. the certificate says that it is for this purpose;
3. the certificate and the root are both in date;
4. the root has not revoked the certificate, by a list of revoked certificates that is itself in date.
"""
from dataclasses import dataclass
from datetime import datetime, timedelta

from cryptography import x509
from cryptography.exceptions import InvalidSignature

from ovc_verify import Refused

# What a certificate is for, as an identifier in its certificatePolicies extension (RFC 5280, 4.2.1.4).
# DRAFT: both are temporary. Whoever runs the root for a live service will assign others, so pass yours in.
SIGNS_CALLS = "2.25.152158540317708001564378864431250567115"
SIGNS_TRUST_REGISTRY = "2.25.201436485424896949670326683727079546747"

CLOCK_DIFFERENCE = timedelta(minutes=5)  # how far another party's clock may be ahead of ours


@dataclass(frozen=True)
class RevocationList:
    """The certificates that a root has withdrawn (RFC 5280, section 5). Make one with `read_revocation_list`."""
    issued: datetime
    expires: datetime
    serial_numbers: frozenset

    def in_date(self, now):
        return self.issued - CLOCK_DIFFERENCE <= now < self.expires


@dataclass(frozen=True)
class Root:
    """A root that you trust, and what it has revoked. With no list, nothing under the root counts."""
    certificate: x509.Certificate
    revoked: RevocationList | None


def read_revocation_list(der, root_certificate, now, held=None):
    """The root's list of revoked certificates, from the bytes at its address. Refuses one that cannot be relied on.

    held: the list that you have. An older one is refused, because it may leave out what was revoked since.
    Take the address from your own settings. One named in the certificate being checked would be its holder's choice.
    """
    try:
        found = x509.load_der_x509_crl(der)
        signed_by_root = found.issuer == root_certificate.subject and found.is_signature_valid(root_certificate.public_key())
        rules = [extension.oid.dotted_string for extension in found.extensions if extension.critical]
    except (ValueError, TypeError, x509.DuplicateExtension):
        raise Refused("the list of revoked certificates cannot be read") from None
    if not signed_by_root:
        raise Refused("the root did not sign the list of revoked certificates")
    if rules:
        # Such a rule can say that the list covers only some certificates. A missing one then proves nothing.
        raise Refused("the list of revoked certificates has a rule that is not known here")
    if found.next_update_utc is None:
        raise Refused("the list of revoked certificates does not say when it ends")

    new = RevocationList(found.last_update_utc, found.next_update_utc, frozenset(entry.serial_number for entry in found))
    if not new.in_date(now):
        raise Refused("the list of revoked certificates is out of date")
    if held and new.issued < held.issued:
        raise Refused("the list of revoked certificates is older than the one held")
    return new


def check_certified(certificate, purpose, roots, now):
    """Refuses a certificate unless one of these roots certified it for this purpose, and it counts now."""
    signers = [root for root in roots if _signed_directly(certificate, root.certificate)]
    if not signers:
        raise Refused("no root that is trusted here signed the certificate directly")
    if not is_for(certificate, purpose):
        raise Refused("the certificate does not say that it is for this purpose")

    # Two roots can share a key while one replaces the other, so one good answer is enough.
    problems = [_problem_now(certificate, root, now) for root in signers]
    if all(problems):
        raise Refused(problems[0])


def _signed_directly(certificate, issuer):
    try:
        certificate.verify_directly_issued_by(issuer)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def is_for(certificate, purpose):
    """Whether the certificate names this purpose. The policy that means "any purpose" does not count."""
    try:
        policies = certificate.extensions.get_extension_for_class(x509.CertificatePolicies).value
    except (x509.ExtensionNotFound, x509.DuplicateExtension, ValueError):
        return False
    return any(policy.policy_identifier.dotted_string == purpose for policy in policies)


def _problem_now(certificate, root, now):
    """Why the certificate does not count under this root now, or None if it does."""
    for each, name in ((certificate, "the certificate"), (root.certificate, "its root")):
        if not each.not_valid_before_utc <= now < each.not_valid_after_utc:
            return f"{name} is outside its dates"
    if root.revoked is None or not root.revoked.in_date(now):
        return "no list in date says which certificates the root has revoked"
    if certificate.serial_number in root.revoked.serial_numbers:
        return "the root has revoked the certificate"
    return None


def is_authority(certificate):
    """Whether the certificate is one that may sign others."""
    try:
        return certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        return False
