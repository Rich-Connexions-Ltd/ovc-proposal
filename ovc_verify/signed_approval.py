"""Chapter 7. Did the AP approve the OSP that asked for the call?

An OSP places calls for many companies. Before it may do so for one, a person at that company approves it with a passkey.
That approval comes with every call, so you need not take the OSP's word or the VCE-O's. It has two signatures, one inside
the other:

    the account service signs   whose passkey this is, and which VCE-O the OSP chose
        the passkey signs       the terms: this OSP, these numbers and names, until this date

A passkey signs nothing but the answer to a challenge. So the challenge is made of the terms: it is their SHA-256 digest.
Change one letter of the terms, and the answer no longer fits.

`check_approval` takes it apart from the outside in:

1. an account service on the trust registry signed the whole;
2. it is for the VCE-O that sent the call;
3. the passkey answered a challenge made of exactly these terms;
4. the terms are this company's, are in force, and cover the number, name and logo of this call;
5. the VCE-O named the same approval and OSP in its statement, and that OSP is accredited where the number belongs.

It does not show that the approval still stands. The AP may have ended it since. You rely on the VCE-O for that, for as long
as the call certificate lasts.
"""
import hashlib
import json
import unicodedata
from datetime import datetime, timezone

import webauthn
from webauthn.helpers.exceptions import WebAuthnException

from ovc_verify import NotAllowed, Refused, countries
from ovc_verify.signed_message import from_base64url, read_unchecked


def check_approval(message, call, statement, certificate, registry, now, definition):
    """Refuses a call unless this signed approval covers it.

    message      the signed approval that came with the call
    call         the `SignedCall`
    statement    the `CallStatement`
    certificate  the `CallCertificate`
    definition   a `definitions.Definition` of signed-approval.yaml
    """
    said = _from_account_service(message, registry, definition)  # step 1

    if said["vceO"] != certificate.vce_o:  # step 2
        raise NotAllowed("the approval is for another VCE-O")

    _check_passkey(said["passkey"], from_base64url(said["terms"]))  # step 3
    terms = _read_terms(said["terms"], definition)

    if terms["apId"] != certificate.ap_id:  # step 4
        raise NotAllowed("the approval is another company's")
    if _time(terms["expiresAt"]) <= now:
        raise NotAllowed("the approval has ended")
    if call.calling not in terms["numbers"] or in_one_form(call.name) not in map(in_one_form, terms["names"]):
        raise NotAllowed("the approval does not cover this number and name")
    if call.logo and call.logo.digest_in_base64url() != terms.get("logo"):
        raise NotAllowed("the approval does not cover this logo")

    if (statement.approval_id, statement.osp) != (terms["authorisationId"], terms["osp"]):  # step 5
        raise NotAllowed("the VCE-O named another approval or OSP than the AP approved")
    if not registry.is_accredited(statement.osp, "osp", countries.of_number(call.calling), now.astimezone(timezone.utc).date()):
        raise NotAllowed("the OSP is not accredited in the country of the calling number")


def _from_account_service(message, registry, definition):
    try:
        header, unchecked = read_unchecked(message)
        # Read before it is checked, but only to find out whose key to check it with.
        signer = unchecked.get("iss")
        party = registry.parties.get(signer) if isinstance(signer, str) else None
        if header.get("typ") != "ovc-approval+jwt" or party is None or "account-service" not in party.roles:
            raise Refused("it does not come from an account service on the trust registry")
        said = registry.check_signed_by(signer, message)
        definition.check("SignedApproval", said)
        from_base64url(said["terms"])
    except (Refused, ValueError) as error:
        raise NotAllowed(f"the approval cannot be relied on: {error}") from None
    return said


def _check_passkey(answer, terms):
    """Refuses the answer unless this passkey gave it to these terms. The `webauthn` package makes the checks of the standard
    (Web Authentication, section 7.2). Those that matter here:

    - the signature is over the passkey's data and what the browser wrote down, and fits the public key;
    - the browser wrote down that it was an approval and not the making of a passkey, at this site, with this challenge;
    - the passkey was at the site it belongs to, and a person was there and was verified, by fingerprint for example.
    """
    parts = {name: answer[name] for name in ("authenticatorData", "clientDataJSON", "signature")}
    try:
        webauthn.verify_authentication_response(
            # The passkey's identifier is left out of the approval on purpose. The package wants one, so it gets a blank.
            credential={"id": "AA", "rawId": "AA", "type": "public-key", "response": parts},
            expected_challenge=hashlib.sha256(terms).digest(),
            expected_rp_id=answer["rpId"],
            expected_origin=answer["origin"],
            credential_public_key=from_base64url(answer["publicKey"]),
            credential_current_sign_count=0,
            require_user_verification=True)
    except (WebAuthnException, ValueError, KeyError, TypeError, AttributeError):
        raise NotAllowed("the passkey did not approve these terms") from None


def _read_terms(signed, definition):
    try:
        terms = json.loads(from_base64url(signed))
        definition.check("ApprovalTerms", terms)
        _time(terms["expiresAt"])
    except (Refused, ValueError, RecursionError):
        raise NotAllowed("the terms of the approval are not in the form defined") from None
    return terms


def _time(text):
    """A time such as 2027-06-01T00:00:00Z. Raises ValueError for one without a time zone, which could mean any of several."""
    time = datetime.fromisoformat(text)
    if time.tzinfo is None:
        raise ValueError("a time without a time zone")
    return time


def in_one_form(name):
    """Unicode can write é as one character or as two. Both look the same, so names are compared in one form (NFC)."""
    return unicodedata.normalize("NFC", name)
