"""Chapter 8. All the checks in order: may the name be shown?

The VCE-O announces each call to a VCE-T just before it reaches the phone. The announcement carries everything that you
need, so you look nothing up while the phone waits to ring, with one exception in step 7. `check_announcement` is the whole of it, in this order:

1. the trust registry that you hold still counts;
2. the sender is a VCE-O that may serve this company;
3. the call certificate is good, and belongs to the company that the announcement names (chapter 4);
4. the certificate permits the call (chapter 5), and the announcement says the same as what was signed;
5. the VCE-O vouches for this call (chapter 6);
6. the AP approved the OSP that asked for it (chapter 7);
7. if the VCE-O issued the call certificate itself, vets that you fetched cover the company, the number and the name (chapter 9);
8. the call was not announced before.

If any of them fails, let the call go on without a name. Never stop a call for it.
"""
from dataclasses import dataclass, replace
from datetime import timedelta, timezone

from ovc_verify import NotAllowed, Refused, VetsNeeded, countries
from ovc_verify.call_certificate import NAMES_VCE_O, CallCertificate, read_call_certificate
from ovc_verify.call_statement import CallStatement, read_call_statement
from ovc_verify.certificates import SIGNS_CALLS, SIGNS_TRUST_REGISTRY
from ovc_verify.signed_approval import check_approval
from ovc_verify.signed_call import CLOCK_AHEAD, LONGEST_AGE, SignedCall, read_signed_call
from ovc_verify.vets import check_covered, covers_logo, still_good


@dataclass(frozen=True)
class Definitions:
    """The API definitions that the checks need, each a `definitions.Definition`."""
    currency_statement: object
    signed_approval: object


@dataclass(frozen=True)
class Identifiers:
    """DRAFT: three identifiers in certificates that nobody has assigned yet. The ones here are temporary."""
    signs_calls: str = SIGNS_CALLS
    signs_trust_registry: str = SIGNS_TRUST_REGISTRY
    names_vce_o: str = NAMES_VCE_O


@dataclass(frozen=True)
class CheckedCall:
    """A call that passed every check. Its name may be shown. Make one with `check_announcement`."""
    call: SignedCall  # without its logo if step 7 found no vet for that
    certificate: CallCertificate
    statement: CallStatement


def check_announcement(sent, sender, vce_t, registry, roots, now, definitions, is_new, identifiers=Identifiers(), vets=()):
    """The call in this announcement. Raises Refused if its name may not be shown.

    sent      the announcement, a `VceCallRequest` that you have checked against vce-t.yaml
    sender    who sent it, known by its certificate on the connection. Do not take this from the message
    vce_t     your own identifier in the trust registry
    registry  the `TrustRegistry` that you hold
    is_new    a function that you write, for step 8: is_new(text, until). It returns False if it was given this text before.
              Otherwise it keeps the text until then, and returns True. Look and keep in one step, or two copies that come at
              the same moment will both pass
    vets      for step 7, each from `read_vet`. Give none at first. If this raises VetsNeeded, ask the VCE-O for them and check
              again. Keep them for the next call of this company only while `digest` in the announcement stays the same: a new
              digest may mean that a vet was revoked
    """
    registry.check_still_counts(roots, now, identifiers.signs_trust_registry)  # step 1

    check_sender(sender, sent["apId"], vce_t, registry, now)  # step 2

    if "certificate" not in sent:  # step 3
        raise Refused("the announcement has no call certificate")
    certificate = read_call_certificate(sent["certificate"], sender, registry, roots, now, identifiers.signs_calls, identifiers.names_vce_o)
    if certificate.ap_id != sent["apId"]:
        raise Refused("the call certificate belongs to a different company")

    call = read_signed_call(sent["passport"], certificate, now)  # step 4
    _check_same(sent, call, sender)

    statement = read_call_statement(  # step 5
        sent["currencyStatement"], call, sent["digest"], sender, registry, now, definitions.currency_statement)

    if "signedApproval" not in sent:  # step 6
        raise NotAllowed("the call came without the AP's approval")
    check_approval(sent["signedApproval"], call, statement, certificate, registry, now, definitions.signed_approval)

    if certificate.needs_vets:  # step 7
        call = _check_vetted(call, still_good(vets, certificate.ap_id, now))

    # Step 8. It comes last, so that a refused call uses nothing up. An ECDSA signature can be rewritten into a second one that
    # is also good, and the digest of the whole changes with it. So a call is remembered by the text that was signed.
    if not is_new(call.signed_text, now + timedelta(seconds=LONGEST_AGE + CLOCK_AHEAD)):
        raise Refused("this call was announced before")
    return CheckedCall(call, certificate, statement)


def _check_vetted(call, vets):
    """The call as it may be shown. The digest of the evidence is no help here, because the VCE-O works it out itself. It could
    add a name that nobody vetted and leave the digest as it was. So the vets have to match the name and number of each call."""
    if call.logo and not covers_logo(vets, call.logo):
        call = replace(call, logo=None)
    try:
        check_covered(vets, call)
    except Refused as why:
        raise VetsNeeded(f"the VCE-O issued the call certificate itself, and {why}") from None
    return call


def check_sender(sender, ap_id, vce_t, registry, now):
    """Refuses a VCE-O that is accredited nowhere. A VCE-T may also refuse one that is not accredited in the country where the
    company is registered. It says so in its own entry, so that others can tell before they call."""
    today, party = now.astimezone(timezone.utc).date(), registry.parties.get(sender)
    held = {each.country for each in party.accreditations if registry.is_accredited(sender, "vce-o", each.country, today)} if party else set()
    if not held:
        raise NotAllowed("the sender is not a VCE-O with an accreditation in force")
    own = registry.parties.get(vce_t)
    if own is None:
        raise Refused("your own entry is not in the trust registry, so its limits are not known")
    if own.entry.get("foreignVceOs") == "refused" and countries.of_company(ap_id) not in held:
        raise NotAllowed("the VCE-O is not accredited where the company is registered, and this VCE-T refuses such calls")


def _check_same(sent, call, sender):
    """The announcement repeats parts of the signed call. Anything you act on has to be what was signed."""
    if (sent["calling"], sent["called"]) != (call.calling, call.called):
        raise Refused("the numbers announced are not the numbers signed")
    if sent.get("brand", call.name) != call.name:
        raise Refused("the name announced is not the name signed")
    if sent["callId"] != f"{sender}:{call.digest}":
        raise Refused("the call identifier does not belong to this call")
