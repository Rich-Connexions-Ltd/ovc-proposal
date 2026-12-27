"""Every way in which an announced call can be wrong that we know of. Each case changes one thing before it is signed."""
import base64
import json
from datetime import timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

import call_kit as kit
from call_kit import AP, CALLING, NAME, OSP, VCE_O, VCE_T, Example, Passkey
from example_call import EXAMPLE, HELD, Memory, check, grant, registry, roots
from ovc_verify import NotAllowed, Refused, VetsNeeded
from ovc_verify.definitions import Definition
from ovc_verify.signed_call import Logo
from ovc_verify.vets import read_vet
from signing_kit import DAY, DEFINITIONS, NOW, REGISTRY, new_key

# ---- A good call
def test_a_good_call_gives_the_name_to_show():
    checked = check(EXAMPLE.announcement())
    assert (checked.call.name, checked.call.calling, checked.call.called, checked.call.logo) == (NAME, CALLING, kit.CALLED, None)
    assert (checked.certificate.ap_id, checked.statement.osp) == (AP, OSP)


def test_a_logo_comes_with_the_digest_of_its_bytes():
    call = check(EXAMPLE.announcement(certificate={"logo": True}, passport={"logo": True}, approval={"terms": {"logo": "sha256-" + kit.base64url(kit.sha256(kit.LOGO))}})).call
    assert call.logo == Logo(kit.LOGO_AT, kit.base64_digest(kit.LOGO))
    call.logo.check(kit.LOGO)
    with pytest.raises(Refused, match="not the logo"):
        call.logo.check(kit.LOGO + b"!")


def test_a_name_is_compared_with_the_approval_however_its_letters_are_written():
    composed, apart = "Caf\u00e9 Example", "Cafe\u0301 Example"
    check(EXAMPLE.announcement(certificate={"names": [composed]}, passport={"rcd": {"nam": composed}}, brand=composed, approval={"terms": {"names": [apart]}}))


def test_many_numbers_and_names_can_be_permitted():
    numbers = [f"+4420794601{n:02}" for n in range(60)]
    assert check(EXAMPLE.announcement(certificate={"numbers": numbers, "names": ["Example Repairs", NAME]})).certificate.numbers == tuple(numbers)


# ---- A call with one thing wrong
OTHER, P384 = new_key(), ec.generate_private_key(ec.SECP384R1())
BEACON = "https://beacon.example"
STRANGER = Example()
limits, compact, shown = kit.limits_extension, kit.compact, kit.shown
NUMBERS, LIMITS = "1.3.6.1.5.5.7.1.26", "1.3.6.1.5.5.7.1.33"
NAMED = [compact(shown())]
WITH_LOGO = [compact(shown(logo=True))]
FORM = "lacks something that it must have"


def extension(identifier, raw):
    return {"certificate": {"extensions": {identifier: raw}}}


@pytest.mark.parametrize("wrong, reason", [
    # 3. The call certificate
    ({"certificate": {"issuer": STRANGER.ca, "issuer_key": STRANGER.ca_key}}, "not a Call-Signing CA"),
    ({"certificate": {"issuer_key": OTHER}}, "not signed by its issuer"),
    ({"certificate": {"authority": True}}, "that of a company"),
    ({"certificate": {"key": P384}}, "not on the P-256 curve"),
    ({"certificate": {"start": NOW - 2 * DAY, "end": NOW}}, "outside its dates"),
    ({"certificate": {"start": NOW + DAY, "end": NOW + 2 * DAY}}, "outside its dates"),
    ({"certificate": {"purpose": REGISTRY}}, "not say that it is for signing calls"),
    ({"certificate": {"purpose": None}}, "not say that it is for signing calls"),
    ({"certificate": {"vce_o": BEACON}}, "names a different VCE-O"),
    ({"certificate": {"ap": kit.OTHER_AP}}, "a different company"),
    ({"certificate": {"ap": None}}, FORM),
    ({"certificate": {"critical": True}}, FORM),
    (extension(kit.NAMES_VCE_O, None), FORM),
    (extension(kit.NAMES_VCE_O, kit.item(0x16, VCE_O.encode())), FORM),
    (extension("1.3.6.1.5.5.7.1.27", b"\x30\x00"), FORM),
    (extension(NUMBERS, None), FORM),
    (extension(NUMBERS, kit.numbers_extension([CALLING], option=0xA1)), FORM),  # a range
    (extension(NUMBERS, kit.numbers_extension([CALLING]) + b"\x30"), FORM),
    (extension(NUMBERS, kit.numbers_extension([CALLING])[:-1]), FORM),
    (extension(LIMITS, None), FORM),
    (extension(LIMITS, limits(["rcd"], {"rcd": []})), FORM),
    (extension(LIMITS, limits([], {"rcd": NAMED})), FORM),
    (extension(LIMITS, limits(["rcd"], {"rcd": NAMED, "crn": ['"x"']})), FORM),
    (extension(LIMITS, limits(["rcd"], {"rcd": NAMED}, kit.item(0xA2, kit.item(0x30)))), FORM),
    (extension(LIMITS, limits(["rcd"], {"rcd": NAMED}).replace(b"\x16\x03rcd0", b"\x0c\x03rcd0")), FORM),  # a claim that is written as another kind of text
    (extension(LIMITS, limits(["rcd"], {"rcd": WITH_LOGO})), FORM),  # a logo without its digests
    (extension(LIMITS, limits(["rcd"], {"rcd": ['{"nam":7}']})), FORM),
    (extension(LIMITS, limits(["rcd"], {"rcd": ["[" * 100_000]})), FORM),
    ({"certificate": None}, "no call certificate"),
    # 4. The signed call
    ({"passport": {"key": OTHER}}, "signature is wrong"),
    ({"passport": {"header": {"typ": "JWT"}}}, "not a signed call"),
    ({"passport": {"header": {"ppt": "shaken"}}}, "not a signed call"),
    ({"passport": {"iat": kit.IAT - 61}}, "not signed in the last minute"),
    ({"passport": {"iat": kit.IAT + 6}}, "not signed in the last minute"),
    ({"passport": {"iat": str(kit.IAT)}}, "lacks a claim"),
    ({"passport": {"orig": None}}, "lacks a claim"),
    ({"passport": {"dest": {"tn": ["447700900123", "447700900124"]}}}, "lacks a claim"),
    ({"passport": {"orig": {"tn": "442079460102"}}, "calling": "+442079460102"}, "not in the call certificate"),
    ({"passport": {"rcd": shown("Big Bank")}, "brand": "Big Bank"}, "not one that the call certificate permits"),
    ({"passport": {"rcd": {**shown(), "jcd": {}}}}, "not one that the call certificate permits"),
    ({"passport": {"rcdi": kit.digests()}}, "digests of the name and logo are not ones"),
    ({"certificate": {"logo": True}, "passport": {"logo": True, "rcdi": None}}, "digests of the name and logo are not ones"),
    ({"certificate": {"logo": True}, "passport": {"logo": True, "rcdi": kit.digests(image=b"another")}}, "digests of the name and logo are not ones"),
    ({"certificate": {"logo": True, "names": [NAME, "Example Repairs"]}, "passport": {"logo": True, "rcdi": kit.digests("Example Repairs")}}, "digests do not belong"),
    # 4. The announcement and what was signed
    ({"calling": "+442079460102"}, "numbers announced"),
    ({"called": "+447700900124"}, "numbers announced"),
    ({"brand": "Big Bank"}, "name announced"),
    ({"callId": f"{BEACON}:{kit.EVIDENCE}"}, "call identifier"),
    # 5. The VCE-O's statement
    ({"statement": {"key": OTHER}}, "signature is wrong"),
    ({"statement": {"header": {"typ": "JWT"}}}, "not a currency statement"),
    ({"statement": {"status": "current"}}, "definition of CurrencyStatement"),
    ({"statement": {"iss": BEACON}}, "about something else"),
    ({"statement": {"passport": kit.EVIDENCE}}, "about something else"),
    ({"statement": {"digest": kit.EVIDENCE[::-1]}}, "about something else"),
    ({"statement": {"iat": kit.IAT - 61}}, "not signed in the last minute"),
], ids=lambda value: value if isinstance(value, str) else "")
def test_a_call_with_something_wrong_is_refused(wrong, reason):
    if wrong.get("certificate", {}) is None:
        sent = EXAMPLE.announcement()
        del sent["certificate"]
    else:
        sent = EXAMPLE.announcement(**wrong)
    with pytest.raises(Refused, match=reason) as refused:
        check(sent)
    assert not isinstance(refused.value, NotAllowed)


@pytest.mark.parametrize("wrong, reason", [
    ({"statement": {"osp": None}}, "did not say which OSP"),
    ({"statement": {"authorisationId": None}}, "did not say which OSP"),
    ({"signedApproval": None}, "without the AP's approval"),
    # 1. Who signed it
    ({"signedApproval": "rubbish"}, "not a signed message"),
    ({"approval": {"key": OTHER}}, "signature is wrong"),
    ({"approval": {"header": {"typ": "JWT"}}}, "does not come from an account service"),
    ({"approval": {"iss": VCE_O, "key": EXAMPLE.keys[VCE_O]}}, "does not come from an account service"),
    ({"approval": {"iss": "https://nobody.example"}}, "does not come from an account service"),
    ({"approval": {"iss": ["https://nobody.example"]}}, "does not come from an account service"),
    ({"approval": {"more": 1}}, "definition of SignedApproval"),
    ({"approval": {"terms": {}, "passkey": Passkey(), "altered": None, "vceO": BEACON}}, "for another VCE-O"),
    # 3. The passkey
    ({"approval": {"altered": {"names": ["Big Bank"]}}}, "did not approve these terms"),
    ({"approval": {"answer": {"kind": "webauthn.create"}}}, "did not approve these terms"),
    ({"approval": {"answer": {"present": 0b001}}}, "did not approve these terms"),
    ({"approval": {"answer": {"present": 0b100}}}, "did not approve these terms"),
    ({"approval": {"passkey": Passkey("https://evil.example")}}, "did not approve these terms"),
    ({"approval": {"passkey": type("Borrowed", (Passkey,), {"public_key": lambda self: EXAMPLE.passkey.public_key()})()}}, "did not approve these terms"),
    # 4. The terms
    ({"approval": {"terms": {"nonce": None}}}, "terms of the approval are not in the form"),
    ({"approval": {"terms": {"expiresAt": "2027-06-01T00:00:00"}}}, "terms of the approval are not in the form"),
    ({"approval": {"terms": {"apId": kit.OTHER_AP}}}, "another company's"),
    ({"approval": {"terms": {"expiresAt": "2027-03-01T10:00:00Z"}}}, "has ended"),
    ({"approval": {"terms": {"numbers": ["+442079460102"]}}}, "does not cover this number and name"),
    ({"approval": {"terms": {"names": ["Big Bank"]}}}, "does not cover this number and name"),
    ({"certificate": {"logo": True}, "passport": {"logo": True}}, "does not cover this logo"),
    ({"certificate": {"logo": True}, "passport": {"logo": True}, "approval": {"terms": {"logo": "sha256-" + "A" * 43}}}, "does not cover this logo"),
    # 5. What the VCE-O said
    ({"statement": {"osp": "https://harbour.example"}}, "named another approval or OSP"),
    ({"statement": {"authorisationId": "3f8a1c52-6d0e-4b7a-9c41-2e5b7d9f0a14"}}, "named another approval or OSP"),
], ids=lambda value: value if isinstance(value, str) else "")
def test_a_call_that_the_company_did_not_approve_is_not_allowed(wrong, reason):
    with pytest.raises(NotAllowed, match=reason):
        check(EXAMPLE.announcement(**wrong))


@pytest.mark.parametrize("chain", [[], ["AAAA", "AAAA"], ["é", "é"], EXAMPLE.chain()[:1], EXAMPLE.chain() * 2, EXAMPLE.chain()[::-1]], ids=["empty", "rubbish", "not base64", "one", "four", "turned round"])
def test_a_chain_is_the_certificate_and_its_issuers_and_nothing_else(chain):
    with pytest.raises(Refused):
        check(EXAMPLE.announcement() | {"certificate": chain})


# ---- The trust registry and the root
@pytest.mark.parametrize("change, reason", [
    ({VCE_O: {"accreditations": [grant("vce-o", until="2027-02-28")]}}, "not a VCE-O with an accreditation"),
    ({VCE_O: None}, "not a VCE-O with an accreditation"),
    ({VCE_O: {"accreditations": [grant("vce-o", "IE")]}, VCE_T: {"foreignVceOs": "refused"}}, "not accredited where the company is registered"),
    ({OSP: {"accreditations": [grant("osp", "IE"), grant("onboarding-agent")]}}, "not accredited in the country of the calling number"),
    ({OSP: {"accreditations": [grant("osp", until="2027-02-28"), grant("onboarding-agent")]}}, "not accredited in the country of the calling number"),
], ids=lambda value: value if isinstance(value, str) else "")
def test_a_party_that_the_trust_registry_does_not_allow_is_not_allowed(change, reason):
    with pytest.raises(NotAllowed, match=reason):
        check(EXAMPLE.announcement(), held=registry(change))


def test_a_vce_o_from_elsewhere_may_serve_a_vce_t_that_accepts_it():
    check(EXAMPLE.announcement(), held=registry({VCE_O: {"accreditations": [grant("vce-o", "IE")]}}))


def test_a_sender_that_is_no_vce_o_is_not_allowed():
    with pytest.raises(NotAllowed, match="not a VCE-O"):
        check(EXAMPLE.announcement(), sender=OSP)


def test_a_vce_t_that_cannot_read_its_own_entry_lets_no_name_through():
    with pytest.raises(Refused, match="your own entry"):
        check(EXAMPLE.announcement(), held=registry({VCE_T: None}))


def test_a_signer_without_a_key_in_the_trust_registry_signs_nothing():
    held = registry()
    with pytest.raises(Refused, match="no key in the trust registry"):
        held.check_signed_by(VCE_T, EXAMPLE.vet())


def test_either_key_of_a_party_will_do_while_it_replaces_one():
    entry, new = EXAMPLE.party(VCE_O), Example().party(VCE_O)
    for keys in ([*entry["signingKeys"], *new["signingKeys"]], [*new["signingKeys"], *entry["signingKeys"]]):
        check(EXAMPLE.announcement(), held=registry({VCE_O: {"signingKeys": keys}}))


# ---- A VCE-O that issues its own call certificates.
NUMBER, NAMED = {"type": "number", "value": kit.CALLING}, {"type": "name", "value": kit.NAME}


VET = Definition(DEFINITIONS / "api/account-and-evidence-store.yaml")


def vets(*subjects, **change):
    return [read_vet(EXAMPLE.vet(each, **change), kit.NUMBER_VETTER if each == NUMBER else kit.VETTER, change.get("sub", kit.AP), HELD, NOW, VET) for each in subjects]


def own_issuer():
    return registry(EXAMPLE.own_issuer())


def test_a_vce_o_that_issues_its_own_certificate_needs_vets_and_another_does_not():
    assert check(EXAMPLE.announcement()).certificate.needs_vets is False
    checked = check(EXAMPLE.announcement(), held=own_issuer(), vets=vets("identity", NUMBER, NAMED))
    assert checked.certificate.needs_vets is True and checked.call.name == kit.NAME


@pytest.mark.parametrize("given, reason", [
    (lambda: (), "the company or the calling number or the name"),
    (lambda: vets("identity", NUMBER), "the name"),
    (lambda: vets("identity", NUMBER, {"type": "name", "value": "Example Repairs"}), "the name"),
    (lambda: [*vets("identity", NUMBER), *vets(NAMED, sub=kit.OTHER_AP)], "the name"),
], ids=["none", "no name", "another name", "another company"])
def test_the_word_of_the_vce_o_alone_shows_no_name(given, reason):
    memory = Memory()
    with pytest.raises(VetsNeeded, match=f"no good vet covers {reason}$"):
        check(EXAMPLE.announcement(), held=own_issuer(), vets=given(), memory=memory)
    assert not memory.held, "the same call can be checked again with the vets"


def test_vets_kept_from_an_earlier_call_stop_counting_when_they_end():
    kept = vets("identity", NUMBER) + vets(NAMED, exp=kit.IAT + 1)
    check(EXAMPLE.announcement(), held=own_issuer(), vets=kept)
    with pytest.raises(VetsNeeded, match="covers the name$"):
        check(EXAMPLE.announcement(), held=own_issuer(), vets=kept, now=NOW + timedelta(seconds=1))


def test_a_logo_that_no_vet_covers_is_left_out():
    digest = "sha256-" + kit.base64url(kit.sha256(kit.LOGO))
    sent = EXAMPLE.announcement(certificate={"logo": True}, passport={"logo": True}, approval={"terms": {"logo": digest}})
    three = vets("identity", NUMBER, NAMED)
    assert check(sent, held=own_issuer(), vets=three).call.logo is None
    assert check(sent, held=own_issuer(), vets=[*three, *vets({"type": "logo", "value": digest})]).call.logo is not None


def test_a_call_signing_ca_needs_the_root_as_well_as_the_trust_registry():
    with pytest.raises(Refused, match="has revoked"):
        check(EXAMPLE.announcement(), roots=roots([EXAMPLE.ca]))
    for issuer, reason in ((EXAMPLE.ca_certificate(purpose=REGISTRY), "not say that it is for this purpose"), (EXAMPLE.ca_certificate(authority=False), "that of an authority"),
                           (kit.certificate("Example Call-Signing CA", EXAMPLE.ca_key, "Example Call-Signing CA", EXAMPLE.ca_key, kit.CALLS, authority=True), "no root that is trusted")):
        listed = {EXAMPLE.call_signing_ca: {"issuingCertificates": [kit.base64url(kit.sha256(base64.b64decode(kit.base64_der(issuer))))]}}
        with pytest.raises(Refused, match=reason):
            check(EXAMPLE.announcement(certificate={"issuer": issuer}), held=registry(listed))


def test_an_issuer_whose_own_dates_are_over_is_refused():
    old = EXAMPLE.ca_certificate(start=NOW - 9 * DAY, end=NOW - DAY)
    listed = {EXAMPLE.call_signing_ca: {"issuingCertificates": [kit.base64url(kit.sha256(base64.b64decode(kit.base64_der(old))))]}}
    with pytest.raises(Refused, match="outside its dates"):
        check(EXAMPLE.announcement(certificate={"issuer": old}), held=registry(listed))


def test_a_trust_registry_that_was_held_too_long_lets_no_name_through():
    with pytest.raises(Refused, match="the trust registry has expired"):
        check(EXAMPLE.announcement(), now=NOW + 30 * DAY)


# ---- The same call twice
def test_a_call_counts_once_and_a_refused_one_uses_nothing_up():
    memory, sent = Memory(), EXAMPLE.announcement()
    with pytest.raises(NotAllowed):
        check({**sent, "signedApproval": "rubbish"}, memory=memory)
    check(sent, memory=memory)
    assert list(memory.held.values()) == [NOW + timedelta(seconds=65)]
    with pytest.raises(Refused, match="announced before"):
        check(sent, memory=memory)


def test_a_call_counts_once_though_its_signature_is_written_another_way():
    """If (r, s) is a good ECDSA signature, so is (r, n - s), and anybody can work it out."""
    order = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    memory, sent = Memory(), EXAMPLE.announcement()
    check(sent, memory=memory)
    text, _, signature = sent["passport"].rpartition(".")
    raw = base64.urlsafe_b64decode(signature + "==")
    other = f"{text}.{kit.base64url(raw[:32] + (order - int.from_bytes(raw[32:], 'big')).to_bytes(32, 'big'))}"
    again = {**sent, "passport": other, "currencyStatement": EXAMPLE.statement(other), "callId": f"{VCE_O}:{kit.base64url(kit.sha256(other.encode()))}"}
    check(again)  # it is a good call, if you have not heard the first
    with pytest.raises(Refused, match="announced before"):
        check(again, memory=memory)


# ---- The published example
def test_the_published_approval_was_made_by_a_real_passkey_and_passes():
    """examples/06-signed-approval-payload.json. The rest of the call is made here to fit it."""
    said = json.loads((DEFINITIONS / "examples/06-signed-approval-payload.json").read_text())
    check(EXAMPLE.announcement(signedApproval=kit.sign(said, EXAMPLE.keys[kit.ACCOUNTS], {"alg": "ES256", "typ": "ovc-approval+jwt"})))
