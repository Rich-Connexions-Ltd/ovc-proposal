"""Every way in which a trust registry can be wrong that we know of, and what the reader does with it."""
import copy
import json
from dataclasses import replace
from datetime import date, timedelta
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec

from ovc_verify import Refused
from ovc_verify.certificates import Root, read_revocation_list
from ovc_verify.definitions import Definition
from ovc_verify.signed_message import verify
from ovc_verify.trust_registry import read_trust_registry
from signing_kit import CALLS, DAY, DEFINITIONS, NOW, Signer, new_key, revocation_list

DEFINITION = Definition(DEFINITIONS / "api/trust-registry.yaml")
EXAMPLE = json.loads((DEFINITIONS / "examples/00-trust-registry-payload.json").read_text())["parties"]
CASES = json.loads((DEFINITIONS / "reader-test/trust-registry.json").read_text())["cases"]
VCE_O, VETTER, LAPSED = "https://vceo.example", "https://vetter.example", "https://lapsed.example"

SIGNER = Signer()
ROOTS = [Root(SIGNER.root, read_revocation_list(revocation_list("Example Root", SIGNER.root_key), SIGNER.root, NOW))]


def read(message, roots=ROOTS, now=NOW, held=None):
    return read_trust_registry(message, roots, now, DEFINITION, held)


# ---- A good list
def test_a_good_list_gives_every_party_with_its_keys_and_accreditations():
    registry = read(SIGNER.sign_list(EXAMPLE))
    assert set(registry.parties) == {entry["id"] for entry in EXAMPLE} and registry.skipped == ()
    assert "vce-o" in registry.parties[VCE_O].roles and len(registry.parties[VCE_O].signing_keys) == 1
    registry.check_still_counts(ROOTS, NOW)


def test_an_accreditation_is_for_one_job_in_one_country_and_counts_until_its_last_day_is_over():
    registry = read(SIGNER.sign_list(EXAMPLE))
    assert registry.is_accredited(VETTER, "identity", "GB", date(2027, 12, 31))
    assert not registry.is_accredited(VETTER, "identity", "GB", date(2028, 1, 1))
    assert not registry.is_accredited(VETTER, "identity", "IE", NOW.date())
    assert not registry.is_accredited(VETTER, "number", "GB", NOW.date())
    assert not registry.is_accredited(LAPSED, "number", "GB", NOW.date())
    assert not registry.is_accredited("https://nobody.example", "identity", "GB", NOW.date())


# ---- Steps 1 to 6: the whole list is refused
OTHER = new_key()
P384 = ec.generate_private_key(ec.SECP384R1())
STRANGER = Signer()


@pytest.mark.parametrize("wrong, reason", [
    # 1. The header
    ({"header": {"typ": "JWT"}}, "definition of ListHeader"),
    ({"header": {"alg": "none"}}, "definition of ListHeader"),
    ({"header": {"crit": ["b64"]}}, "rule that is not known"),
    ({"header": {"x5c": []}}, "definition of ListHeader"),
    ({"header": {"x5c": ["AAAA"]}}, "certificate cannot be read"),
    # 2. The signer
    ({"certificate": STRANGER.certificate, "key": STRANGER.key}, "no root that is trusted here"),
    ({"certificate": SIGNER.certify(purpose=CALLS)}, "not say that it is for this purpose"),
    ({"certificate": SIGNER.certify(purpose="2.5.29.32.0")}, "not say that it is for this purpose"),  # "any purpose"
    ({"certificate": SIGNER.certify(purpose=None)}, "not say that it is for this purpose"),
    ({"certificate": SIGNER.certify(start=NOW - 9 * DAY, end=NOW - DAY)}, "outside its dates"),
    ({"certificate": SIGNER.certify(start=NOW + DAY)}, "outside its dates"),
    ({"certificate": SIGNER.certify(authority=True)}, "that of an authority"),
    ({"certificate": SIGNER.certify(key=P384)}, "not on the P-256 curve"),
    # 3. The signature
    ({"key": OTHER}, "signature is wrong"),
    # 4. The form
    ({"rule": 2, "mustUnderstand": ["rule"]}, "not known here: rule"),
    ({"mustUnderstand": "rule"}, "definition of TrustRegistry"),
    # 5. The dates
    ({"issued": NOW + timedelta(minutes=6)}, "in the future"),
    ({"expires": NOW}, "has expired"),
    ({"iat": 10**20}, "dates cannot be read"),
    ({"issued": NOW - 20 * DAY, "expires": NOW + 71 * DAY}, "lasts too long"),
    ({"certificate": SIGNER.certify(end=NOW + 29 * DAY)}, "longer than its signer's certificate"),
], ids=lambda value: value if isinstance(value, str) else "")
def test_a_list_with_something_wrong_is_refused(wrong, reason):
    with pytest.raises(Refused, match=reason):
        read(SIGNER.sign_list(EXAMPLE, **wrong))


def test_a_clock_that_is_a_little_ahead_does_no_harm():
    read(SIGNER.sign_list(EXAMPLE, issued=NOW + timedelta(minutes=4)))


@pytest.mark.parametrize("message", ["", "x", "a.b.c", "..", "e30.e30.e30", "W10.W10.W10", "e30.W10.e30", "é.é.é", "[" * 100_000], ids=lambda m: m[:12] or "empty")
def test_rubbish_is_refused(message):
    with pytest.raises(Refused):
        read(message)


def test_a_changed_list_is_refused():
    header, payload, signature = SIGNER.sign_list(EXAMPLE).split(".")
    other = SIGNER.sign_list(EXAMPLE[1:]).split(".")[1]
    with pytest.raises(Refused, match="signature is wrong"):
        read(f"{header}.{other}.{signature}")


@pytest.mark.parametrize("signature", ["AAAA", "!", "A" * 86 + "=="], ids=["too short", "not base64url", "padded"])
def test_a_signature_that_is_not_64_bytes_in_the_one_right_form_is_refused(signature):
    with pytest.raises(Refused, match="signature cannot be read"):
        read(SIGNER.sign_list(EXAMPLE).rpartition(".")[0] + "." + signature)


def test_a_message_cannot_choose_its_own_algorithm_or_rules():
    from signing_kit import sign
    for header, reason in (({"alg": "none"}, "ES256"), ({"alg": "HS256"}, "ES256"), ({}, "ES256"), ({"alg": "ES256", "crit": ["exp"]}, "rule that is not known")):
        with pytest.raises(Refused, match=reason):
            verify(sign({}, OTHER, header), OTHER.public_key())
    with pytest.raises(Refused, match="not a signed message"):
        verify(sign([], OTHER, {"alg": "ES256"}), OTHER.public_key())


def test_an_older_list_does_not_replace_a_newer_one():
    held = read(SIGNER.sign_list(EXAMPLE))
    with pytest.raises(Refused, match="older than the list held"):
        read(SIGNER.sign_list(EXAMPLE, issued=NOW - timedelta(hours=2)), held=held)
    read(SIGNER.sign_list(EXAMPLE), held=held)


# ---- The root, and what it has revoked
def with_list(der, held=None):
    return [Root(SIGNER.root, read_revocation_list(der, SIGNER.root, NOW, held))]


def test_nothing_counts_under_a_root_without_a_list_in_date():
    for roots in ([Root(SIGNER.root, None)], [Root(SIGNER.root, replace(ROOTS[0].revoked, expires=NOW))]):
        with pytest.raises(Refused, match="no list in date"):
            read(SIGNER.sign_list(EXAMPLE), roots)


def test_a_revoked_signer_is_refused_and_so_is_the_list_already_held():
    held = read(SIGNER.sign_list(EXAMPLE))
    roots = with_list(revocation_list("Example Root", SIGNER.root_key, [SIGNER.certificate]))
    for check in (lambda: read(SIGNER.sign_list(EXAMPLE), roots), lambda: held.check_still_counts(roots, NOW)):
        with pytest.raises(Refused, match="has revoked"):
            check()


def test_a_list_that_was_held_too_long_does_not_count():
    with pytest.raises(Refused, match="has expired"):
        read(SIGNER.sign_list(EXAMPLE)).check_still_counts(ROOTS, NOW + 30 * DAY)


def test_either_of_two_roots_will_do():
    read(SIGNER.sign_list(EXAMPLE), [Root(STRANGER.root, None), *ROOTS])


PART_ONLY = x509.IssuingDistributionPoint(None, None, only_contains_user_certs=True, only_contains_ca_certs=False, only_some_reasons=None,
                                          indirect_crl=False, only_contains_attribute_certs=False)


@pytest.mark.parametrize("wrong, reason", [
    ({"key": OTHER}, "did not sign"), ({"issuer": "Another Root"}, "did not sign"), ({"rule": PART_ONLY}, "rule that is not known"),
    ({"end": NOW}, "out of date"), ({"start": NOW + DAY}, "out of date"), ({"start": NOW - 2 * DAY}, "older than the one held"),
], ids=lambda value: value if isinstance(value, str) else "")
def test_a_list_of_revoked_certificates_with_something_wrong_is_refused(wrong, reason):
    made = revocation_list(**{"issuer": "Example Root", "key": SIGNER.root_key, **wrong})
    with pytest.raises(Refused, match=reason):
        with_list(made, held=ROOTS[0].revoked)


def test_a_list_of_revoked_certificates_has_to_say_when_it_ends(monkeypatch):
    """RFC 5280 requires it, so no tool here makes one without it. This takes the date away after reading."""
    whole = x509.load_der_x509_crl(revocation_list("Example Root", SIGNER.root_key))
    part = SimpleNamespace(issuer=whole.issuer, extensions=whole.extensions, is_signature_valid=whole.is_signature_valid, next_update_utc=None)
    monkeypatch.setattr(x509, "load_der_x509_crl", lambda der: part)
    with pytest.raises(Refused, match="when it ends"):
        with_list(b"")


def test_rubbish_is_no_list_of_revoked_certificates():
    with pytest.raises(Refused, match="cannot be read"):
        with_list(b"rubbish")


# ---- Steps 6 and 7: the published cases for whoever writes a reader
def changed(steps):
    """The example list with one of the changes in reader-test/trust-registry.json."""
    document = {"parties": copy.deepcopy(EXAMPLE)}
    for step in steps:
        first, *path = step.get("set") or step["remove"]
        at = next((party for party in document["parties"] if party["id"] == first), None)
        if at is None:
            at, path = document, [first]
        for part in path[:-1]:
            at = at[part]
        if "set" in step:
            at[path[-1]] = step["to"]
        else:
            del at[path[-1]]
    return document


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["what"])
def test_published_case(case):
    document = changed(case["change"])
    parties = document.pop("parties", None)
    message = SIGNER.sign_list(parties, **document) if parties is not None else without_parties()
    if case["then"] == "refuse":
        with pytest.raises(Refused):
            read(message)
        return
    registry = read(message)
    left_out = {case["party"]} if case["then"] == "skip" else set()
    assert set(registry.parties) == {entry["id"] for entry in EXAMPLE} - left_out
    assert {skipped.id for skipped in registry.skipped} == left_out
    assert all(registry.may_be_skipped(party) for party in left_out) and not registry.may_be_skipped("https://nobody.example")


def entry_after(entry_id, **change):
    """What the reader keeps of an entry of the example that was changed in this way."""
    return read(SIGNER.sign_list([party | change if party["id"] == entry_id else party for party in EXAMPLE])).parties[entry_id].entry


def test_what_the_definition_does_not_name_is_not_kept():
    vetter = next(party for party in EXAMPLE if party["id"] == VETTER)
    jobs = [{**each, "note": "new"} for each in vetter["accreditations"]] + [vetter["accreditations"][0] | {"subject": "new-job"}]
    assert entry_after(VETTER, motto="new", roles=[*vetter["roles"], "new-role"], accreditations=jobs) == vetter


def test_what_goes_only_with_a_role_that_is_not_there_is_not_kept():
    assert "foreignVceOs" not in entry_after(VETTER, foreignVceOs="refused")


def test_a_list_may_say_more_than_the_definition_does():
    assert len(read(SIGNER.sign_list(EXAMPLE, note="new", header={"kid": "new"})).parties) == len(EXAMPLE)


def test_the_address_of_a_party_has_a_version_that_both_speak_unless_its_entry_names_none():
    party = lambda **change: replace(read(SIGNER.sign_list(EXAMPLE)).parties[VCE_O], entry={"endpoints": {"api": "https://calls.example"}, **change})
    assert party(versions=["v0.22", "v0.21"]).address("v0.21") == "https://calls.example/v0.21"
    assert party().address("v0.21") == "https://calls.example"
    for other in (party(versions=["v0.22"]), party(endpoints={})):
        with pytest.raises(Refused, match="no address for the party"):
            other.address("v0.21")


def without_parties():
    import base64

    from cryptography.hazmat.primitives.serialization import Encoding

    from signing_kit import sign
    header = {"alg": "ES256", "typ": "ovc-trust-registry-v0.21+jwt", "x5c": [base64.b64encode(SIGNER.certificate.public_bytes(Encoding.DER)).decode()]}
    return sign({"iat": int(NOW.timestamp()), "exp": int((NOW + DAY).timestamp())}, SIGNER.key, header)


@pytest.mark.parametrize("entry", ["rubbish", None, 7, [], {}, {"id": 5, "certificates": 7, "signingKeys": [1, {"x": []}]}], ids=str)
def test_an_entry_that_names_nobody_may_be_anybodys(entry):
    registry = read(SIGNER.sign_list([*EXAMPLE, entry]))
    assert len(registry.parties) == len(EXAMPLE) and registry.may_be_skipped("https://nobody.example") and not registry.may_be_skipped(VCE_O)


def test_a_key_in_two_entries_is_found_whatever_its_labels_say_and_though_one_is_skipped():
    key = next(entry["signingKeys"][0] for entry in EXAMPLE if "signingKeys" in entry)
    with pytest.raises(Refused, match="in two entries"):
        read(SIGNER.sign_list([*EXAMPLE, {"id": "https://new.example", "roles": ["new-role"], "signingKeys": [key | {"kid": "another"}]}]))
