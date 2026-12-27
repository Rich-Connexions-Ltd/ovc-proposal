"""Every way in which a vet can be wrong that we know of."""
import pytest

import call_kit as kit
from call_kit import AP, CALLING, NAME, NUMBER_VETTER, VETTER
from ovc_verify import Refused
from ovc_verify.definitions import Definition
from ovc_verify.vets import check_covered, read_vet
from signing_kit import DEFINITIONS, NOW, new_key
from example_call import EXAMPLE, check, grant, registry

DEFINITION = Definition(DEFINITIONS / "api/account-and-evidence-store.yaml")
CALL, HELD = check(EXAMPLE.announcement()).call, registry()
NUMBER, NAMED = {"type": "number", "value": CALLING}, {"type": "name", "value": NAME}


def read(message, vetter=VETTER, held=HELD):
    return read_vet(message, vetter, AP, held, NOW, DEFINITION)


GOOD = [read(EXAMPLE.vet()), read(EXAMPLE.vet(NUMBER), NUMBER_VETTER), read(EXAMPLE.vet(NAMED))]


def test_three_good_vets_cover_a_call():
    check_covered(GOOD, CALL)
    assert [(vet.about, vet.value) for vet in GOOD] == [("identity", None), ("number", CALLING), ("name", NAME)]


@pytest.mark.parametrize("left_out, what", [(0, "the company"), (1, "the calling number"), (2, "the name")])
def test_a_call_needs_all_three(left_out, what):
    with pytest.raises(Refused, match=f"no good vet covers {what}$"):
        check_covered([vet for vet in GOOD if vet is not GOOD[left_out]], CALL)


@pytest.mark.parametrize("subject", [{"type": "number", "value": "+442079460102"}, {"type": "name", "value": "Example Repairs"}], ids=lambda s: s["type"])
def test_a_vet_covers_its_own_number_or_name_only(subject):
    other = read(EXAMPLE.vet(subject), NUMBER_VETTER if subject["type"] == "number" else VETTER)
    with pytest.raises(Refused, match="no good vet covers"):
        check_covered([other, *(vet for vet in GOOD if vet.about != subject["type"])], CALL)


@pytest.mark.parametrize("wrong, reason", [
    ({"key": new_key()}, "signature is wrong"),
    ({"more": 1}, "definition of Vet"),
    ({"iss": NUMBER_VETTER, "vetter": VETTER, "key": EXAMPLE.keys[VETTER]}, "names another vetter"),
    ({"sub": kit.OTHER_AP}, "about another company"),
    ({"exp": kit.IAT}, "has expired"),
    ({"exp": 10**20}, "dates of the vet cannot be read"),
    ({"jurisdiction": "IE"}, "not accredited"),
    ({"subject": NUMBER, "vetter": VETTER}, "not accredited"),  # it may vet names, and not numbers
    ({"subject": {"type": "number", "value": "+353205550101"}, "jurisdiction": "IE"}, "not accredited"),
    ({"subject": {"type": "number", "value": "+12025550101"}}, "not accredited"),
], ids=lambda value: value if isinstance(value, str) else "")
def test_a_vet_with_something_wrong_is_refused(wrong, reason):
    vetter = wrong.get("vetter") or (NUMBER_VETTER if "number" in str(wrong.get("subject")) else VETTER)
    with pytest.raises(Refused, match=reason):
        read(EXAMPLE.vet(**wrong), vetter)


def test_a_party_that_is_no_vetter_vets_nothing():
    with pytest.raises(Refused, match="not accredited"):
        read(EXAMPLE.vet(vetter=kit.OSP), kit.OSP)


def test_a_vet_outlasts_the_accreditation_of_its_vetter_if_it_was_signed_before_that_ended():
    held = registry({VETTER: {"accreditations": [grant("identity", until="2027-02-20")]}})
    read(EXAMPLE.vet(iat=kit.at("2027-02-20T23:59:59+00:00")), held=held)
    with pytest.raises(Refused, match="not accredited"):
        read(EXAMPLE.vet(iat=kit.at("2027-02-21T00:00:00+00:00")), held=held)


def test_a_call_that_shows_a_logo_needs_a_vet_for_that_logo():
    digest = "sha256-" + kit.base64url(kit.sha256(kit.LOGO))
    call = check(EXAMPLE.announcement(certificate={"logo": True}, passport={"logo": True}, approval={"terms": {"logo": digest}})).call
    logo = lambda value: read(EXAMPLE.vet({"type": "logo", "value": value}))
    check_covered([*GOOD, logo(digest)], call)
    for vets in (GOOD, [*GOOD, logo("sha256-" + "A" * 43)]):
        with pytest.raises(Refused, match="no good vet covers the logo$"):
            check_covered(vets, call)
