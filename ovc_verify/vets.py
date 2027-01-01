"""Chapter 9. Who checked the company, the number and the name?

If a Call-Signing CA of its own issued the certificate, you need none of this to show a name. The name then does not rest on
the word of the VCE-O alone. Rich Connexions' CA goes by the account service's list of the vets, and does not read them or
check who signed them. A VCE-T answers to its network for the names that it lets through, so for any call it can ask the
VCE-O for the vets behind it, and check them here.

If the VCE-O issued the certificate itself, you need this for every call. `check_announcement` then asks you for the vets.

A vet is a signed message from a vetter that says: I checked this about this company. A name needs three:

- identity: the company exists, and the person who acts for it may do so;
- number: the company has the right to use the calling number;
- name: the company trades under this name.

If the call shows a logo, it needs a fourth: that the company may use this picture.

`read_vet` checks one of them. `check_covered` then asks whether the good ones cover the call.
"""
from dataclasses import dataclass
from datetime import datetime, timezone

from ovc_verify import Refused, countries
from ovc_verify.signed_approval import in_one_form


@dataclass(frozen=True)
class Vet:
    """A vet that passed every check. Make one with `read_vet`."""
    vetter: str
    about: str  # identity, number, name or logo
    value: str | None  # the number, name or logo digest. None for identity
    expires: datetime
    signed: dict  # the whole vet, for everything else in it


def read_vet(message, vetter, ap_id, registry, now, definition):
    """One vet about this company. Raises Refused if it does not count.

    message, vetter  `signature` and `vetter` in the VCE-O's answer
    definition       a `definitions.Definition` of account-and-evidence-store.yaml
    """
    said = registry.check_signed_by(vetter, message)
    definition.check("Vet", said)
    if said["iss"] != vetter:
        raise Refused("the vet names another vetter than the one that signed it")
    if said["sub"] != ap_id:
        raise Refused("the vet is about another company")
    try:
        signed, expires = (datetime.fromtimestamp(said[name], timezone.utc) for name in ("iat", "exp"))
    except (OverflowError, OSError, ValueError):
        raise Refused("the dates of the vet cannot be read") from None
    if now >= expires:
        raise Refused("the vet has expired")

    subject = said["subject"]
    about, value = ("identity", None) if subject == "identity" else (subject["type"], subject["value"])
    # A number is vetted by somebody accredited where the number belongs, and all else where the company is registered.
    country = countries.of_number(value) if about == "number" else countries.of_company(ap_id)
    # What counts is the day on which the vet was signed. A vet outlasts the accreditation of its vetter. Otherwise one vetter
    # that stopped work would take the names from every company that it had ever checked.
    if said["jurisdiction"] != country or not registry.is_accredited(vetter, about, country, signed.date()):
        raise Refused("the vetter was not accredited to check this")
    return Vet(vetter, about, value, expires, said)


def still_good(vets, ap_id, now):
    """Those of these vets, each from `read_vet`, that are about this company and have not expired since."""
    return [vet for vet in vets if vet.signed["sub"] == ap_id and now < vet.expires]


def covers_logo(vets, logo):
    return ("logo", logo.digest_in_base64url()) in {(vet.about, vet.value) for vet in vets}


def check_covered(vets, call):
    """Refuses unless these vets, each from `read_vet`, cover the company, number, name and any logo of this `SignedCall`."""
    held = {(vet.about, in_one_form(vet.value or "")) for vet in vets}
    needed = {"the company": ("identity", ""), "the calling number": ("number", call.calling), "the name": ("name", in_one_form(call.name))}
    if call.logo:
        needed["the logo"] = ("logo", call.logo.digest_in_base64url())
    missing = [what for what, vet in needed.items() if vet not in held]
    if missing:
        raise Refused(f"no good vet covers {' or '.join(missing)}")
