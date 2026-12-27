"""The one example, and `check` and `registry`, which the tests of a call and of its vets both use."""
from call_kit import VCE_O, VCE_T, Example
from ovc_verify.call_announcement import Definitions, check_announcement
from ovc_verify.certificates import Root, read_revocation_list
from ovc_verify.definitions import Definition
from ovc_verify.trust_registry import read_trust_registry
from signing_kit import DEFINITIONS, NOW, revocation_list

EXAMPLE = Example()
REGISTRY_DEFINITION = Definition(DEFINITIONS / "api/trust-registry.yaml")
DEFINED = Definitions(Definition(DEFINITIONS / "api/currency-statement.yaml"), Definition(DEFINITIONS / "api/signed-approval.yaml"))


def roots(revoked=(), now=NOW):
    signer = EXAMPLE.signer
    return [Root(signer.root, read_revocation_list(revocation_list("Example Root", signer.root_key, revoked), signer.root, now))]


def registry(change=None):
    """The example's trust registry. change: {party: what to change in its entry}, or None as the change to leave the party out."""
    changed = [{**party, **((change or {}).get(party["id"]) or {})} for party in EXAMPLE.parties if (change or {}).get(party["id"], {}) is not None]
    return read_trust_registry(EXAMPLE.signer.sign_list(changed), roots(), NOW, REGISTRY_DEFINITION)


HELD, ROOTS = registry(), roots()


class Memory:
    """What a VCE-T needs for step 7. A real one also lets go of a text when its time is over, and is safe with many calls at once."""

    def __init__(self):
        self.held = {}

    def is_new(self, text, until):
        if text in self.held:
            return False
        self.held[text] = until
        return True


def check(sent, sender=VCE_O, held=HELD, roots=ROOTS, now=NOW, memory=None, vets=()):
    return check_announcement(sent, sender, VCE_T, held, roots, now, DEFINED, (memory or Memory()).is_new, vets=vets)


def grant(job, country="GB", until="2027-12-31"):
    return {"subject": job, "jurisdiction": country, "until": until, "grantedBy": "Example Policy Administrator"}
