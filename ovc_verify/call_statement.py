"""Chapter 6. What does the VCE-O vouch for in this call?

The certificate was issued up to a day ago. Since then a vet may have been withdrawn. The VCE-O is told of that at once,
so with each call it signs a currency statement, with its own key from the trust registry. It says that:

- the evidence it holds now has this digest, and still allows the name to be shown;
- this OSP asked for the call, under this approval by the AP.

It is about one call only, because it holds the digest of that call. Nothing here proves that it is true. It shows who
said so, and that company can be held to it.
"""
from dataclasses import dataclass

from ovc_verify import NotAllowed, Refused
from ovc_verify.signed_call import check_recent
from ovc_verify.signed_message import read_unchecked


@dataclass(frozen=True)
class CallStatement:
    """A currency statement that passed every check. Make one with `read_call_statement`."""
    evidence_digest: str
    osp: str
    approval_id: str


def read_call_statement(message, call, evidence_digest, sender, registry, now, definition):
    """What the VCE-O says of this call. Raises Refused if it is not about this call, or not from this VCE-O.

    call             the `SignedCall`
    evidence_digest  the digest that the VCE-O announced with the call
    definition       a `definitions.Definition` of currency-statement.yaml
    """
    header, _ = read_unchecked(message)
    if header.get("typ") != "ovc-currency+jwt":
        # The VCE-O signs other things with the same key. The type keeps one from passing for another.
        raise Refused("it is not a currency statement")
    said = registry.check_signed_by(sender, message)
    if not {"osp", "authorisationId"} <= said.keys():
        raise NotAllowed("the VCE-O did not say which OSP asked for the call, or under which approval")
    definition.check("CurrencyStatement", said)

    if (said["iss"], said["passport"], said["digest"]) != (sender, call.digest, evidence_digest):
        raise Refused("the currency statement is about something else")
    check_recent(said["iat"], now)
    return CallStatement(said["digest"], said["osp"], said["authorisationId"])
