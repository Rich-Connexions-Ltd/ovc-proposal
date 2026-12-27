"""How to check a verified call in Open Verifiable Communications: who took part, what they signed, and who vouched for whom.

Read the modules in this order. Each one uses only those before it.

1. `signed_message`     is this message the one that this key signed?
2. `certificates`       may this certificate be used for this purpose?
3. `trust_registry`     who takes part, and what may each party do?
4. `call_certificate`   which numbers and names may this key sign calls for?
5. `signed_call`        what does the call say, and does its certificate permit that?
6. `call_statement`     what does the VCE-O vouch for in this call?
7. `signed_approval`    did the AP approve the OSP that asked for the call?
8. `call_announcement`  all of these in order: may the name be shown?
9. `vets`               who checked the company, the number and the name?

`definitions`, `der` and `countries` are small helpers.
"""


class Refused(Exception):
    """A check failed. The text says which, in words fit for a log. Nothing from the refused message may be used."""


class VetsNeeded(Refused):
    """The VCE-O issued the call certificate itself, and the vets that you gave do not cover the call. Ask the VCE-O for the vets
    and check again with them. If they do not cover it either, the call goes on without a name."""


class NotAllowed(Refused):
    """The message may be genuine, but nothing shows that this party may do this. A service answers 403 to it, and 422 to the rest."""
