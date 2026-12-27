"""The same for an operator that takes logos, by version 0.2.0 of both APIs (November 2026).

A record there may have a `displayAsset`: an address for the logo. The definition calls it "a logical identifier inside the
service provider's network", which other programs may not be able to fetch. So we do not pass on the address in the call.
The operator could not be expected to fetch it, and if it did, nothing would show that it got the picture that we checked.

**The operator needs our copy of the picture first, and gives us its own address for it.** The API does not say how. That is
between the two companies, so you pass in a function that does it: `place_logo`. Without one, the name is shown alone.

What else Brand Registration 0.2.0 leaves open, and what we do meanwhile:

- **It has no field for a digest.** Whether the picture at the operator is the one that we checked, and stays so, rests on
  the operator.
- **An operator that shows no logos may pass over the field in silence.** We cannot tell whether the phone showed one.
- **A record has one logo, and announcing a call cannot change it.** A company with a logo for each name makes us change the
  record between calls. Two calls from one number at the same moment could then both show the later logo.
- **It does not say whether an active record waits for approval again when its logo changes.** If the operator answers that it
  does, the calls go without a name until it is approved.

Each call still has to be announced. Our records say `DO_NOT_BRAND`, and with that the operator shows the name only for calls
announced through Verified Caller. Without it, every call from the number would show the name, also one that nobody checked.
Brand Registration does not say which version of Verified Caller goes with it. We use the one published with it, also 0.2.0.
That version can show a reason for the call too. We send none, because `ovc_verify` does not check one.
"""
import logging

from demo_vce_t.operator import Operator

log = logging.getLogger("operator")


class OperatorWithLogos(Operator):
    records_at = "/brand-registration/v0.2/registrations"
    calls_at = "/verified-caller/v0.2/pre-announce"

    def __init__(self, *known, place_logo=None, **more):
        """place_logo: gives the operator a picture, and returns the operator's own address for it, or None if it takes none:
        place_logo(image, digest). It is asked once for each picture."""
        super().__init__(*known, **more)
        self.place_logo, self.placed = place_logo, {}  # {digest: the operator's address}
        self.improper = set()  # the operator's addresses of logos that it then refused
        self.waiting = set()  # the identifiers of records that the operator has not approved

    def asset(self, logo, image):
        if image is None or self.place_logo is None:
            return None
        if logo.digest not in self.placed:
            try:
                address = self.place_logo(image, logo.digest)
            except Exception:  # it is another company's program, and a logo never decides whether the name is shown
                log.exception("the operator was not given the logo")
                return None
            if address is None:
                return None
            self.placed[logo.digest] = address
        address = self.placed[logo.digest]
        return None if address in self.improper else address

    def _ready(self, checked, asset):
        """The operator may refuse a logo that it finds improper. The name then goes without it."""
        record = super()._ready(checked, asset)
        if record is None and asset:
            log.warning("the operator did not take the record with its logo, so it is tried with the name alone")
            record = super()._ready(checked, None)
            if record:
                self.improper.add(asset)  # so it was the logo, and the next call need not try it again
        return record

    def _announce(self, call, record):
        """A record may have to be approved first. Until then the operator shows nothing, so the call is not announced."""
        if record.id in self.waiting:
            reply = self._ask("GET", f"{self.records_at}/{record.id}")
            if reply.status_code != 200:
                return reply.status_code
            self._note(reply)
        return None if record.id in self.waiting else super()._announce(call, record)

    def _ask(self, method, path, body=None):
        reply = super()._ask(method, path, body)
        if path.startswith(self.records_at) and method in ("POST", "PUT") and reply.status_code in (200, 201):
            self._note(reply)
        return reply

    def _note(self, reply):
        """`status` is optional. An operator that approves nothing beforehand may leave it out."""
        record = reply.json()
        if record.get("status", "active") == "active":
            self.waiting.discard(record["registrationId"])
        else:
            self.waiting.add(record["registrationId"])
