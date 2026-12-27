"""What a VCE-T does with a call.

A VCE-O announces the call. The VCE-T checks it, and tells the operator which name to show when the phone rings. It then
answers the VCE-O, all within the second or two before the call arrives. Later it may ask for the vets behind the call.

Nothing here knows about web servers. `web` does that part.
"""
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import quote

import httpx

from demo_vce_t.operator import DoesNotAnswer
from ovc_verify import Refused, VetsNeeded
from ovc_verify.call_announcement import CheckedCall, Definitions, Identifiers, check_announcement
from ovc_verify.vets import check_covered, read_vet

VERSION = "v0.21"  # of the definitions that this program follows. It is in every address, ours and the VCE-O's
VETS_WITHIN = 2  # seconds. The VCE-O waits three for the whole answer, and the operator still has to be told


@dataclass
class Heard:
    """A call that was announced here, and what became of it."""
    call_id: str
    sender: str
    calling: str  # as announced. Only a call that was checked shows that it is true
    at: datetime
    checked: CheckedCall | None = None  # None if it was refused
    logo: bytes | None = None  # the picture, if there is one and it passed its check
    result: str = ""


@dataclass(frozen=True)
class Evidence:
    """The vets behind a call. `problem` says what they do not cover, or is None."""
    good: list
    refused: list  # [(vetter, why)]
    problem: str | None


@dataclass
class VceT:
    id: str  # our own identifier in the trust registry
    network: str  # the operator that we serve, by its identifier
    trust: object  # `trust.Trust`
    operator: object  # `operator.Operator`
    logos: object  # `logo.Logos`
    http: httpx.Client  # it has our own certificate, by which the others know us
    definitions: Definitions
    vet_definition: object  # a `definitions.Definition` of account-and-evidence-store.yaml
    identifiers: Identifiers = Identifiers()
    clock: object = lambda: datetime.now(timezone.utc)
    calls: list = field(default_factory=list)
    _seen: dict = field(default_factory=dict)
    _vets: dict = field(default_factory=dict)  # {(VCE-O, AP): (digest of the evidence, its good vets)}
    _one_at_a_time: object = field(default_factory=threading.Lock)

    def announce(self, sent, sender):
        """What to tell the VCE-O about the call that it announced. Raises Refused if a check fails, and `DoesNotAnswer` if the
        operator is silent. In every case the call itself goes on, with or without the name."""
        if sent.get("network") != self.network:
            raise Refused("this VCE-T does not serve that network")
        if "certificate" not in sent:
            return "plain_no_evidence"  # another VCE-T might hold it from an earlier call. This one keeps none

        heard = Heard(sent["callId"], sender, sent["calling"], self.clock())
        self.calls.append(heard)
        try:
            heard.checked = self.check(sent, sender)
            heard.logo = self.logos.get(heard.checked.call.logo)
            shown = self.operator.show(heard.checked, heard.logo)
        except Refused as why:
            heard.result = f"refused: {why}"
            if isinstance(why, VetsNeeded):
                return "plain_no_evidence"
            raise
        except DoesNotAnswer:
            heard.result = "no name: the operator did not answer"
            raise
        heard.result = "the operator took the name" if shown else "no name: the operator did not take it"
        return "branded" if shown else "plain_approval_pending"

    def check(self, sent, sender):
        whose = sender, sent["apId"]
        digest, vets = self._vets.get(whose, (None, ()))
        try:
            return self._check(sent, sender, vets if digest == sent["digest"] else ())
        except VetsNeeded:
            pass
        # This VCE-O issues its own certificates, so we look at the vets ourselves before we show a name.
        began = time.monotonic()
        vets = self.fetch_vets(sent, sender)
        self._vets[whose] = sent["digest"], vets
        if time.monotonic() - began > VETS_WITHIN:
            raise VetsNeeded("the vets came too late for this call")
        return self._check(sent, sender, vets)

    def _check(self, sent, sender, vets):
        registry, roots = self.trust.current()
        return check_announcement(
            sent, sender, self.id, registry, roots, self.clock(), self.definitions, self.is_new, self.identifiers, vets)

    def fetch_vets(self, sent, sender):
        """The good vets behind a call that passed every other check."""
        try:
            evidence = self._evidence(sender, sent["callId"].rpartition(":")[2], timeout=VETS_WITHIN)
        except (Refused, httpx.HTTPError) as why:
            raise VetsNeeded(f"the vets could not be had: {why}") from None
        if evidence["digest"] != sent["digest"]:
            raise VetsNeeded("the VCE-O gave the vets of other evidence")
        return self.read_vets(evidence["material"]["vets"], sent["apId"])[0]

    def is_new(self, text, until):
        """Whether this call was not announced before. The lock makes looking and keeping one step."""
        with self._one_at_a_time:
            now = self.clock()
            self._seen = {held: end for held, end in self._seen.items() if end > now}
            if text in self._seen:
                return False
            self._seen[text] = until
            return True

    def report(self, sent, sender, outcome):
        """Tells the VCE-O what the operator did, after the answer. The VCE-O passes it on to the company that called."""
        digest = sent["callId"].rpartition(":")[2]
        self.http.post(f"{self.address(sender)}/calls/{digest}/report", json={
            "callId": sent["callId"], "outcome": "network_accepted" if outcome == "branded" else "refused",
            "at": self.clock().isoformat(), "network": self.network, "vceT": self.id})

    def ask_for_evidence(self, heard):
        """The vets behind a call that passed. The VCE-O gives them only while the call is current, and only to us."""
        evidence = self._evidence(heard.sender, heard.checked.call.digest)
        return self.check_evidence(evidence["material"]["vets"], heard.checked)

    def _evidence(self, sender, call_digest, **limits):
        reply = self.http.get(f"{self.address(sender)}/passports/{quote(call_digest)}/evidence", **limits)
        if reply.status_code != 200:
            raise Refused(f"the VCE-O gave no evidence: it answered {reply.status_code}")
        answer = reply.json()
        if answer["passportDigest"] != call_digest:
            raise Refused("the evidence is about another call")
        return answer["evidence"]

    def read_vets(self, vets, ap_id):
        """The good ones, and [(vetter, why)] for the rest. Each is checked by itself, so that a bad one does not hide the good."""
        registry, _ = self.trust.current()
        good, refused = [], []
        for each in vets:
            try:
                good.append(read_vet(each["signature"], each["vetter"], ap_id, registry, self.clock(), self.vet_definition))
            except Refused as why:
                refused.append((each["vetter"], str(why)))
        return good, refused

    def check_evidence(self, vets, checked):
        good, refused = self.read_vets(vets, checked.certificate.ap_id)
        try:
            check_covered(good, checked.call)
        except Refused as why:
            return Evidence(good, refused, str(why))
        return Evidence(good, refused, None)

    def address(self, party_id):
        """Where to reach a party. It comes from the trust registry and never from a message, which could send us anywhere."""
        registry, _ = self.trust.current()
        party = registry.parties.get(party_id)
        if party is None:
            raise Refused("the trust registry has no address for the party")
        return party.address(VERSION)
