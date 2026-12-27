"""How the name gets to the operator of the phone that is called.

Every network has its own way. This one uses two CAMARA APIs: Brand Registration keeps a record of a number and the name to
show for it, and Verified Caller announces that a call from that number is about to come. To serve another network, write
another class with a method `show`.

**When does a record go?** Nobody tells a VCE-T that a company has given up a number. So a record lasts as long as the last
certificate that we saw for it, a day at most. It goes earlier if a newer certificate gives the number to another company.
"""
import threading
from dataclasses import dataclass
from datetime import datetime, timezone

import httpx


class DoesNotAnswer(Exception):
    """The operator is silent, or something is wrong at its end."""


@dataclass
class Record:
    """What the operator holds for a number."""
    id: str  # the operator's own
    ap_id: str
    name: str
    issued: datetime  # when the newest certificate for it was issued
    until: datetime  # when the last certificate for it ends
    asset: str | None = None  # the logo, as `operator_with_logos` names it. None in this version


class Operator:
    """Speaks version 0.1.0 of both APIs, which shows a name and no logo."""
    records_at = "/brand-registration/v0.1/registrations"
    calls_at = "/verified-caller/v0.1/pre-announce"

    def __init__(self, address, token, country_code, http, clock=lambda: datetime.now(timezone.utc)):
        """country_code: where the calls end, as a number such as 44. http: a client without our certificate, because the
        operator knows us by the token."""
        self.address, self.country_code, self.http, self.clock = address.rstrip("/"), country_code, http, clock
        self.headers = {"authorization": f"Bearer {token}"}
        self.records, self._one_at_a_time = {}, threading.RLock()  # {number: Record}

    def show(self, checked, logo):
        """Whether the operator will show the name of this `CheckedCall` when it comes.

        logo: the picture as bytes, already checked, or None. This version of the API has no field for it, so the phone shows
        the name alone. `operator_with_logos` has one.
        """
        call, asset = checked.call, self.asset(checked.call.logo, logo)
        record = self._ready(checked, asset)
        status = record and self._announce(call, record)
        if status == 404:  # the operator has lost its records, so we make this one again
            self._forget(call.calling, record)
            record = self._ready(checked, asset)
            status = record and self._announce(call, record)
        return status in (201, 204)

    def asset(self, logo, image):
        """What the operator calls this logo, or None to show the name alone."""
        return None

    def _announce(self, call, record):
        another = {"dynamicDisplayName": call.name} if call.name != record.name else {}
        return self._ask("POST", self.calls_at, {
            "callingParticipant": call.calling, "calledParticipant": call.called, "strategy": "BRAND_DISPLAY", "timeToLive": 60,
            "registrationId": record.id, **another}).status_code

    def _ready(self, checked, asset):
        """The operator's record for this call, made or changed if need be. None if the operator does not take it."""
        call, certificate = checked.call, checked.certificate
        issued, until = certificate.certificate.not_valid_before_utc, certificate.certificate.not_valid_after_utc
        body = {"phoneNumber": call.calling, "displayName": call.name, "customerId": certificate.ap_id,
                "verifyCallerAction": "DO_NOT_BRAND", "terminatingCountryCode": self.country_code,
                **({"displayAsset": asset} if asset else {})}
        with self._one_at_a_time:
            self.tidy()
            self._take_from_others(certificate, issued)

            record = self.records.get(call.calling)
            if record and record.ap_id == certificate.ap_id:
                record.issued, record.until = max(record.issued, issued), max(record.until, until)
                if record.name in certificate.shown_names() and record.asset == asset:
                    return record  # a call under another of the names says so when it is announced
                reply = self._ask("PUT", f"{self.records_at}/{record.id}", body)
                if reply.status_code == 200:
                    record.name, record.asset = call.name, asset
                    return record
                if reply.status_code != 404:
                    return None
                del self.records[call.calling]  # the operator has lost it, so we make it again

            # If another company has the number at this operator, by us or by another VCE-T, the operator refuses it here.
            reply = self._ask("POST", self.records_at, body)
            if reply.status_code != 201:
                return None
            self.records[call.calling] = Record(reply.json()["registrationId"], certificate.ap_id, call.name, issued, until, asset)
            return self.records[call.calling]

    def _take_from_others(self, certificate, issued):
        """Removes the records of another company for the numbers that this newer certificate now gives to this one."""
        for number in certificate.numbers:
            record = self.records.get(number)
            if record and record.ap_id != certificate.ap_id and record.issued < issued:
                self.remove(number)

    def remove(self, number):
        """Whether the operator holds no record of ours for the number now. One that could not be removed stays here, to try again."""
        with self._one_at_a_time:
            if number in self.records:
                try:
                    reply = self._ask("DELETE", f"{self.records_at}/{self.records[number].id}")
                except DoesNotAnswer:
                    return False
                if reply.status_code not in (204, 404):
                    return False
                del self.records[number]
            return True

    def tidy(self):
        """Removes the records whose last certificate has ended. Call it every minute or so, because no message tells you to."""
        with self._one_at_a_time:
            for number in [number for number, record in self.records.items() if record.until <= self.clock()]:
                self.remove(number)

    def _forget(self, number, record):
        with self._one_at_a_time:
            if self.records.get(number) is record:
                del self.records[number]

    def _ask(self, method, path, body=None):
        try:
            return self.http.request(method, self.address + path, json=body, headers=self.headers)
        except httpx.HTTPError:
            raise DoesNotAnswer from None
