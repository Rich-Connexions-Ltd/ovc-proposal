"""Version 0.2.0 of the two CAMARA APIs, against their published definitions. The operator is played here."""
import json
import pathlib
import uuid

import httpx
import pytest

import call_kit as kit
from call_kit import CALLING, NAME
from demo_vce_t.operator_with_logos import OperatorWithLogos
from example_call import EXAMPLE, check
from ovc_verify.definitions import Definition

PUBLISHED = pathlib.Path(__file__).parents[1] / "api/third-party"
DEFINITION = Definition(PUBLISHED / "camara-brand-registration-0.2.0.yaml")
CALLS = Definition(PUBLISHED / "camara-verified-caller-0.2.0.yaml")
ANOTHER = b"another picture"


class Network:
    """An operator that keeps records and says what status each has. `improper`: the addresses of logos that it refuses."""

    def __init__(self):
        self.records, self.asked, self.placed, self.status, self.improper, self.takes = {}, [], [], "active", set(), True
        self.ours = OperatorWithLogos("https://operator.example", "token", 44, httpx.Client(transport=httpx.MockTransport(self.answer)),
                                      clock=lambda: kit.NOW, place_logo=self.place)

    def place(self, image, digest):
        self.placed.append(image)
        return f"https://ims.operator.example/{len(self.placed)}.png;purpose=icon" if self.takes else None

    def answer(self, request):
        path, body = request.url.path, json.loads(request.content or b"null")
        self.asked.append((request.method, path))
        if path == "/verified-caller/v0.2/pre-announce":
            CALLS.check("CreatePreAnnouncementRequest", body)
            assert set(body) <= {"callingParticipant", "calledParticipant", "strategy", "timeToLive", "registrationId", "dynamicDisplayName"}
            return httpx.Response(201 if body["registrationId"] in self.records else 404)
        assert path.startswith("/brand-registration/v0.2/registrations")
        key = path.split("/")[-1]
        if request.method == "DELETE":
            return httpx.Response(204 if self.records.pop(key, None) else 404)
        if request.method in ("POST", "PUT"):
            DEFINITION.check("CreateOrUpdateRegistrationRequest", body)
            allowed = {"phoneNumber", "displayName", "displayAsset", "customerId", "verifyCallerAction", "terminatingCountryCode"}
            assert set(body) <= allowed, "it refuses what is not in the definition"
            if body.get("displayAsset") in self.improper:
                return httpx.Response(422)
            key = str(uuid.uuid4()) if request.method == "POST" else key
            self.records[key] = {**body, "registrationId": key}
        if key not in self.records:
            return httpx.Response(404)
        record = {**self.records[key], **({"status": self.status} if self.status else {})}
        DEFINITION.check("RegistrationRecord", record)
        return httpx.Response(201 if request.method == "POST" else 200, json=record)

    def assets(self):
        return [record.get("displayAsset") for record in self.records.values()]

    def announced(self):
        return sum(path.endswith("/pre-announce") for _, path in self.asked)


def call(image=kit.LOGO, seconds=0):
    digest = lambda raw: "sha256-" + kit.base64url(kit.sha256(raw))
    if image is None:
        return check(EXAMPLE.announcement(passport={"iat": kit.IAT - seconds}))
    permitted = kit.limits_extension(["rcd", "rcdi"], {"rcd": [kit.compact(kit.shown(logo=True))], "rcdi": [kit.compact(kit.digests(image=image))]})
    return check(EXAMPLE.announcement(certificate={"extensions": {"1.3.6.1.5.5.7.1.33": permitted}}, approval={"terms": {"logo": digest(image)}},
                                      passport={"logo": True, "rcdi": kit.digests(image=image), "iat": kit.IAT - seconds}))


@pytest.fixture
def network():
    return Network()


def test_the_operator_gets_the_picture_and_then_its_own_address_for_it(network):
    assert network.ours.show(call(), kit.LOGO) and network.ours.show(call(seconds=1), kit.LOGO)
    [record] = network.records.values()
    assert (record["phoneNumber"], record["displayName"], record["displayAsset"]) == (CALLING, NAME, "https://ims.operator.example/1.png;purpose=icon")
    assert network.placed == [kit.LOGO] and network.announced() == 2, "it is given each picture once"
    assert kit.LOGO_AT not in str(network.records), "the address in the call is not passed on"


def test_the_name_is_shown_only_for_calls_that_are_announced(network):
    network.ours.show(call(), kit.LOGO)
    [record] = network.records.values()
    assert record["verifyCallerAction"] == "DO_NOT_BRAND", "without it, every call from the number would show the name"
    assert network.asked[-1] == ("POST", "/verified-caller/v0.2/pre-announce")


def test_a_logo_that_changes_or_goes_changes_the_record(network):
    network.ours.show(call(), kit.LOGO)
    network.ours.show(call(ANOTHER, 1), ANOTHER)
    assert network.assets() == ["https://ims.operator.example/2.png;purpose=icon"]
    assert network.ours.show(call(seconds=2), None), "its picture could not be had"
    assert network.assets() == [None]


def test_without_a_way_to_give_the_picture_the_name_is_shown_alone(network):
    network.ours.place_logo = None
    assert network.ours.show(call(), kit.LOGO) and network.assets() == [None]


def test_an_operator_that_takes_no_picture_or_fails_shows_the_name_alone(network):
    network.takes = False
    assert network.ours.show(call(), kit.LOGO) and network.assets() == [None]

    def fails(*_):
        raise OSError
    network.ours.place_logo = fails
    assert network.ours.show(call(seconds=1), kit.LOGO) and network.assets() == [None]


def test_a_logo_that_the_operator_finds_improper_leaves_the_name_and_is_not_tried_again(network):
    network.improper = {"https://ims.operator.example/1.png;purpose=icon"}
    assert network.ours.show(call(), kit.LOGO) and network.assets() == [None]
    before = len(network.asked)
    assert network.ours.show(call(seconds=1), kit.LOGO) and len(network.asked) == before + 1


@pytest.mark.parametrize("status", ["pending", "inactive", "expired"])
def test_a_record_that_is_not_active_shows_nothing_until_it_is(network, status):
    network.status = status
    assert not network.ours.show(call(), kit.LOGO) and network.announced() == 0
    network.status = "active"
    assert network.ours.show(call(seconds=1), kit.LOGO) and network.announced() == 1
    before = len(network.asked)
    network.ours.show(call(seconds=2), kit.LOGO)
    assert len(network.asked) == before + 1, "it does not ask again"


def test_an_operator_that_gives_no_status_approves_nothing_beforehand(network):
    network.status = None
    assert network.ours.show(call(), kit.LOGO)


def test_a_waiting_record_that_the_operator_lost_is_made_again(network):
    network.status = "pending"
    network.ours.show(call(), kit.LOGO)
    network.records.clear()
    network.status = "active"
    assert network.ours.show(call(seconds=1), kit.LOGO) and len(network.records) == 1
