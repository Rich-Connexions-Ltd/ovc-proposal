"""The demonstration VCE-T from end to end, with an operator and a VCE-O that are played here."""
import json
import pathlib
import threading
import time
from datetime import timedelta
from urllib.parse import quote

import httpx
import pytest
from cryptography.hazmat.primitives.serialization import Encoding
from fastapi.testclient import TestClient

import call_kit as kit
from call_kit import AP, CALLING, NAME, NUMBER_VETTER, OSP, OTHER_AP, VCE_O, VETTER
from demo_vce_t.__main__ import build
from demo_vce_t.logo import Logos
from demo_vce_t.trust import every
from demo_vce_t.web import calling_party
from example_call import EXAMPLE
from ovc_verify import Refused
from ovc_verify.definitions import Definition
from ovc_verify.signed_call import Logo
from signing_kit import DAY, DEFINITIONS, NOW, certificate, new_key, revocation_list

EXAMPLE_SETTINGS = pathlib.Path(__file__).parents[1] / "demo_vce_t/settings-example.json"
NUMBER, NAMED = {"type": "number", "value": CALLING}, {"type": "name", "value": NAME}
RECORDS = Definition(DEFINITIONS / "api/third-party/camara-brand-registration-0.1.0.yaml")
CALLS = Definition(DEFINITIONS / "api/third-party/camara-verified-caller-0.1.0.yaml")


class World:
    """Everybody outside the VCE-T. `asked` is what they were asked, as [(method, path, body)]."""

    def __init__(self, folder):
        self.now, self.asked, self.records, self.vets, self.about, self.down = NOW, [], {}, [], None, False
        self.digest, self.fetched, self.pictures = kit.EVIDENCE, [], {kit.LOGO_AT: httpx.Response(200, content=kit.LOGO)}
        self.crl = revocation_list("Example Root", EXAMPLE.signer.root_key)
        self.certificates = {party: self.connects(party) for party in (VCE_O, OSP)}
        (folder / "root.crt").write_bytes(EXAMPLE.signer.root.public_bytes(Encoding.PEM))
        settings = {**json.loads(EXAMPLE_SETTINGS.read_text()), "definitions": str(DEFINITIONS / "api")}
        self.registry = EXAMPLE.signer.sign_list(EXAMPLE.parties)
        self.vce_t, app = build(settings, folder, httpx.Client(transport=httpx.MockTransport(self.party)), httpx.Client(transport=httpx.MockTransport(self.operator)),
                                httpx.Client(transport=httpx.MockTransport(self.picture)))
        self.vce_t.clock = self.vce_t.trust.clock = self.vce_t.operator.clock = lambda: self.now
        self.vce_t.trust.refresh()
        self.client = TestClient(app)

    def connects(self, party):
        """The certificate that a party shows on the connection. The trust registry gets it too."""
        key = new_key()
        shown = certificate(party, key, party, key)
        EXAMPLE.party(party)["certificates"] = [kit.base64url(kit.sha256(shown.public_bytes(Encoding.DER)))]
        return shown

    def party(self, request):
        self.asked.append((request.method, request.url.path, json.loads(request.content or b"null")))
        if request.url.path.endswith("/trust-registry"):
            return httpx.Response(200, text=self.registry)
        if request.url.path.endswith("/revoked-certificates"):
            return httpx.Response(200, content=self.crl)
        if request.url.path.endswith("/report"):
            return httpx.Response(204)
        if not self.vets:
            return httpx.Response(410)
        return httpx.Response(200, json={"passportDigest": self.about or request.url.path.split("/")[-2], "evidence": {"digest": self.digest, "status": "vetted", "material": {
            "vets": [{"kind": "identity", "vetter": vetter, "vettedAt": "2027-02-01T00:00:00Z", "jurisdiction": "GB", "signature": vet} for vetter, vet in self.vets]}}})

    def picture(self, request):
        self.fetched.append(str(request.url))
        assert "x-forwarded-client-cert" not in request.headers
        return self.pictures.get(str(request.url)) or httpx.Response(404)

    def operator(self, request):
        """It keeps one record for each number, as CAMARA has it."""
        if self.down:
            raise httpx.ConnectError("down")
        body, name = json.loads(request.content or b"null"), request.url.path.split("/")[-1]
        self.asked.append((request.method, request.url.path, body))
        assert request.headers["authorization"] == "Bearer ask the operator"
        if request.url.path.endswith("/pre-announce"):
            CALLS.check("CreatePreAnnouncementRequest", body)
            return httpx.Response(201 if body["registrationId"] in self.records else 404)
        if body:
            RECORDS.check("CreateOrUpdateRegistrationRequest", body)
        if request.method == "POST":
            if any(held["phoneNumber"] == body["phoneNumber"] for held in self.records.values()):
                return httpx.Response(409)
            self.records[f"r{len(self.asked)}"] = body
            return httpx.Response(201, json={"registrationId": f"r{len(self.asked)}"})
        if name not in self.records:
            return httpx.Response(404)
        if request.method == "PUT":
            self.records[name] = body
            return httpx.Response(200, json={})
        del self.records[name]
        return httpx.Response(204)

    def announce(self, sent, by=VCE_O, headers=None):
        shown = quote(self.certificates[by].public_bytes(Encoding.PEM).decode()) if by else ""
        return self.client.post("/v0.21/call-requests", json=sent, headers=headers if headers is not None else {"x-forwarded-client-cert": f'Hash=1;Cert="{shown}"'})

    def names(self):
        return [held["displayName"] for held in self.records.values()]


@pytest.fixture
def world(tmp_path):
    return World(tmp_path)


def later(seconds):
    """A second call, a little after the first."""
    return {"passport": {"iat": kit.IAT - seconds}}


def test_a_good_call_reaches_the_operator_and_the_vce_o_is_told(world):
    reply = world.announce(EXAMPLE.announcement())
    assert (reply.status_code, reply.json()["outcome"]) == (200, "branded")
    Definition(DEFINITIONS / "api/proposals/vce-t.yaml").check("VceCallResponse", reply.json())
    (_, _, record), (_, path, call), (_, reported, report) = world.asked[-3:]
    assert (record["phoneNumber"], record["displayName"], record["customerId"]) == (CALLING, NAME, AP)
    assert path.endswith("/pre-announce") and (call["callingParticipant"], call["calledParticipant"]) == (CALLING, kit.CALLED)
    assert reported.endswith("/report") and report["outcome"] == "network_accepted"
    Definition(DEFINITIONS / "api/proposals/vce-o.yaml").check("DeliveryReport", report)
    assert world.vce_t.calls[0].result == "the operator took the name"


@pytest.mark.parametrize("wrong, status", [
    ({"passport": {"key": new_key()}}, 422), ({"network": "https://moorland.example"}, 422), ({"calling": "0207"}, 422), ({"digest": None}, 422),
    ({"signedApproval": None}, 403), ({"approval": {"terms": {"names": ["Big Bank"]}}}, 403),
], ids=lambda value: "-".join(value) if isinstance(value, dict) else "")
def test_a_call_that_fails_a_check_never_reaches_the_operator(world, wrong, status):
    before = len(world.asked)
    assert world.announce(EXAMPLE.announcement(**wrong)).status_code == status
    assert len(world.asked) == before


def test_the_same_call_counts_once_until_it_is_too_old_anyway(world):
    sent = EXAMPLE.announcement()
    assert [world.announce(sent).status_code for _ in range(2)] == [200, 422]
    world.now += timedelta(seconds=66)
    assert world.announce(sent).status_code == 422 and world.vce_t.is_new("another", world.now) and len(world.vce_t._seen) == 1


def test_a_call_without_a_certificate_goes_on_without_a_name(world):
    sent = EXAMPLE.announcement()
    del sent["certificate"]
    assert world.announce(sent).json()["outcome"] == "plain_no_evidence" and world.names() == []


def test_an_announcement_that_is_not_json_is_refused(world):
    shown = quote(world.certificates[VCE_O].public_bytes(Encoding.PEM).decode())
    assert world.client.post("/v0.21/call-requests", content=b"rubbish", headers={"x-forwarded-client-cert": f'Cert="{shown}"'}).status_code == 422


def test_only_a_vce_o_with_its_own_certificate_is_heard(world):
    sent, other = EXAMPLE.announcement(), new_key()
    pem = lambda shown: quote(shown.public_bytes(Encoding.PEM).decode())
    good, stranger = pem(world.certificates[VCE_O]), pem(certificate("Stranger", other, "Stranger", other))
    for value in ("", 'Cert=""', "Hash=1", 'Cert="rubbish"', f'Cert="{stranger}"', f'Cert="{good}",Hash=2;Cert="{good}"'):
        assert world.announce(sent, headers={"x-forwarded-client-cert": value}).status_code == 403, value[:30]
    assert world.announce(sent, headers=[("x-forwarded-client-cert", f'Cert="{good}"')] * 2).status_code == 403
    assert world.announce(sent, headers={}).status_code == 403
    assert world.announce(sent, by=OSP).status_code == 403
    shown = {"x-forwarded-client-cert": f'Cert="{pem(world.certificates[OSP])}"'}
    assert [world.client.get("/v0.21/capabilities", headers=headers).status_code for headers in ({}, shown)] == [403, 403]


def test_a_party_is_known_only_while_its_certificate_is_in_date(world):
    held, header = world.vce_t.trust.registry, [f'Cert="{quote(world.certificates[VCE_O].public_bytes(Encoding.PEM).decode())}"']
    assert calling_party(header, held, NOW).id == VCE_O
    for now in (NOW - 2 * DAY, NOW + 81 * DAY):
        with pytest.raises(Refused, match="outside its dates"):
            calling_party(header, held, now)
    for wrong in ([], header * 2, [f"{header[0]},{header[0]}".replace(",", ";")]):
        with pytest.raises(Refused, match="exactly one"):
            calling_party(wrong, held, NOW)


def test_a_vce_o_can_ask_what_is_offered(world):
    shown = quote(world.certificates[VCE_O].public_bytes(Encoding.PEM).decode())
    [offered] = world.client.get("/v0.21/capabilities", headers={"x-forwarded-client-cert": f'Cert="{shown}"'}).json()
    Definition(DEFINITIONS / "api/proposals/vce-t.yaml").check("NetworkCapabilities", offered)


# ---- The logo
DIGEST = "sha256-" + kit.base64url(kit.sha256(kit.LOGO))


def with_logo(seconds=0, **change):
    return EXAMPLE.announcement(certificate={"logo": True}, passport={"logo": True, "iat": kit.IAT - seconds}, approval={"terms": {"logo": DIGEST}}, **change)


def test_a_logo_is_fetched_once_and_checked_against_what_was_signed(world):
    given = []
    show = world.vce_t.operator.show
    world.vce_t.operator.show = lambda checked, logo: given.append(logo) or show(checked, logo)
    for seconds in range(2):
        assert world.announce(with_logo(seconds)).json()["outcome"] == "branded"
    assert given == [kit.LOGO] * 2 == [heard.logo for heard in world.vce_t.calls] and world.fetched == [kit.LOGO_AT]


def slow():
    for _ in range(20):
        time.sleep(0.02)
        yield b"x"


@pytest.mark.parametrize("found, why", [
    (httpx.Response(200, content=kit.LOGO + b"!"), "not the logo that was signed for"),
    (httpx.Response(200, content=b"x" * (50 * 1024 + 1)), "too large"),
    (httpx.Response(302, headers={"location": "https://elsewhere.example/1.png"}), "answered 302"),
    (httpx.Response(404), "answered 404"),
    (httpx.Response(200, content=slow()), "too long"),
], ids=["another picture", "too large", "sent elsewhere", "nothing", "too slow"])
def test_a_logo_that_cannot_be_shown_leaves_the_name(world, monkeypatch, caplog, found, why):
    if why == "too long":
        monkeypatch.setattr("demo_vce_t.logo.LONGEST", 0.1)
    world.pictures[kit.LOGO_AT] = found
    assert world.announce(with_logo()).json()["outcome"] == "branded" and world.names() == [NAME]
    assert world.vce_t.calls[0].logo is None and why in caplog.text
    world.pictures[kit.LOGO_AT] = httpx.Response(200, content=kit.LOGO)
    world.announce(with_logo(1))
    assert world.vce_t.calls[1].logo == kit.LOGO, "it is asked for again"


def test_a_logo_is_not_fetched_for_a_call_that_is_refused(world):
    assert world.announce(with_logo(signedApproval=None)).status_code == 403 and world.fetched == []


def test_a_logo_comes_from_a_secure_address_only_and_not_all_are_kept(caplog):
    pictures = Logos(httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(200, content=request.url.path.encode()))), keep=2)
    logo = lambda path, scheme="https": Logo(f"{scheme}://vceo.example{path}", kit.base64_digest(path.encode()))
    assert pictures.get(logo("/1", "http")) is None and "not https" in caplog.text
    assert pictures.get(None) is None
    assert [pictures.get(logo(f"/{n}")) for n in range(3)] == [b"/0", b"/1", b"/2"] and list(pictures.held.values()) == [b"/1", b"/2"]


# ---- The operator's records
def test_a_record_is_used_again_and_made_again_if_the_operator_lost_it(world):
    assert world.announce(EXAMPLE.announcement()).json()["outcome"] == "branded"
    assert world.announce(EXAMPLE.announcement(**later(1))).json()["outcome"] == "branded"
    assert sum(path.endswith("/registrations") for _, path, _ in world.asked) == 1
    world.records.clear()
    assert world.announce(EXAMPLE.announcement(**later(2))).json()["outcome"] == "branded" and world.names() == [NAME]


def test_a_second_permitted_name_goes_with_the_call_and_a_new_one_changes_the_record(world):
    both, terms = [NAME, "Example Repairs"], {"terms": {"names": [NAME, "Example Repairs"]}}
    repairs = {"passport": {"rcd": kit.shown("Example Repairs")}, "brand": "Example Repairs", "approval": terms}
    world.announce(EXAMPLE.announcement())
    world.announce(EXAMPLE.announcement(certificate={"names": both}, **repairs))
    assert world.names() == [NAME] and [body for _, path, body in world.asked if path.endswith("/pre-announce")][-1]["dynamicDisplayName"] == "Example Repairs"
    repairs["passport"]["iat"] = kit.IAT - 1
    world.announce(EXAMPLE.announcement(certificate={"names": both[1:]}, **repairs))
    assert world.names() == ["Example Repairs"]


def test_a_number_that_moves_takes_the_record_with_it(world):
    moved = lambda start: EXAMPLE.announcement(certificate={"ap": OTHER_AP, "start": start}, apId=OTHER_AP, approval={"terms": {"apId": OTHER_AP}}, **later(1 if start < NOW - DAY / 24 else 2))
    world.announce(EXAMPLE.announcement())
    assert world.announce(moved(NOW - timedelta(hours=2))).json()["outcome"] == "plain_approval_pending", "its certificate is the older one"
    assert world.announce(moved(NOW - timedelta(minutes=1))).json()["outcome"] == "branded"
    assert [held["customerId"] for held in world.records.values()] == [OTHER_AP]


def test_a_record_goes_when_its_last_certificate_ends(world):
    world.announce(EXAMPLE.announcement())
    world.now += timedelta(hours=22)
    world.vce_t.operator.tidy()
    assert world.names() == [NAME]
    world.now, world.down = world.now + timedelta(hours=1), True
    world.vce_t.operator.tidy()
    world.down = False
    assert world.names() == [NAME] and CALLING in world.vce_t.operator.records, "it is tried again"
    world.vce_t.operator.tidy()
    assert world.names() == [] and not world.vce_t.operator.records


def test_an_operator_that_is_silent_means_no_name(world):
    world.down = True
    assert world.announce(EXAMPLE.announcement()).status_code == 503


# ---- The vets behind a call
def test_the_vets_of_another_call_are_refused(world):
    world.announce(EXAMPLE.announcement())
    world.vets, world.about = [(VETTER, EXAMPLE.vet())], kit.EVIDENCE
    with pytest.raises(Refused, match="about another call"):
        world.vce_t.ask_for_evidence(world.vce_t.calls[0])


def test_a_party_without_an_address_in_the_trust_registry_is_not_contacted(world):
    for party in ("https://nobody.example", OSP):
        with pytest.raises(Refused, match="no address"):
            world.vce_t.address(party)


def test_the_vets_behind_a_call_can_be_asked_for(world):
    world.announce(EXAMPLE.announcement())
    [heard] = world.vce_t.calls
    with pytest.raises(Refused, match="answered 410"):
        world.vce_t.ask_for_evidence(heard)
    world.vets = [(VETTER, EXAMPLE.vet()), (NUMBER_VETTER, EXAMPLE.vet(NUMBER)), (VETTER, EXAMPLE.vet(NAMED, sub=OTHER_AP))]
    found = world.vce_t.ask_for_evidence(heard)
    assert ([vet.about for vet in found.good], found.refused) == (["identity", "number"], [(VETTER, "the vet is about another company")])
    assert found.problem == "no good vet covers the name"
    world.vets.append((VETTER, EXAMPLE.vet(NAMED)))
    assert world.vce_t.ask_for_evidence(heard).problem is None


# ---- A VCE-O that issues its own certificates.
@pytest.fixture
def own_issuer(world):
    change = EXAMPLE.own_issuer()
    world.registry = EXAMPLE.signer.sign_list([{**party, **(change.get(party["id"]) or {})} for party in EXAMPLE.parties if change.get(party["id"], {}) is not None])
    world.vce_t.trust.refresh()
    world.vets = [(VETTER, EXAMPLE.vet()), (NUMBER_VETTER, EXAMPLE.vet(NUMBER)), (VETTER, EXAMPLE.vet(NAMED))]
    return world


def asked_for_vets(world):
    return sum(path.endswith("/evidence") for _, path, _ in world.asked)


def test_the_vets_are_fetched_before_the_name_is_shown_and_kept_while_the_digest_stays(own_issuer):
    world, new = own_issuer, kit.EVIDENCE[::-1]
    for seconds in range(2):
        assert world.announce(EXAMPLE.announcement(**later(seconds))).json()["outcome"] == "branded"
    assert asked_for_vets(world) == 1 and world.names() == [NAME]
    world.digest, world.vets = new, world.vets[:2]
    assert world.announce(EXAMPLE.announcement(digest=new, statement={"digest": new}, **later(2))).json()["outcome"] == "plain_no_evidence"
    assert asked_for_vets(world) == 2


def test_a_name_that_the_vce_o_added_without_a_new_digest_is_not_shown(own_issuer):
    own_issuer.announce(EXAMPLE.announcement())
    sent = EXAMPLE.announcement(certificate={"names": ["Big Bank"]}, passport={"rcd": kit.shown("Big Bank")}, brand="Big Bank", approval={"terms": {"names": ["Big Bank"]}})
    assert own_issuer.announce(sent).json()["outcome"] == "plain_no_evidence" and own_issuer.names() == [NAME]


@pytest.mark.parametrize("spoil", ["none", "other evidence", "another call", "too late"])
def test_vets_that_cannot_be_had_in_time_mean_no_name(own_issuer, monkeypatch, spoil):
    if spoil == "none":
        own_issuer.vets = []
    if spoil == "other evidence":
        own_issuer.digest = kit.EVIDENCE[::-1]
    if spoil == "another call":
        own_issuer.about = kit.EVIDENCE
    if spoil == "too late":
        monkeypatch.setattr("demo_vce_t.vce_t.VETS_WITHIN", -1)
    assert own_issuer.announce(EXAMPLE.announcement()).json()["outcome"] == "plain_no_evidence" and own_issuer.names() == []


def test_vets_are_not_fetched_if_somebody_else_issued_the_certificate(world):
    assert world.announce(EXAMPLE.announcement()).json()["outcome"] == "branded" and asked_for_vets(world) == 0


# ---- The trust registry
def test_a_bad_list_does_not_replace_a_good_one(world):
    held = world.vce_t.trust.registry
    world.registry, world.crl = "rubbish", b"rubbish"
    world.vce_t.trust.refresh()
    assert world.vce_t.trust.registry is held and world.announce(EXAMPLE.announcement()).status_code == 200


def test_a_call_signing_ca_that_is_revoked_stops_the_next_call(world):
    world.crl = revocation_list("Example Root", EXAMPLE.signer.root_key, [EXAMPLE.ca])
    world.vce_t.trust.refresh()
    reply = world.announce(EXAMPLE.announcement())
    assert reply.status_code == 422 and "has revoked" in reply.json()["detail"]


def test_no_name_is_shown_while_no_trust_registry_is_held(world):
    world.vce_t.trust.registry = None
    assert world.announce(EXAMPLE.announcement()).status_code == 403


def test_a_job_that_fails_is_tried_again():
    tries, twice = [], threading.Event()

    def job():
        tries.append(1)
        if len(tries) == 2:
            twice.set()
        raise ValueError
    stop = every(0.01, job)
    assert twice.wait(5)
    stop.set()
