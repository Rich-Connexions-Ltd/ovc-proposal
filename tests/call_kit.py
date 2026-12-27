"""Makes an announced call, right or with one thing wrong. Like signing_kit, it shares no code with `ovc_verify`.

`Example().announcement()` is a good one. Each argument changes one thing before it is signed, so that the signatures stay
good and only the check under test can refuse it.
"""
import base64
import copy
import hashlib
import json
from datetime import datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from signing_kit import CALLS, DAY, DEFINITIONS, NOW, Signer, base64url, certificate, new_key, sign

AP, OTHER_AP = "EUID:GBCH.01234567", "EUID:GBCH.98765430"
CALLING, CALLED, NAME = "+442079460101", "+447700900123", "Example Trading"
VCE_O, VCE_T, OSP = "https://vceo.example", "https://vcet.example", "https://platform.example"
VETTER, NUMBER_VETTER, ACCOUNTS = "https://vetter.example", "https://numbers.example", "https://accounts.rcnx.example"
EVIDENCE = "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU"
APPROVAL = "3f8a1c52-6d0e-4b7a-9c41-2e5b7d9f0a13"
SITE = "https://accounts.rcnx.example"
NAMES_VCE_O = "2.25.300851923440617528334150236907715183842"
IAT = int(NOW.timestamp())
LOGO = b"the bytes of picture 6"  # its digest has a + and a /, which are the two characters that base64url writes otherwise
LOGO_AT = "https://vceo.example/logos/1.png"


def sha256(raw):
    return hashlib.sha256(raw).digest()


def base64_digest(raw):
    return "sha256-" + base64.b64encode(sha256(raw)).decode().replace("=", "")


def compact(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


# ---- The call certificate
def item(tag, *parts):
    body = b"".join(parts)
    size = bytes([len(body)]) if len(body) < 128 else b"\x83" + len(body).to_bytes(3, "big")
    return bytes([tag]) + size + body


def numbers_extension(numbers, option=0xA2):
    return item(0x30, *(item(option, item(0x16, number[1:].encode())) for number in numbers))


def limits_extension(required, permitted, *more):
    return item(0x30, item(0xA0, item(0x30, *(item(0x16, claim.encode()) for claim in required))),
                item(0xA1, item(0x30, *(item(0x30, item(0x16, claim.encode()), item(0x30, *(item(0x0C, value.encode()) for value in values)))
                                        for claim, values in permitted.items()))), *more)


def shown(text=NAME, logo=False):
    return {"nam": text, **({"icn": LOGO_AT} if logo else {})}


def digests(text=NAME, image=LOGO):
    return {"/nam": base64_digest(json.dumps(text, ensure_ascii=False).encode()), "/icn": base64_digest(image)}


def limits(names, logo=False):
    permitted = {"rcd": [compact(shown(each, logo)) for each in names]}
    if logo:
        permitted["rcdi"] = [compact(digests(each)) for each in names]
    return limits_extension(list(permitted), permitted)


def call_certificate(key, issuer, issuer_key, ap=AP, vce_o=VCE_O, numbers=(CALLING,), names=(NAME,), logo=False, purpose=CALLS,
                     authority=False, start=NOW - timedelta(hours=1), end=NOW + timedelta(hours=23), extensions=None, critical=False):
    """extensions: {identifier: bytes, or None to leave it out}, in place of the good ones."""
    held = {"1.3.6.1.5.5.7.1.26": numbers_extension(numbers), "1.3.6.1.5.5.7.1.33": limits(names, logo),
            NAMES_VCE_O: item(0x0C, vce_o.encode()), **(extensions or {})}
    subject = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_IDENTIFIER, ap)] if ap else [])
    made = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer.subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(start).not_valid_after(end)
            .add_extension(x509.BasicConstraints(ca=authority, path_length=None), critical=True))
    if purpose:
        made = made.add_extension(x509.CertificatePolicies([x509.PolicyInformation(x509.ObjectIdentifier(purpose), None)]), critical=False)
    for identifier, raw in held.items():
        if raw is not None:
            made = made.add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier(identifier), raw), critical=critical and identifier == NAMES_VCE_O)
    return made.sign(issuer_key, hashes.SHA256())


def base64_der(certificate):
    return base64.b64encode(certificate.public_bytes(serialization.Encoding.DER)).decode()


# ---- The passkey
class Passkey:
    def __init__(self, site=SITE):
        self.key, self.site = new_key(), site

    def public_key(self):
        """A COSE key: a map that says EC, ES256, P-256, x and y."""
        point = self.key.public_key().public_numbers()
        return bytes.fromhex("a5010203262001215820") + point.x.to_bytes(32, "big") + bytes.fromhex("225820") + point.y.to_bytes(32, "big")

    def answer(self, terms, kind="webauthn.get", present=0b101):
        """What the passkey signs when a person approves these terms. present: that they were there (1) and verified (4)."""
        written = json.dumps({"type": kind, "challenge": base64url(sha256(terms)), "origin": self.site, "crossOrigin": False}).encode()
        data = sha256(self.site.removeprefix("https://").encode()) + bytes([present]) + (3).to_bytes(4, "big")
        return {"publicKey": base64url(self.public_key()), "rpId": SITE.removeprefix("https://"), "origin": SITE,
                "authenticatorData": base64url(data), "clientDataJSON": base64url(written),
                "signature": base64url(self.key.sign(data + sha256(written), ec.ECDSA(hashes.SHA256())))}


# ---- Everybody who signs something, and what they sign
class Example:
    def __init__(self):
        self.signer, self.keys = Signer(), {party: new_key() for party in (VCE_O, OSP, VETTER, NUMBER_VETTER, ACCOUNTS)}
        self.ca_key, self.ap_key, self.passkey = new_key(), new_key(), Passkey()
        self.ca = self.ca_certificate()
        self.parties = copy.deepcopy(json.loads((DEFINITIONS / "examples/00-trust-registry-payload.json").read_text())["parties"])
        for party in self.parties:
            if party["id"] in self.keys:
                point = self.keys[party["id"]].public_key().public_numbers()
                party["signingKeys"] = [{"kty": "EC", "crv": "P-256", **{c: base64url(getattr(point, c).to_bytes(32, "big")) for c in "xy"}}]
            if "call-signing-ca" in party["roles"]:
                self.call_signing_ca = party["id"]
                party["issuingCertificates"] = [base64url(sha256(self.ca.public_bytes(serialization.Encoding.DER)))]

    def party(self, party_id):
        return next(party for party in self.parties if party["id"] == party_id)

    def own_issuer(self):
        """What to change in the trust registry so that the VCE-O is its own Call-Signing CA."""
        return {VCE_O: {"roles": ["vce-o", "call-signing-ca"], "issuingCertificates": self.party(self.call_signing_ca)["issuingCertificates"]}, self.call_signing_ca: None}

    def ca_certificate(self, purpose=CALLS, authority=True, **change):
        return certificate("Example Call-Signing CA", self.ca_key, "Example Root", self.signer.root_key, purpose, authority=authority, **change)

    def chain(self, issuer=None, issuer_key=None, key=None, **change):
        issuer = issuer or self.ca
        return [base64_der(call_certificate(key or self.ap_key, issuer, issuer_key or self.ca_key, **change)), base64_der(issuer)]

    def passport(self, header=None, key=None, logo=False, **change):
        claims = {"orig": {"tn": CALLING[1:]}, "dest": {"tn": [CALLED[1:]]}, "iat": IAT, "rcd": shown(logo=logo), **({"rcdi": digests()} if logo else {}), **change}
        return sign({k: v for k, v in claims.items() if v is not None}, key or self.ap_key, {"alg": "ES256", "typ": "passport", "ppt": "rcd", **(header or {})})

    def statement(self, signed, /, header=None, key=None, **change):
        said = {"iss": VCE_O, "iat": IAT, "digest": EVIDENCE, "passport": base64url(sha256(signed.encode())), "osp": OSP, "authorisationId": APPROVAL, **change}
        return sign({k: v for k, v in said.items() if v is not None}, key or self.keys[VCE_O], {"alg": "ES256", "typ": "ovc-currency+jwt", **(header or {})})

    def approval(self, header=None, key=None, terms=None, answer=None, passkey=None, altered=None, **change):
        """terms: changes that the passkey signs too. altered: changes made after it had signed. answer: how it answered."""
        agreed = {"apId": AP, "authorisationId": APPROVAL, "osp": OSP, "numbers": [CALLING], "names": [NAME], "expiresAt": "2027-06-01T00:00:00Z", "nonce": "A" * 43, **(terms or {})}
        agreed = {k: v for k, v in agreed.items() if v is not None}
        given = (passkey or self.passkey).answer(compact(agreed).encode(), **(answer or {}))
        said = {"iss": ACCOUNTS, "iat": IAT - 600, "vceO": VCE_O, "terms": base64url(compact(agreed | (altered or {})).encode()), "passkey": given, **change}
        return sign(said, key or self.keys[ACCOUNTS], {"alg": "ES256", "typ": "ovc-approval+jwt", **(header or {})})

    def announcement(self, certificate=None, passport=None, statement=None, approval=None, **change):
        """The first four: what to change in each. The rest: what to change in the announcement itself. None leaves a field out."""
        signed = self.passport(**(passport or {}))
        sent = {"callId": f"{VCE_O}:{base64url(sha256(signed.encode()))}", "passport": signed, "currencyStatement": self.statement(signed, **(statement or {})),
                "calling": CALLING, "called": CALLED, "network": "https://operator.example", "time": "2027-03-01T10:00:00Z", "apId": AP, "digest": EVIDENCE,
                "certificate": self.chain(**(certificate or {})), "brand": NAME, "signedApproval": self.approval(**(approval or {})), **change}
        return {k: v for k, v in sent.items() if v is not None}

    def vet(self, subject="identity", vetter=None, key=None, **change):
        vetter = vetter or (NUMBER_VETTER if subject != "identity" and subject["type"] == "number" else VETTER)
        said = {"iss": vetter, "sub": AP, "subject": subject, "jurisdiction": "GB", "iat": int((NOW - 30 * DAY).timestamp()), "exp": int((NOW + 60 * DAY).timestamp()), **change}
        return sign(said, key or self.keys[vetter], {"alg": "ES256"})


def at(text):
    return int(datetime.fromisoformat(text).timestamp())
