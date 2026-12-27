"""Chapter 3. Who takes part, and what may each party do?

The trust registry is one signed list. Each entry gives a party's identifier, its roles, its public keys and the jobs it
is accredited for. Every later check rests on it: a signature proves something only if you know whose key made it.

You can get the list from anybody, because its signature protects it. `read_trust_registry` checks it in seven steps:

1. the header is as defined, and carries the certificate of whoever signed the list;
2. a root that you hold certified that signer for signing the trust registry;
3. the signer's key made the signature;
4. the list has the form defined for it;
5. it is in date, and no older than the list you hold;
6. nothing is in two entries;
7. each entry can be used.

**Steps 1 to 6 refuse the whole list.** Go on with the one you hold until that one expires.

**Step 7 skips one entry and keeps the rest.** Such an entry may be right, and your definition out of date. If the whole
list were refused, one new kind of entry would stop every reader that has not been updated.

**A newer list may say things that your definition does not have.** Leave those out and use what remains, because none of
them gives a party anything. There is one exception. Whoever signs names each new limit on a party in `mustUnderstand`.
If that names something you do not know, skip the entry, and never use a part of it: you would miss the limit.
"""
import base64
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec

from ovc_verify import Refused
from ovc_verify.certificates import CLOCK_DIFFERENCE, SIGNS_TRUST_REGISTRY, check_certified, is_authority
from ovc_verify.signed_message import public_key, read_unchecked, verify

LONGEST = timedelta(days=90)  # that a list may last
ONLY_WITH = {"network": "operator", "foreignVceOs": "vce-t", "issuingCertificates": "call-signing-ca"}  # {member: the role that it goes with}


@dataclass(frozen=True)
class Accreditation:
    """Leave to do one job in one country, from a Jurisdictional Policy Administrator."""
    job: str
    country: str
    last_day: date  # in UTC. The accreditation counts until this day is over
    granted_by: str


@dataclass(frozen=True)
class Party:
    id: str  # a web address, compared character by character. Nothing is fetched from it
    name: str  # for people to read. No check uses it
    roles: frozenset
    signing_keys: tuple
    accreditations: tuple
    entry: dict  # all of the entry that the definition names, for everything else in it

    def address(self, version, kind="api"):
        """Where to call the party: the root in its entry and a version that you both speak, such as "v0.21". Without `versions`
        the entry has the whole address, and nothing is added."""
        root = self.entry.get("endpoints", {}).get(kind)
        if root is None or version not in self.entry.get("versions", [version]):
            raise Refused("the trust registry has no address for the party that can be used here")
        return f"{root}/{version}" if "versions" in self.entry else root


@dataclass(frozen=True)
class Skipped:
    """An entry that could not be used. Tell the people who run your system about it."""
    id: str | None  # None if not even the identifier could be read
    why: str


@dataclass(frozen=True)
class TrustRegistry:
    """A list that passed every check. Make one with `read_trust_registry`."""
    issued: datetime
    expires: datetime
    parties: dict  # {identifier: Party}
    skipped: tuple
    signer: x509.Certificate

    def check_still_counts(self, roots, now, purpose=SIGNS_TRUST_REGISTRY):
        """Refuses a list that you hold once it has expired, or once its signer has been revoked. Ask before each use."""
        if now >= self.expires:
            raise Refused("the trust registry has expired")
        check_certified(self.signer, purpose, roots, now)

    def is_accredited(self, party_id, job, country, today):
        """Whether this party may do this job in this country today. today: the date in UTC."""
        party = self.parties.get(party_id)
        return party is not None and any(
            (held.job, held.country) == (job, country) and today <= held.last_day for held in party.accreditations)

    def check_signed_by(self, party_id, message):
        """The payload of a message, if this party signed it with one of its keys here."""
        party = self.parties.get(party_id)
        if party is None or not party.signing_keys:
            raise Refused("its signer has no key in the trust registry")
        for key in party.signing_keys[:-1]:  # a party has two keys while it replaces one
            try:
                return verify(message, key)
            except Refused:
                pass
        return verify(message, party.signing_keys[-1])

    def may_be_skipped(self, party_id):
        """Whether a party that is missing from `parties` is, or may be, in an entry that was skipped.

        It counts as not listed. But nobody has taken it off the list, so do nothing for that reason that you cannot undo.
        If the party is you, stop acting on the list: its new entry may hold a limit that others expect you to keep.
        """
        return party_id not in self.parties and any(skipped.id in (party_id, None) for skipped in self.skipped)


def read_trust_registry(message, roots, now, definition, held=None, purpose=SIGNS_TRUST_REGISTRY):
    """The trust registry in this signed message. Raises Refused if any of it may not be relied on.

    roots       the `certificates.Root`s that you trust
    now         the time, with its time zone
    definition  a `definitions.Definition` of trust-registry.yaml
    held        the `TrustRegistry` that you have, if any
    """
    message = message.strip()
    header, _ = read_unchecked(message)
    definition.check("ListHeader", definition.known("ListHeader", header))  # step 1. `verify` refuses "crit", the header's own mark

    signer = _signer(header, roots, now, purpose)  # step 2
    payload = verify(message, signer.public_key())  # step 3. From here on, the signer wrote what we read

    _check_understood(payload, "TrustRegistry", definition)  # step 4
    entries = payload.get("parties")
    payload = {**definition.known("TrustRegistry", payload), "parties": entries}  # the entries as they are, for steps 6 and 7
    definition.check("TrustRegistry", payload, except_in="parties")
    issued, expires = _dates(payload, signer, now)  # step 5
    if held and issued < held.issued:
        raise Refused("it is older than the list held")
    _check_nothing_is_shared(payload["parties"])  # step 6
    parties, skipped = _entries(payload["parties"], definition)  # step 7
    return TrustRegistry(issued, expires, parties, skipped, signer)


def _signer(header, roots, now, purpose):
    """The certificate of whoever signed the list, if it may sign one."""
    try:
        certificate = x509.load_der_x509_certificate(base64.b64decode(header["x5c"][0], validate=True))
        key, authority = certificate.public_key(), is_authority(certificate)
    except Exception:  # the package has many errors for a malformed certificate, and each means the same here
        raise Refused("its signer's certificate cannot be read") from None
    check_certified(certificate, purpose, roots, now)
    if authority:
        # An authority certifies others. If its certificate could sign the list as well, it could also appoint signers.
        raise Refused("its signer's certificate is that of an authority")
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise Refused("its signer's key is not on the P-256 curve")
    return certificate


def _dates(payload, signer, now):
    try:
        issued, expires = (datetime.fromtimestamp(payload[name], timezone.utc) for name in ("iat", "exp"))
    except (OverflowError, OSError, ValueError):
        raise Refused("its dates cannot be read") from None
    if now < issued - CLOCK_DIFFERENCE:
        raise Refused("it was signed in the future")
    if now >= expires:
        raise Refused("it has expired")
    if expires - issued > LONGEST:
        raise Refused("it lasts too long")
    if expires > signer.not_valid_after_utc:
        raise Refused("it lasts longer than its signer's certificate")
    return issued, expires


def _check_nothing_is_shared(entries):
    """Refuses a list in which two entries have the same identifier, certificate or signing key.

    Each of these answers the question "who is this?". With two answers, one party could pass for another. An entry that
    will be skipped counts too: otherwise a mistake in one of the two would hide the clash.
    """
    seen = set()
    for entry in entries:
        marks = _marks(entry)
        if marks & seen:
            raise Refused("an identifier, certificate or key is in two entries")
        seen |= marks


def _marks(entry):
    """All that may be in one entry only, as far as it can be read. The entry has not been checked, so it may be anything."""
    if not isinstance(entry, dict):
        return set()

    def items(name, kind):
        found = entry.get(name)
        return [item for item in found if isinstance(item, kind)] if isinstance(found, list) else []

    marks = set(items("certificates", str)) | set(items("issuingCertificates", str))
    if isinstance(entry.get("id"), str):
        marks.add(entry["id"])
    for key in items("signingKeys", dict):
        # A key is its point on the curve. Its other members are labels, and may differ.
        if isinstance(key.get("x"), str) and isinstance(key.get("y"), str):
            marks.add((key["x"], key["y"]))
    return marks


def _check_understood(value, schema, definition):
    """Refuses what marks something with `mustUnderstand` that the definition does not have."""
    marked = value.get("mustUnderstand") if isinstance(value, dict) else None
    for path in marked if isinstance(marked, list) else ():
        if not isinstance(path, str) or not definition.has(schema, path):
            raise Refused(f"it has to be understood, and is not known here: {str(path)[:200]}")


def _known(entry, definition):
    """The entry without the members, roles and jobs that the definition does not have, and without what goes only with a
    role that it has not got."""
    entry = definition.known("Party", entry)
    if not isinstance(entry, dict) or not isinstance(entry.get("roles"), list):
        return entry
    entry["roles"] = [role for role in entry["roles"] if role in definition.choices("Party", "roles")]
    entry = {name: value for name, value in entry.items() if name not in ONLY_WITH or ONLY_WITH[name] in entry["roles"]}
    if isinstance(entry.get("accreditations"), list) and entry["accreditations"]:
        jobs = definition.choices("Party", "accreditations/subject")
        left = [each for each in entry.pop("accreditations") if not isinstance(each, dict) or each.get("subject") in jobs]
        entry |= {"accreditations": left} if left else {}
    return entry


def _entries(entries, definition):
    parties, skipped = {}, []
    for entry in entries:
        try:
            _check_understood(entry, "Party", definition)
            known = _known(entry, definition)
            definition.check("Party", known)
            party = _party(known)
        except (Refused, ValueError) as error:
            name = entry.get("id") if isinstance(entry, dict) else None
            skipped.append(Skipped(name if isinstance(name, str) else None, str(error)))
        else:
            parties[party.id] = party
    return parties, tuple(skipped)


def _party(entry):
    """The entry in the form used here. Raises ValueError for what the definition cannot rule out: a day that does not
    exist, such as 30 February, and a key that is not on its curve."""
    return Party(
        id=entry["id"],
        name=entry["name"],
        roles=frozenset(entry["roles"]),
        signing_keys=tuple(public_key(key) for key in entry.get("signingKeys", ())),
        accreditations=tuple(
            Accreditation(each["subject"], each["jurisdiction"], date.fromisoformat(each["until"]), each["grantedBy"])
            for each in entry.get("accreditations", ())),
        entry=entry)
