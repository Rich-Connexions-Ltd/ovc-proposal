"""The API that a VCE-O calls (vce-t.yaml), and who is calling it.

**The caller is known by its certificate and by nothing else.** Both sides of the connection show one (mutual TLS). The trust
registry lists the certificates of each party by their SHA-256, so the certificate gives the party.

This program expects a server in front of it, such as Envoy, that ends the TLS connection and passes the certificate on in
the header X-Forwarded-Client-Cert. **That server has to remove any such header that the caller sent itself.** If it does
not, or if this program can be reached around it, anybody can claim to be anybody.
"""
import base64
import hashlib
import re
from urllib.parse import unquote

from cryptography import x509
from fastapi import BackgroundTasks, FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse

from demo_vce_t.operator import DoesNotAnswer
from demo_vce_t.vce_t import VERSION
from ovc_verify import NotAllowed, Refused
from ovc_verify.signed_message import to_base64url

HEADER = "x-forwarded-client-cert"
CERTIFICATE = re.compile(r'(?:^|;)Cert="([^"]*)"', re.IGNORECASE)


def create_app(vce_t, definition, prefix="/" + VERSION):
    """definition: a `definitions.Definition` of vce-t.yaml."""
    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)

    @app.exception_handler(Refused)
    async def refused(_, why):
        return problem(403 if isinstance(why, NotAllowed) else 422, str(why))

    @app.exception_handler(DoesNotAnswer)
    async def no_answer(*_):
        return problem(503, "the operator did not answer")

    @app.get(prefix + "/capabilities")
    def capabilities(request: Request):
        vce_o(request, vce_t)
        return [{"network": vce_t.network, "deliveryProfile": "scheme_adapter", "returnsHeaderMaterial": True, "preRegistration": True,
                 "activationByRegistration": False, "stickyRouting": False}]

    @app.post(prefix + "/call-requests")
    async def call_requests(request: Request, afterwards: BackgroundTasks):
        sender = vce_o(request, vce_t)
        try:
            sent = await request.json()
        except (ValueError, RecursionError):
            raise Refused("the announcement is not JSON") from None
        definition.check("VceCallRequest", sent)

        outcome = await run_in_threadpool(vce_t.announce, sent, sender)  # it waits for the operator, so it gets a thread
        if outcome != "plain_no_evidence":
            afterwards.add_task(vce_t.report, sent, sender, outcome)
        return {"callId": sent["callId"], "outcome": outcome, "headers": []}

    return app


def vce_o(request, vce_t):
    """The VCE-O that is calling. Raises NotAllowed for anybody else."""
    try:
        registry, _ = vce_t.trust.current()
        party = calling_party(request.headers.getlist(HEADER), registry, vce_t.clock())
    except Refused as why:
        raise NotAllowed(str(why)) from None
    if "vce-o" not in party.roles:
        raise NotAllowed("only a VCE-O may call this")
    return party.id


def calling_party(headers, registry, now):
    """The party whose certificate is in this header, of which there must be exactly one."""
    found = CERTIFICATE.findall(headers[0]) if len(headers) == 1 else []
    if len(found) != 1:
        raise Refused("exactly one certificate is needed")
    try:
        text = unquote(found[0]).strip().removeprefix("-----BEGIN CERTIFICATE-----").removesuffix("-----END CERTIFICATE-----")
        der = base64.b64decode("".join(text.split()), validate=True)
        certificate = x509.load_der_x509_certificate(der)
    except ValueError:
        raise Refused("the certificate cannot be read") from None
    if not certificate.not_valid_before_utc <= now < certificate.not_valid_after_utc:
        raise Refused("the certificate is outside its dates")
    thumbprint = to_base64url(hashlib.sha256(der).digest())
    for party in registry.parties.values():
        if thumbprint in party.entry.get("certificates", ()):
            return party
    raise Refused("the certificate is not in the trust registry")


def problem(status, detail):
    return JSONResponse({"type": "about:blank", "status": status, "detail": detail}, status, media_type="application/problem+json")
