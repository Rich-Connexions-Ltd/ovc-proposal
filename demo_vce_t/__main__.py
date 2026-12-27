"""Runs the demonstration VCE-T.

    python -m demo_vce_t settings.json

See settings-example.json. Paths in it are relative to the file. `definitions` is the folder with the API definitions.
"""
import json
import logging
import pathlib
import ssl
import sys

import httpx
import uvicorn
from cryptography import x509

from demo_vce_t.logo import Logos
from demo_vce_t.operator import Operator
from demo_vce_t.operator_with_logos import OperatorWithLogos
from demo_vce_t.trust import EVERY, Trust, every
from demo_vce_t.vce_t import VceT
from demo_vce_t.web import create_app
from ovc_verify.call_announcement import Definitions
from ovc_verify.definitions import Definition


def build(settings, folder, parties=None, network=None, pictures=None):
    """The VCE-T and its app. parties, network, pictures: HTTP clients, for a test that has no network."""
    definition = lambda name: Definition(folder / settings["definitions"] / name)
    if parties is None:
        ours = ssl.create_default_context()
        ours.load_cert_chain(folder / settings["certificate"], folder / settings["key"])
        parties = httpx.Client(verify=ours, timeout=5)
    roots = [(x509.load_pem_x509_certificate((folder / root["certificate"]).read_bytes()), root["revoked"]) for root in settings["roots"]]
    trust = Trust(roots, settings["trustRegistry"], parties, definition("trust-registry.yaml"))
    to = settings["operator"]
    speaks = {"0.1.0": Operator, "0.2.0": OperatorWithLogos}[to["camara"]]
    operator = speaks(to["address"], to["token"], to["countryCode"], network or httpx.Client(timeout=2))
    vce_t = VceT(settings["id"], to["id"], trust, operator, Logos(pictures or httpx.Client()), parties,
                 Definitions(definition("currency-statement.yaml"), definition("signed-approval.yaml")), definition("account-and-evidence-store.yaml"))
    return vce_t, create_app(vce_t, definition("proposals/vce-t.yaml"))


def main(path):
    logging.basicConfig(level=logging.INFO)
    logging.getLogger("httpx").setLevel(logging.WARNING)  # it would log addresses, and some hold the digest of a call
    path = pathlib.Path(path).resolve()
    settings = json.loads(path.read_text())
    vce_t, app = build(settings, path.parent)
    vce_t.trust.refresh()
    every(EVERY, vce_t.trust.refresh)
    every(30, vce_t.operator.tidy)
    # It listens on this machine only. The server in front of it, which knows the caller's certificate, passes requests on.
    uvicorn.run(app, host="127.0.0.1", port=settings["port"], access_log=False)


if __name__ == "__main__":
    main(sys.argv[1]) if len(sys.argv) == 2 else sys.exit(__doc__)
