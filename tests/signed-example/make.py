"""Makes the files in this folder. The private keys are thrown away, so nobody can sign anything else with them.

    python tests/signed-example/make.py

Run it again only when the form of the list changes. Each run makes new keys, so every file changes.
"""
import json
import pathlib
import sys

from cryptography.hazmat.primitives.serialization import Encoding

HERE = pathlib.Path(__file__).parent
sys.path.insert(0, str(HERE.parent))
from signing_kit import DEFINITIONS, Signer, revocation_list  # noqa: E402

signer = Signer()
parties = json.loads((DEFINITIONS / "examples/00-trust-registry-payload.json").read_text())["parties"]
wanted = ["https://vetter.example", "https://numbers.example", "https://vceo.example", "https://platform.example"]
message = signer.sign_list([party for party in parties if party["id"] in wanted])

(HERE / "root.crt").write_bytes(signer.root.public_bytes(Encoding.PEM))
(HERE / "root.crl").write_bytes(revocation_list("Example Root", signer.root_key))
(HERE / "trust-registry.jws").write_text(message + "\n")
(HERE / "trust-registry-changed.jws").write_text(message.replace(message.split(".")[1], signer.sign_list(parties[:1]).split(".")[1]) + "\n")
