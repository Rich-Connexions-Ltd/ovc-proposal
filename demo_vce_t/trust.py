"""Keeps the trust registry and the lists of revoked certificates up to date.

Both are files with a signature, so it does not matter much where you get them. What matters is that you hold recent ones:
every check of a call rests on them. If a new one cannot be fetched or is refused, go on with the one you hold. Each
stops counting by itself at its end date, and then no name is shown.
"""
import logging
import threading
from datetime import datetime, timezone

import httpx

from ovc_verify import Refused
from ovc_verify.certificates import SIGNS_TRUST_REGISTRY, Root, read_revocation_list
from ovc_verify.trust_registry import read_trust_registry

EVERY = 240  # seconds. A new trust registry has to be in use within five minutes
log = logging.getLogger("trust")


class Trust:
    def __init__(self, roots, address, http, definition, purpose=SIGNS_TRUST_REGISTRY, clock=lambda: datetime.now(timezone.utc)):
        """roots: [(certificate, address of its list of revoked certificates)], both from your own settings.
        address: where the trust registry is. definition: a `definitions.Definition` of trust-registry.yaml."""
        self._addresses, self.address, self.http, self.definition = [at for _, at in roots], address, http, definition
        self.roots, self.registry = [Root(certificate, None) for certificate, _ in roots], None
        self.purpose, self.clock = purpose, clock

    def refresh(self):
        """Fetches both. The lists of revoked certificates come first, because the trust registry is checked with them."""
        self.roots = [self._with_new_list(root, at) for root, at in zip(self.roots, self._addresses)]
        try:
            message = self._fetch(self.address).decode("ascii")
            self.registry = read_trust_registry(message, self.roots, self.clock(), self.definition, self.registry, self.purpose)
        except (Refused, httpx.HTTPError, ValueError) as why:
            log.error("the trust registry was not updated: %s", why)
        else:
            for skipped in self.registry.skipped:
                log.error("an entry of the trust registry cannot be used: %s: %s", skipped.id, skipped.why)

    def _with_new_list(self, root, address):
        try:
            return Root(root.certificate, read_revocation_list(self._fetch(address), root.certificate, self.clock(), root.revoked))
        except (Refused, httpx.HTTPError) as why:
            log.error("a list of revoked certificates was not updated: %s", why)
            return root

    def _fetch(self, address):
        reply = self.http.get(address)
        reply.raise_for_status()
        return reply.content

    def current(self):
        """The trust registry and the roots, for a check. It may have ended since it was fetched, and then nothing counts."""
        if self.registry is None:
            raise Refused("no trust registry is held yet")
        self.registry.check_still_counts(self.roots, self.clock(), self.purpose)
        return self.registry, self.roots


def every(seconds, job):
    """Runs a job again and again beside the rest of the program. An error is logged and does not end it."""
    def loop():
        while not stop.wait(seconds):
            try:
                job()
            except Exception:
                log.exception("a job failed, and will be tried again")
    stop = threading.Event()
    threading.Thread(target=loop, daemon=True).start()
    return stop
