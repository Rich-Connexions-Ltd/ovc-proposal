"""Fetches the logo of a call and checks that it is the one that was vetted.

A call carries the address of its logo and never the picture. Whoever serves that address could change the picture after it
was vetted. So the call carries its digest too, and the checks before this one have tied that digest to three signatures:
the Call-Signing CA put it in the certificate, the AP approved it, and the call itself was signed with it. What is left is
to fetch the picture and see that it has that digest.

**A logo never decides whether the name is shown.** If it cannot be had in time, or is another picture, show the name alone.
"""
import logging
import time

import httpx

from ovc_verify import Refused

LARGEST = 50 * 1024  # bytes. The vetter takes none that is larger
LONGEST = 1  # seconds, to connect and again to fetch. The phone is waiting to ring
log = logging.getLogger("logo")


class Logos:
    def __init__(self, http, keep=1000):
        """http: a client without our certificate, which does not follow redirects. A logo is open to anybody, so its address
        need not know who asks. keep: how many logos to hold."""
        self.http, self.keep, self.held = http, keep, {}  # {digest: bytes}. A digest stands for one picture for ever

    def get(self, logo):
        """The bytes of this `ovc_verify.signed_call.Logo`, or None to show the name alone."""
        if logo is None:
            return None
        if logo.digest not in self.held:
            try:
                image = self._fetch(logo.address)
                logo.check(image)
            except (Refused, httpx.HTTPError, httpx.InvalidURL) as why:
                log.warning("a logo is not shown: %s", why)
                return None
            while len(self.held) >= self.keep:
                self.held.pop(next(iter(self.held)), None)  # the oldest
            self.held[logo.digest] = image
            return image
        return self.held[logo.digest]

    def _fetch(self, address):
        """What is at the address. It gives up on one that is too large or too slow, and does not wait for the end to find out."""
        if not address.startswith("https://"):
            raise Refused("the address of the logo is not https")
        end, image = time.monotonic() + LONGEST, b""
        with self.http.stream("GET", address, timeout=LONGEST) as reply:
            if reply.status_code != 200:
                raise Refused(f"the address of the logo answered {reply.status_code}")
            for part in reply.iter_bytes():
                image += part
                if len(image) > LARGEST:
                    raise Refused("the logo is too large")
                if time.monotonic() > end:
                    raise Refused("the logo took too long to come")
        return image
