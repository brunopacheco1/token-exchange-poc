"""TLS is always on. There is no setting to turn it off.

  - HTTPSServer: how every Python service listens.
  - https_env:   how every service reads the address of another one. It does not start
                 if that address is not https.

Clients need nothing else: the Dockerfile makes our test CA the only one they trust.
"""

import os
import ssl
from http.server import ThreadingHTTPServer


def https_env(name: str, default: str | None = None) -> str:
    url = os.environ.get(name, default)
    if not url or not url.startswith("https://"):
        raise SystemExit(f"{name} must be an https address, not {url!r}")
    return url


class HTTPSServer(ThreadingHTTPServer):
    def __init__(self, handler, folder: str = "/tls", port: int = 443):
        super().__init__(("0.0.0.0", port), handler)
        self.use_certificate(folder)

    def use_certificate(self, folder: str) -> None:
        context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        context.load_cert_chain(f"{folder}/tls.crt", f"{folder}/tls.key")
        self.context = context

    def finish_request(self, request, client_address):
        # Runs in the thread of this one connection, so a client that stops
        # in the middle of the TLS handshake does not block the others.
        request.settimeout(60)
        try:
            tls = self.context.wrap_socket(request, server_side=True)
        except OSError:  # no TLS, or the client does not trust us: nothing to answer
            return
        with tls:
            super().finish_request(tls, client_address)
