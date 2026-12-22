"""fed-X: makes one participant's Keycloak an entity in the federation.

Keycloak does not know OpenID Federation. The spec says that a provider's issuer IS its
entity identifier, and that its Entity Configuration is served below that address. So this
service answers on Keycloak's address (kc-X):

    GET <issuer>/.well-known/openid-federation  -> the signed Entity Configuration
    anything else                               -> passed on to Keycloak, unchanged

It owns the participant's federation key: created at first start, kept in this
participant's own volume. Only the public part leaves, for the Authority. This key signs
Entity Configurations only, never user tokens (those are signed by Keycloak's keys).
"""

import json
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import jwt
import requests
from cryptography.hazmat.primitives.asymmetric import ec

from dpop import thumbprint

STATEMENT_TYPE = "entity-statement+jwt"
HOP_BY_HOP = {"connection", "keep-alive", "te", "trailer", "transfer-encoding", "upgrade", "content-length",
              "proxy-authenticate", "proxy-authorization"}


class FederationKey:
    def __init__(self, private_jwk: dict | None = None):
        if private_jwk is None:
            private_jwk = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(ec.generate_private_key(ec.SECP256R1())))
            private_jwk |= {"kid": thumbprint(private_jwk), "alg": "ES256", "use": "sig"}
        self.private_jwk = private_jwk
        self.public_jwk = {k: v for k, v in private_jwk.items() if k not in ("d", "key_ops")}

    @classmethod
    def load_or_create(cls, path: str) -> "FederationKey":
        if os.path.exists(path):
            with open(path) as f:
                return cls(json.load(f))
        key = cls()
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            json.dump(key.private_jwk, f)
        return key

    def sign(self, claims: dict) -> str:
        return jwt.encode(claims, jwt.PyJWK(self.private_jwk).key, "ES256",
                          headers={"typ": STATEMENT_TYPE, "kid": self.private_jwk["kid"]})


def entity_configuration(entity_id: str, authority_id: str, jwks_uri: str, gateway_url: str,
                         key: FederationKey, lifetime: int) -> dict:
    now = int(time.time())
    return {
        "iss": entity_id, "sub": entity_id, "iat": now, "exp": now + lifetime,
        "jwks": {"keys": [key.public_jwk]},
        "authority_hints": [authority_id],
        "metadata": {
            "openid_provider": {"issuer": entity_id, "jwks_uri": jwks_uri},
            # Our own entity type. The Authority adds the short name (participant_id).
            "dataspace_participant": {"gateway_url": gateway_url},
        },
    }


class Handler(BaseHTTPRequestHandler):
    def _handle(self):
        if self.path == CONFIG_PATH and self.command == "GET":
            body = KEY.sign(entity_configuration(ENTITY_ID, AUTHORITY_ID, f"{ENTITY_ID}/protocol/openid-connect/certs",
                                                 GATEWAY_URL, KEY, LIFETIME)).encode()
            return self._send(200, {"Content-Type": "application/entity-statement+jwt"}, body)

        data = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP_BY_HOP}  # Host included, unchanged
        try:
            r = requests.request(self.command, IDP_URL + self.path, data=data, headers=headers, timeout=60,
                                 allow_redirects=False, stream=True)
            body = r.raw.read(decode_content=False)
        except requests.RequestException as e:
            return self._send(502, {"Content-Type": "text/plain"}, f"Keycloak unavailable: {e}".encode())
        self._send(r.status_code, {k: v for k, v in r.headers.items() if k.lower() not in HOP_BY_HOP}, body)

    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = do_OPTIONS = _handle

    def _send(self, status: int, headers: dict, body: bytes):
        self.send_response_only(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass


if __name__ == "__main__":
    SELF = os.environ["SELF_PARTICIPANT"]
    ENTITY_ID = os.environ["SELF_ISSUER"]
    AUTHORITY_ID = os.environ["AUTHORITY_ID"]
    GATEWAY_URL = os.environ["SELF_GATEWAY_URL"]
    IDP_URL = os.environ["IDP_URL"]
    LIFETIME = int(os.environ.get("STATEMENT_LIFETIME", "600"))
    CONFIG_PATH = urlsplit(ENTITY_ID).path + "/.well-known/openid-federation"
    KEY = FederationKey.load_or_create("/keys/federation.json")
    with open(f"/public/{SELF}.json", "w") as f:
        json.dump({"keys": [KEY.public_jwk]}, f)
    print(f"[fed-{SELF}] entity {ENTITY_ID}, federation key {KEY.public_jwk['kid']}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
