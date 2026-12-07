"""egress: the way OUT of one participant (egress-a, egress-b, ...).

Only this participant's app backend calls it (users never do), when a user
calls ANOTHER participant:

    GET http://egress-a:8080/<target>/<path>      Authorization: Bearer <user token>

Calls to this participant's own services do not come here: the app backend uses
the internal path of its own gateway.

For each request it:
  1. Checks the user's token: issued by its own Keycloak, aimed at this egress.
  2. Looks up the target: an ENABLED participant in the Authority's registry.
  3. Exchanges the user's token at its own Keycloak (RFC 8693 token exchange) for a
     token that is:
       - aimed at the target only (aud = target issuer): useless at any other participant,
       - bound to this egress's DPoP key (cnf.jkt): useless without the private key,
       - short-lived: it expires with the user's token at the latest.
     A new token for every request: the target accepts each token only once.
  4. Calls the target's gateway with that token and a fresh DPoP proof (RFC 9449).

It accepts calls only from this participant's internal app network
(ALLOWED_NET, where app-X is): nobody outside the participant can use it.
The DPoP private key is created at start and never leaves this process.
"""

import ipaddress
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import jwt
import requests

import dpop
from registry import CachedRegistry

SELF_PARTICIPANT = os.environ["SELF_PARTICIPANT"]
SELF_ISSUER = os.environ["SELF_ISSUER"]
TOKEN_ENDPOINT = f"{SELF_ISSUER}/protocol/openid-connect/token"
EGRESS_CLIENT_ID = os.environ["EGRESS_CLIENT_ID"]
EGRESS_SECRET = os.environ["EGRESS_SECRET"]
ALLOWED_NET = ipaddress.ip_network(os.environ["ALLOWED_NET"])  # the own app backend's network
REGISTRY_TTL = float(os.environ.get("REGISTRY_TTL", "5"))

registry = CachedRegistry(ttl=REGISTRY_TTL)
key = dpop.Key()
jwks = jwt.PyJWKClient(f"{SELF_ISSUER}/protocol/openid-connect/certs", cache_keys=True)


class Deny(Exception):
    def __init__(self, status: int, reason: str):
        super().__init__(reason)
        self.status = status
        self.reason = reason


def check_user_token(token: str) -> dict:
    try:
        return jwt.decode(
            token, jwks.get_signing_key_from_jwt(token).key, algorithms=["RS256", "ES256", "PS256"],
            issuer=SELF_ISSUER, audience=EGRESS_CLIENT_ID, options={"require": ["exp", "iat", "iss", "sub"]},
        )
    except jwt.PyJWTError as e:
        raise Deny(401, f"invalid user token: {e}")


def resolve_target(target: str) -> dict:
    if target == SELF_PARTICIPANT:
        raise Deny(400, "own services are reached through the internal gateway path, not the egress")
    p = registry.participant_by_id(target)
    if p is None:
        raise Deny(403, f"target is not an active participant: {target}")
    return p


def exchange(user_token: str, audience: str) -> str:
    """RFC 8693 at our own Keycloak, with a DPoP proof: returns a DPoP-bound token for `audience`."""
    r = requests.post(
        TOKEN_ENDPOINT,
        auth=(EGRESS_CLIENT_ID, EGRESS_SECRET),
        headers={"DPoP": key.proof("POST", TOKEN_ENDPOINT)},
        data={
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": user_token,
            "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "requested_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "audience": audience,
        },
        timeout=30,
    )
    if r.status_code != 200:
        raise Deny(403, f"token exchange refused: {r.text}")
    body = r.json()
    token = body["access_token"]
    # Defence in depth: never send a token that is not exactly what we asked for.
    c = jwt.decode(token, options={"verify_signature": False})
    if body.get("token_type") != "DPoP" or (c.get("cnf") or {}).get("jkt") != key.jkt:
        raise Deny(502, "exchanged token is not bound to the egress key")
    if c.get("aud") not in (audience, [audience]):
        raise Deny(502, f"exchanged token has the wrong audience: {c.get('aud')}")
    return token


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/health":
            return self._send(200, {"status": "up"})
        try:
            if ipaddress.ip_address(self.client_address[0]) not in ALLOWED_NET:
                raise Deny(403, "only this participant's app backend may use the egress")
            auth = self.headers.get("Authorization", "")
            if not auth.startswith("Bearer "):
                raise Deny(401, "missing bearer token")
            user_token = auth[len("Bearer "):]
            _, target, *rest = self.path.split("/", 2)
            path = "/" + (rest[0] if rest else "")
            check_user_token(user_token)
            t = resolve_target(target)
            token = exchange(user_token, t["issuer"])
            url = f"{t['gateway_url']}{path}"
            r = requests.get(url, timeout=30, headers={
                "Authorization": f"DPoP {token}",
                "DPoP": key.proof("GET", url, token),
            })
            try:
                body = r.json()
            except ValueError:
                body = {"error": r.text}
            return self._send(r.status_code, body)
        except Deny as d:
            return self._send(d.status, {"error": d.reason})
        except requests.RequestException as e:
            return self._send(503, {"error": f"dependency unavailable: {e}"})

    def _send(self, status: int, body: dict):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):
        print(f"[{EGRESS_CLIENT_ID}] {self.address_string()} {fmt % args}", flush=True)


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
