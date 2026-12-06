"""gateway: the authentication and authorization layer in front of one
participant's service (gateway-a in front of service-a, ...). Configured only
by environment variables: the same code runs at every participant.

Routes (see ROUTES):
  /catalog -> REMOTE mode: trust the home participant's token and claims.
  /orders  -> LOCAL mode:  also require a local account here (JWT Authorization Grant at own Keycloak).

Order of checks for every request:
  1. Bearer token present.
  2. Issuer is this participant itself, or an ENABLED participant in the Authority's registry.
  3. Signature (issuer's JWKS), expiry, audience.
  4. Mode-specific authorization.
Then the request is forwarded to the local service with identity headers.
"""

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import jwt
import requests

from registry import CachedRegistry

SELF_PARTICIPANT = os.environ["SELF_PARTICIPANT"]
SELF_ISSUER = os.environ["SELF_ISSUER"]
TOKEN_ENDPOINT = f"{SELF_ISSUER}/protocol/openid-connect/token"
GATEWAY_CLIENT_ID = os.environ["GATEWAY_CLIENT_ID"]
GATEWAY_SECRET = os.environ["GATEWAY_SECRET"]
UPSTREAM = os.environ["UPSTREAM"]
REGISTRY_TTL = float(os.environ.get("REGISTRY_TTL", "5"))
DATASPACE_AUDIENCE = os.environ["DATASPACE_AUDIENCE"]

# Use case -> trust mode, and the role needed when the user is known locally.
ROUTES = {
    "/catalog": {"mode": "remote", "local_role": "catalog-reader"},
    "/orders": {"mode": "local", "local_role": "orders-reader"},
}

registry = CachedRegistry(ttl=REGISTRY_TTL)
_jwks_clients: dict[str, jwt.PyJWKClient] = {}


class Deny(Exception):
    def __init__(self, status: int, reason: str):
        super().__init__(reason)
        self.status = status
        self.reason = reason


def verify(token: str, jwks_uri: str, issuer: str, audience: str) -> dict:
    client = _jwks_clients.setdefault(jwks_uri, jwt.PyJWKClient(jwks_uri, cache_keys=True))
    try:
        key = client.get_signing_key_from_jwt(token).key
        return jwt.decode(
            token, key, algorithms=["RS256", "ES256", "PS256"], issuer=issuer, audience=audience,
            options={"require": ["exp", "iat", "iss", "sub"], "verify_aud": audience is not None},
        )
    except jwt.PyJWTError as e:
        raise Deny(401, f"invalid token: {e}")


def local_grant(assertion: str) -> dict:
    """LOCAL mode: trade the foreign token for a token of our own Keycloak (RFC 7523)."""
    r = requests.post(
        TOKEN_ENDPOINT,
        data={
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": assertion,
            "client_id": GATEWAY_CLIENT_ID,
            "client_secret": GATEWAY_SECRET,
        },
        timeout=10,
    )
    if r.status_code != 200:
        # Typical: no local account linked, or the local account is disabled.
        raise Deny(403, f"no usable local account at {SELF_PARTICIPANT}: {r.text}")
    # Token comes straight from our own Keycloak over the back channel; verify anyway.
    claims = verify(r.json()["access_token"], f"{SELF_ISSUER}/protocol/openid-connect/certs", SELF_ISSUER, None)
    if claims.get("azp") != GATEWAY_CLIENT_ID:
        raise Deny(403, "local token not issued to the gateway")
    return claims


def authorize(path: str, token: str) -> dict:
    route = ROUTES.get(path)
    if route is None:
        raise Deny(404, "unknown route")

    try:
        unverified = jwt.decode(token, options={"verify_signature": False})
    except jwt.PyJWTError:
        raise Deny(401, "malformed token")
    issuer = unverified.get("iss", "")

    # This participant's own users: token from its own Keycloak, roles decide.
    if issuer == SELF_ISSUER:
        claims = verify(token, f"{SELF_ISSUER}/protocol/openid-connect/certs", SELF_ISSUER, DATASPACE_AUDIENCE)
        roles = claims.get("realm_access", {}).get("roles", [])
        if route["local_role"] not in roles:
            raise Deny(403, f"missing role {route['local_role']}")
        return {"user": claims.get("preferred_username"), "home": SELF_PARTICIPANT, "mode": "local-user", "roles": roles}

    # Users of other participants: the registry decides if their IdP is trusted.
    participant = registry.participant_for_issuer(issuer)
    if participant is None:
        raise Deny(401, f"issuer not an active participant: {issuer}")
    claims = verify(token, participant["jwks_uri"], participant["issuer"], DATASPACE_AUDIENCE)
    identity = {"user": claims.get("preferred_username") or claims["sub"], "home": participant["id"]}

    if route["mode"] == "remote":
        # Any user of an active participant. Rules on A's claims could go here.
        return {**identity, "mode": "remote", "roles": []}

    local = local_grant(token)
    roles = local.get("realm_access", {}).get("roles", [])
    if route["local_role"] not in roles:
        raise Deny(403, f"local account lacks role {route['local_role']}")
    return {**identity, "mode": "local", "roles": roles, "local_user": local.get("preferred_username")}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        if self.path == "/health":
            return self._send(200, {"status": "up"})
        try:
            if not auth.startswith("Bearer "):
                raise Deny(401, "missing bearer token")
            ctx = authorize(self.path, auth[len("Bearer "):])
        except Deny as d:
            return self._send(d.status, {"error": d.reason})
        except requests.RequestException as e:
            return self._send(503, {"error": f"dependency unavailable: {e}"})

        # Forward with trusted identity headers. The service is only reachable from here.
        headers = {
            "X-User": str(ctx["user"]),
            "X-Home-Participant": ctx["home"],
            "X-Trust-Mode": ctx["mode"],
            "X-Roles": ",".join(ctx["roles"]),
        }
        if ctx.get("local_user"):
            headers["X-Local-User"] = ctx["local_user"]
        r = requests.get(f"{UPSTREAM}{self.path}", headers=headers, timeout=10)
        self._send(r.status_code, r.json())

    def _send(self, status: int, body: dict):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):
        print(f"[{GATEWAY_CLIENT_ID}] {self.address_string()} {fmt % args}", flush=True)


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
