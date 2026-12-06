"""gateway: the way IN to one participant (gateway-a in front of service-a, ...).
The authentication and authorization layer. Configured only by environment
variables: the same code runs at every participant.

Every caller is an egress gateway (its own participant's, or another one's):

    GET http://gateway-b:8080/<path>
    Authorization: DPoP <token>       DPoP: <proof>

Routes (see ROUTES):
  /catalog -> REMOTE mode: trust the home participant's token and claims.
  /orders  -> LOCAL mode:  also require a local account here (JWT Authorization Grant at own Keycloak).

Checks, in order. Any failure is 401 (403 for authorization):
  1. A DPoP-bound token and a DPoP proof. Plain bearer tokens are refused.
  2. Issuer is this participant itself, or an ENABLED participant in the Authority's registry.
  3. Signature (issuer's JWKS), expiry, and audience = exactly this participant's issuer.
     A token aimed at another participant is refused here.
  4. The proof: signed by the key the token is bound to (cnf.jkt), for this method
     and URL, for this token (ath), recent, and never seen before.
  5. The token itself is used once only. The egress gets a new one for every call.
  6. Mode-specific authorization.
Then the request is forwarded to the local service with identity headers.
"""

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import jwt
import requests

import dpop
from registry import CachedRegistry

SELF_PARTICIPANT = os.environ["SELF_PARTICIPANT"]
SELF_ISSUER = os.environ["SELF_ISSUER"]
SELF_URL = os.environ["SELF_URL"]  # the URL callers use for this gateway (DPoP htu)
TOKEN_ENDPOINT = f"{SELF_ISSUER}/protocol/openid-connect/token"
GATEWAY_CLIENT_ID = os.environ["GATEWAY_CLIENT_ID"]
GATEWAY_SECRET = os.environ["GATEWAY_SECRET"]
UPSTREAM = os.environ["UPSTREAM"]
REGISTRY_TTL = float(os.environ.get("REGISTRY_TTL", "5"))

# Use case -> trust mode, and the role needed when the user is known locally.
ROUTES = {
    "/catalog": {"mode": "remote", "local_role": "catalog-reader"},
    "/orders": {"mode": "local", "local_role": "orders-reader"},
}

registry = CachedRegistry(ttl=REGISTRY_TTL)
seen = dpop.OneTimeIds()  # proof ids and token ids already used
_jwks_clients: dict[str, jwt.PyJWKClient] = {}


class Deny(Exception):
    def __init__(self, status: int, reason: str):
        super().__init__(reason)
        self.status = status
        self.reason = reason


def verify(token: str, jwks_uri: str, issuer: str, audience: str | None) -> dict:
    client = _jwks_clients.setdefault(jwks_uri, jwt.PyJWKClient(jwks_uri, cache_keys=True))
    try:
        key = client.get_signing_key_from_jwt(token).key
        claims = jwt.decode(
            token, key, algorithms=["RS256", "ES256", "PS256"], issuer=issuer, audience=audience,
            options={"require": ["exp", "iat", "iss", "sub"], "verify_aud": audience is not None},
        )
    except jwt.PyJWTError as e:
        raise Deny(401, f"invalid token: {e}")
    # PyJWT accepts a list that CONTAINS the audience. We want this participant only.
    if audience is not None and claims.get("aud") not in (audience, [audience]):
        raise Deny(401, f"token is not aimed at this participant only: aud={claims.get('aud')}")
    return claims


def local_grant(assertion: str) -> dict:
    """LOCAL mode: trade the foreign token for a token of our own Keycloak (RFC 7523).
    Keycloak accepts each assertion once (no reuse)."""
    r = requests.post(
        TOKEN_ENDPOINT,
        data={
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": assertion,
            "client_id": GATEWAY_CLIENT_ID,
            "client_secret": GATEWAY_SECRET,
        },
        timeout=30,
    )
    if r.status_code != 200:
        # Typical: no local account linked, or the local account is disabled.
        raise Deny(403, f"no usable local account at {SELF_PARTICIPANT}: {r.text}")
    # Token comes straight from our own Keycloak over the back channel; verify anyway.
    claims = verify(r.json()["access_token"], f"{SELF_ISSUER}/protocol/openid-connect/certs", SELF_ISSUER, None)
    if claims.get("azp") != GATEWAY_CLIENT_ID:
        raise Deny(403, "local token not issued to the gateway")
    return claims


def authenticate(path: str, authorization: str, proof: str | None) -> tuple[dict, dict | None, str]:
    """Steps 1-5. Returns (claims, participant or None for own users, token)."""
    if not authorization.startswith("DPoP "):
        raise Deny(401, "a DPoP-bound token is required (Authorization: DPoP ...)")
    if not proof:
        raise Deny(401, "missing DPoP proof")
    token = authorization[len("DPoP "):]

    try:
        issuer = jwt.decode(token, options={"verify_signature": False}).get("iss", "")
    except jwt.PyJWTError:
        raise Deny(401, "malformed token")
    if issuer == SELF_ISSUER:
        participant, jwks_uri = None, f"{SELF_ISSUER}/protocol/openid-connect/certs"
    else:
        participant = registry.participant_for_issuer(issuer)
        if participant is None:
            raise Deny(401, f"issuer not an active participant: {issuer}")
        jwks_uri = participant["jwks_uri"]

    claims = verify(token, jwks_uri, issuer, SELF_ISSUER)

    jkt = (claims.get("cnf") or {}).get("jkt")
    if not jkt:
        raise Deny(401, "token is not DPoP-bound")
    try:
        proof_jkt = dpop.verify_proof(proof, "GET", f"{SELF_URL}{path}", token, seen)
    except dpop.InvalidProof as e:
        raise Deny(401, f"invalid DPoP proof: {e}")
    if proof_jkt != jkt:
        raise Deny(401, "DPoP proof signed by another key than the token is bound to")

    if not claims.get("jti") or not seen.use("token:" + claims["jti"], claims["exp"]):
        raise Deny(401, "token already used (one token per request)")
    return claims, participant, token


def authorize(path: str, authorization: str, proof: str | None) -> dict:
    route = ROUTES.get(path)
    if route is None:
        raise Deny(404, "unknown route")
    claims, participant, token = authenticate(path, authorization, proof)

    # This participant's own users: roles from its own Keycloak decide.
    if participant is None:
        roles = claims.get("realm_access", {}).get("roles", [])
        if route["local_role"] not in roles:
            raise Deny(403, f"missing role {route['local_role']}")
        return {"user": claims.get("preferred_username"), "home": SELF_PARTICIPANT, "mode": "local-user", "roles": roles}

    identity = {"user": claims.get("preferred_username") or claims["sub"], "home": participant["id"]}
    if route["mode"] == "remote":
        # Any user of an active participant. Rules on the home participant's claims could go here.
        return {**identity, "mode": "remote", "roles": []}

    local = local_grant(token)
    roles = local.get("realm_access", {}).get("roles", [])
    if route["local_role"] not in roles:
        raise Deny(403, f"local account lacks role {route['local_role']}")
    return {**identity, "mode": "local", "roles": roles, "local_user": local.get("preferred_username")}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/health":
            return self._send(200, {"status": "up"})
        try:
            ctx = authorize(self.path, self.headers.get("Authorization", ""), self.headers.get("DPoP"))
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
