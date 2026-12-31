"""DPoP (RFC 9449): proof-of-possession for access tokens.

A DPoP-bound token carries `cnf.jkt`, the thumbprint (RFC 7638) of a public key.
Every request must come with a fresh proof: a small JWT signed with the matching
private key, valid for one HTTP method + URL, used once.

So a stolen token is useless without the private key, and a captured request
cannot be sent again.
"""

import base64
import hashlib
import json
import threading
import time
import uuid

import jwt
from cryptography.hazmat.primitives.asymmetric import ec

ALGORITHMS = ["ES256"]  # what this PoC creates and accepts
MAX_AGE = 60  # seconds a proof is accepted after its `iat`
CLOCK_SKEW = 5


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def thumbprint(jwk: dict) -> str:
    """RFC 7638 thumbprint of an EC public key."""
    members = {k: jwk[k] for k in ("crv", "kty", "x", "y")}
    return b64u(hashlib.sha256(json.dumps(members, separators=(",", ":"), sort_keys=True).encode()).digest())


def token_hash(access_token: str) -> str:
    """`ath` claim: binds a proof to one access token."""
    return b64u(hashlib.sha256(access_token.encode()).digest())


class Key:
    """An EC P-256 key pair that signs DPoP proofs."""

    def __init__(self):
        self._private = ec.generate_private_key(ec.SECP256R1())
        n = self._private.public_key().public_numbers()
        self.jwk = {"kty": "EC", "crv": "P-256", "x": b64u(n.x.to_bytes(32, "big")), "y": b64u(n.y.to_bytes(32, "big"))}
        self.jkt = thumbprint(self.jwk)

    def proof(self, method: str, url: str, access_token: str | None = None) -> str:
        claims = {"jti": str(uuid.uuid4()), "htm": method, "htu": url, "iat": int(time.time())}
        if access_token:
            claims["ath"] = token_hash(access_token)
        return jwt.encode(claims, self._private, algorithm="ES256", headers={"typ": "dpop+jwt", "jwk": self.jwk})


class OneTimeIds:
    """Remembers ids (proof `jti`, token `jti`) until they expire, to block replay.

    In memory: enough for one gateway instance. Several instances would need a
    shared store (e.g. Redis).
    """

    def __init__(self):
        self._seen: dict[str, float] = {}
        self._lock = threading.Lock()

    def use(self, value: str, expires_at: float) -> bool:
        """Record `value`. False if it was already used."""
        now = time.time()
        with self._lock:
            self._seen = {k: v for k, v in self._seen.items() if v > now}
            if value in self._seen:
                return False
            self._seen[value] = expires_at
            return True


class InvalidProof(Exception):
    pass


def verify_proof(proof: str, method: str, url: str, access_token: str, seen: OneTimeIds) -> str:
    """Check a DPoP proof for this request. Returns the thumbprint of its key."""
    try:
        header = jwt.get_unverified_header(proof)
    except jwt.PyJWTError as e:
        raise InvalidProof(f"malformed proof: {e}")
    if header.get("typ") != "dpop+jwt":
        raise InvalidProof("proof typ is not dpop+jwt")
    if header.get("alg") not in ALGORITHMS:
        raise InvalidProof(f"proof alg not allowed: {header.get('alg')}")
    jwk = header.get("jwk")
    if not isinstance(jwk, dict) or jwk.get("kty") != "EC" or "d" in jwk:
        raise InvalidProof("proof jwk missing, not EC, or contains a private key")
    try:
        key = jwt.algorithms.ECAlgorithm.from_jwk(json.dumps(jwk))
        claims = jwt.decode(proof, key, algorithms=ALGORITHMS, options={"require": ["jti", "htm", "htu", "iat"]})
    except (jwt.PyJWTError, ValueError) as e:
        raise InvalidProof(f"bad proof signature: {e}")

    if claims["htm"] != method:
        raise InvalidProof("proof htm does not match the request method")
    if claims["htu"] != url:
        raise InvalidProof("proof htu does not match the request URL")
    now = time.time()
    if not (now - MAX_AGE <= claims["iat"] <= now + CLOCK_SKEW):
        raise InvalidProof("proof too old or from the future")
    if claims.get("ath") != token_hash(access_token):
        raise InvalidProof("proof ath does not match the access token")
    if not seen.use("proof:" + claims["jti"], claims["iat"] + MAX_AGE + CLOCK_SKEW):
        raise InvalidProof("proof already used (replay)")
    return thumbprint(jwk)
