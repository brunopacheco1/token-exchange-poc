"""Read the participant registry from the Authority's Keycloak.

The registry is the list of Keycloak Organizations in the `authority` realm.
Each organization is one participant:
  alias               -> participant id (e.g. "a")
  enabled             -> is the participant currently a member of the dataspace?
  attributes.issuer   -> the participant's token issuer
  attributes.jwks_uri -> where to find the participant's public keys
"""

import os
import time

import requests

AUTHORITY_URL = os.environ.get("AUTHORITY_URL", "http://kc-authority:8080")
AUTHORITY_REALM = os.environ.get("AUTHORITY_REALM", "authority")
CLIENT_ID = os.environ["REGISTRY_CLIENT_ID"]  # one client per participant, e.g. registry-reader-b
CLIENT_SECRET = os.environ["REGISTRY_READER_SECRET"]


def _service_token() -> str:
    r = requests.post(
        f"{AUTHORITY_URL}/realms/{AUTHORITY_REALM}/protocol/openid-connect/token",
        data={"grant_type": "client_credentials", "client_id": CLIENT_ID, "client_secret": CLIENT_SECRET},
        timeout=30,
    )
    r.raise_for_status()
    return r.json()["access_token"]


def fetch_participants() -> list[dict]:
    """Return all participants, enabled or not."""
    r = requests.get(
        f"{AUTHORITY_URL}/admin/realms/{AUTHORITY_REALM}/organizations",
        params={"briefRepresentation": "false", "max": "1000"},
        headers={"Authorization": f"Bearer {_service_token()}"},
        timeout=30,
    )
    r.raise_for_status()
    participants = []
    for org in r.json():
        attrs = org.get("attributes") or {}
        issuer = (attrs.get("issuer") or [None])[0]
        jwks_uri = (attrs.get("jwks_uri") or [None])[0]
        if not issuer or not jwks_uri:
            continue  # incomplete entry: ignore it
        participants.append(
            {"id": org["alias"], "enabled": bool(org.get("enabled")), "issuer": issuer, "jwks_uri": jwks_uri}
        )
    return participants


class CachedRegistry:
    """Registry with a short cache, so revocation takes effect within `ttl` seconds."""

    def __init__(self, ttl: float):
        self.ttl = ttl
        self._loaded_at = 0.0
        self._by_issuer: dict[str, dict] = {}

    def participant_for_issuer(self, issuer: str) -> dict | None:
        """Return the participant only if it exists AND is enabled."""
        if time.monotonic() - self._loaded_at > self.ttl:
            self._by_issuer = {p["issuer"]: p for p in fetch_participants()}
            self._loaded_at = time.monotonic()
        p = self._by_issuer.get(issuer)
        return p if p and p["enabled"] else None
