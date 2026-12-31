"""trust-sync: apply the federation's membership to one participant's Keycloak.

Every participant runs its own instance (trust-sync-a, -b, -c), with its own
credentials: it needs admin rights on that participant's Keycloak only.

Inbound (other participants' users coming here). For every OTHER participant
it keeps an identity provider (type "jwt-authorization-grant") in the local realm:
  - created if missing, one-time assertions only (no reuse),
  - enabled / disabled to follow the membership,
  - listed in the gateway client's "allowed identity providers".
It never deletes an identity provider: deleting would also delete the links
of local users (local mode records). Disabling is enough to stop trust.

Outbound (this participant's users going elsewhere). For every other ENABLED
participant it keeps:
  - a "target" client whose clientId is that participant's issuer URL,
  - an audience mapper on the egress client for that target.
The egress client can then exchange a user's token for a token aimed at
exactly one target (aud = target issuer). Disabled or removed participants
lose their mapper, so no token can be aimed at them any more.

Runs in a loop every SYNC_INTERVAL seconds.
"""

import os
import sys
import time

import requests

from federation import Federation
from tls import https_env

SELF_ID = os.environ["SELF_PARTICIPANT"]
KC_URL = https_env("LOCAL_KC_URL")
REALM = os.environ["LOCAL_REALM"]
SYNC_CLIENT_ID = os.environ.get("SYNC_CLIENT_ID", "trust-sync")
SYNC_CLIENT_SECRET = os.environ["TRUST_SYNC_SECRET"]
GATEWAY_CLIENT_ID = os.environ["GATEWAY_CLIENT_ID"]
EGRESS_CLIENT_ID = os.environ["EGRESS_CLIENT_ID"]
INTERVAL = float(os.environ.get("SYNC_INTERVAL", "5"))
MAPPER_PREFIX = "target-"

federation = Federation.from_env()

ADMIN = f"{KC_URL}/admin/realms/{REALM}"


def log(msg: str) -> None:
    print(f"[trust-sync-{SELF_ID}] {msg}", flush=True)


def admin_session() -> requests.Session:
    r = requests.post(
        f"{KC_URL}/realms/{REALM}/protocol/openid-connect/token",
        data={"grant_type": "client_credentials", "client_id": SYNC_CLIENT_ID, "client_secret": SYNC_CLIENT_SECRET},
        timeout=30,
    )
    r.raise_for_status()
    s = requests.Session()
    s.headers["Authorization"] = f"Bearer {r.json()['access_token']}"
    return s


def desired_idp(p: dict) -> dict:
    return {
        "alias": p["id"],
        "displayName": f"Participant {p['id'].upper()}",
        "providerId": "jwt-authorization-grant",
        "enabled": p["enabled"],
        "config": {
            "issuer": p["issuer"],
            "useJwksUrl": "true",
            "jwksUrl": p["jwks_uri"],
            "jwtAuthorizationGrantEnabled": "true",
            # One-time assertions: a token aimed at us can be traded only once.
            "jwtAuthorizationGrantAssertionReuseAllowed": "false",
            "jwtAuthorizationGrantMaxAllowedAssertionExpiration": "300",
            "jwtAuthorizationGrantAllowedClockSkew": "5",
        },
    }


def client_by_id(s: requests.Session, client_id: str) -> dict | None:
    found = s.get(f"{ADMIN}/clients", params={"clientId": client_id}, timeout=30).json()
    return found[0] if found else None


def sync_targets(s: requests.Session, registry: list[dict]) -> None:
    """Outbound: one target client + one egress audience mapper per reachable participant."""
    targets = {p["id"]: p["issuer"] for p in registry if p["enabled"] and p["id"] != SELF_ID}

    for pid, issuer in targets.items():
        if client_by_id(s, issuer) is None:
            s.post(f"{ADMIN}/clients", json={
                "clientId": issuer, "name": f"Target participant {pid}",
                "description": "Audience only: tokens for this participant are exchanged for this client id.",
                "enabled": True, "publicClient": False, "standardFlowEnabled": False,
                "directAccessGrantsEnabled": False, "serviceAccountsEnabled": False,
            }, timeout=30).raise_for_status()
            log(f"created target client '{issuer}'")

    egress = client_by_id(s, EGRESS_CLIENT_ID)
    mappers_url = f"{ADMIN}/clients/{egress['id']}/protocol-mappers/models"
    have = {m["name"]: m for m in s.get(mappers_url, timeout=30).json() if m["name"].startswith(MAPPER_PREFIX)}
    want = {MAPPER_PREFIX + pid: issuer for pid, issuer in targets.items()}
    for name, issuer in want.items():
        if name not in have:
            s.post(mappers_url, json={
                "name": name, "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper",
                "config": {"included.client.audience": issuer, "access.token.claim": "true",
                           "id.token.claim": "false", "introspection.token.claim": "true"},
            }, timeout=30).raise_for_status()
            log(f"egress may now aim tokens at '{issuer}'")
    for name, m in have.items():
        if name not in want:
            s.delete(f"{mappers_url}/{m['id']}", timeout=30).raise_for_status()
            log(f"egress may no longer aim tokens at '{m['config'].get('included.client.audience')}'")


def sync_once() -> None:
    # Raises if membership is unknown (Authority never reached): then nothing is changed.
    # During an outage, members stay in this list until their trust chain expires.
    registry = federation.participants()
    participants = [p for p in registry if p["id"] != SELF_ID]
    s = admin_session()
    sync_targets(s, registry)

    existing = {i["alias"]: i for i in s.get(f"{ADMIN}/identity-provider/instances", timeout=30).json()}
    for p in participants:
        want = desired_idp(p)
        have = existing.get(p["id"])
        if have is None:
            s.post(f"{ADMIN}/identity-provider/instances", json=want, timeout=30).raise_for_status()
            log(f"created identity provider '{p['id']}' (enabled={p['enabled']})")
        else:
            changed = have.get("enabled") != want["enabled"] or any(
                have.get("config", {}).get(k) != v for k, v in want["config"].items()
            )
            if changed:
                merged = {**have, **{k: v for k, v in want.items() if k != "config"}}
                merged["config"] = {**have.get("config", {}), **want["config"]}
                s.put(f"{ADMIN}/identity-provider/instances/{p['id']}", json=merged, timeout=30).raise_for_status()
                log(f"updated identity provider '{p['id']}' (enabled={p['enabled']})")

    # Participants that are no longer members: disable, never delete.
    known = {p["id"] for p in participants}
    for alias, idp in existing.items():
        if alias not in known and idp.get("providerId") == "jwt-authorization-grant" and idp.get("enabled"):
            idp["enabled"] = False
            s.put(f"{ADMIN}/identity-provider/instances/{alias}", json=idp, timeout=30).raise_for_status()
            log(f"disabled identity provider '{alias}' (not a member)")

    # Gateway client: allowed identity providers = enabled participants.
    allowed = sorted(p["id"] for p in participants if p["enabled"])
    client = client_by_id(s, GATEWAY_CLIENT_ID)
    attrs = client.setdefault("attributes", {})
    # Keycloak stores multi-valued attributes joined by "##". No custom audience:
    # Keycloak's default check (aud = this realm's issuer) is what we want.
    want = "##".join(allowed)
    if attrs.get("oauth2.jwt.authorization.grant.idp", "") != want:
        attrs["oauth2.jwt.authorization.grant.idp"] = want
        s.put(f"{ADMIN}/clients/{client['id']}", json=client, timeout=30).raise_for_status()
        log(f"gateway allowed identity providers = {allowed}")


def main() -> None:
    once = "--once" in sys.argv
    while True:
        try:
            sync_once()
        except Exception as e:  # keep looping: Keycloak may still be starting
            log(f"sync failed: {e}")
            if once:
                sys.exit(1)
        if once:
            return
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
