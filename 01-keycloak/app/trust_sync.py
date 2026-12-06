"""trust-sync: apply the Authority's registry to one participant's Keycloak.

Every participant runs its own instance (trust-sync-a, -b, -c), with its own
credentials: it needs admin rights on that participant's Keycloak only.

For every OTHER participant in the registry it keeps an identity provider
(type "jwt-authorization-grant") in the local realm:
  - created if missing,
  - enabled / disabled to follow the registry,
  - listed in the gateway client's "allowed identity providers".

It never deletes an identity provider: deleting would also delete the links
of local users (local mode records). Disabling is enough to stop trust.

Runs in a loop every SYNC_INTERVAL seconds.
"""

import json
import os
import sys
import time

import requests

from registry import fetch_participants

SELF_ID = os.environ["SELF_PARTICIPANT"]
KC_URL = os.environ["LOCAL_KC_URL"]
REALM = os.environ["LOCAL_REALM"]
SYNC_CLIENT_ID = os.environ.get("SYNC_CLIENT_ID", "trust-sync")
SYNC_CLIENT_SECRET = os.environ["TRUST_SYNC_SECRET"]
GATEWAY_CLIENT_ID = os.environ["GATEWAY_CLIENT_ID"]
INTERVAL = float(os.environ.get("SYNC_INTERVAL", "5"))
DATASPACE_AUDIENCE = os.environ["DATASPACE_AUDIENCE"]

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
            # The gateway sends the same assertion for every call while it is valid,
            # so reuse must be allowed. Acceptable here: only the confidential gateway
            # client may use this grant. See docs/keycloak.md.
            "jwtAuthorizationGrantAssertionReuseAllowed": "true",
            "jwtAuthorizationGrantMaxAllowedAssertionExpiration": "300",
            "jwtAuthorizationGrantAllowedClockSkew": "5",
        },
    }


def sync_once() -> None:
    participants = [p for p in fetch_participants() if p["id"] != SELF_ID]
    s = admin_session()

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

    # Participants that vanished from the registry: disable, never delete.
    known = {p["id"] for p in participants}
    for alias, idp in existing.items():
        if alias not in known and idp.get("providerId") == "jwt-authorization-grant" and idp.get("enabled"):
            idp["enabled"] = False
            s.put(f"{ADMIN}/identity-provider/instances/{alias}", json=idp, timeout=30).raise_for_status()
            log(f"disabled identity provider '{alias}' (not in registry)")

    # Gateway client: allowed identity providers = enabled participants.
    allowed = sorted(p["id"] for p in participants if p["enabled"])
    client = s.get(f"{ADMIN}/clients", params={"clientId": GATEWAY_CLIENT_ID}, timeout=30).json()[0]
    attrs = client.setdefault("attributes", {})
    want = {
        # Keycloak stores multi-valued attributes joined by "##".
        "oauth2.jwt.authorization.grant.idp": "##".join(allowed),
        # Accept the dataspace-wide audience from every participant
        # (instead of this Keycloak's own issuer URL).
        "oauth2.jwt.authorization.grant.audience": json.dumps(
            [{"key": a, "value": DATASPACE_AUDIENCE} for a in allowed], separators=(",", ":")
        ),
    }
    if any(attrs.get(k, "") != v for k, v in want.items()):
        attrs.update(want)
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
