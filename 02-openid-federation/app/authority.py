"""What the operator of the Authority does, through LightHouse's admin API.

Used by the tests, and run once at start (`python authority.py`) to set up the Authority:
its endpoints, how long statements live, and the first two members (a and b).

Two things are exchanged by hand in real life. Here, volumes stand in for that:
  /public/<x>.json   participant x -> Authority: "this is my federation key"
  /anchor/anchor.json  Authority -> every participant: "this is my name and key"
"""

import json
import os
import time

import requests

from tls import https_env

AUTHORITY_ID = https_env("AUTHORITY_ID", "https://authority")
ADMIN = https_env("AUTHORITY_ADMIN_URL", "https://authority:7673") + "/api/v1/admin"
STATEMENT_LIFETIME = int(os.environ.get("STATEMENT_LIFETIME", "600"))
USER, PASSWORD = "operator", os.environ["AUTHORITY_ADMIN_PASSWORD"]


def api(method: str, path: str, ok: tuple = (200, 201, 204), **kwargs) -> requests.Response:
    r = requests.request(method, ADMIN + path, auth=(USER, PASSWORD), timeout=10, **kwargs)
    if r.status_code not in ok:
        raise RuntimeError(f"{method} {path}: {r.status_code} {r.text}")
    return r


def public_keys(participant: str) -> list[dict]:
    with open(f"/public/{participant}.json") as f:
        return json.load(f)["keys"]


def find(entity_id: str) -> dict | None:
    return next((s for s in api("GET", "/subordinates").json() or [] if s["entity_id"] == entity_id), None)


def register(participant: str, entity_id: str, keys: list[dict]) -> None:
    """Make an entity a member: its key, and the short name only the Authority may give."""
    if find(entity_id) is None:
        api("POST", "/subordinates", json={"entity_id": entity_id, "status": "pending", "jwks": {"keys": keys},
                                           "registered_entity_types": ["openid_provider", "dataspace_participant"]})
    sid = find(entity_id)["id"]
    api("PUT", f"/subordinates/{sid}/metadata", json={"dataspace_participant": {"participant_id": participant}})
    set_status(entity_id, "active")


def set_status(entity_id: str, status: str) -> None:
    """active, or blocked (no longer a member; the entry is kept)."""
    api("PUT", f"/subordinates/{find(entity_id)['id']}/status", data=status, headers={"Content-Type": "text/plain"})


def set_keys(entity_id: str, keys: list[dict]) -> None:
    api("PUT", f"/subordinates/{find(entity_id)['id']}/jwks", json={"keys": keys})


def remove(entity_id: str) -> None:
    entry = find(entity_id)
    if entry:
        api("DELETE", f"/subordinates/{entry['id']}")


def set_lifetime(seconds: int) -> None:
    """How long statements live = the longest Authority outage the dataspace survives."""
    api("PUT", "/subordinates/lifetime", json=seconds)
    api("PUT", "/entity-configuration/lifetime", json=seconds)


def setup() -> None:
    deadline = time.time() + 120
    while True:
        try:
            requests.get(f"{AUTHORITY_ID}/.well-known/openid-federation", timeout=3).raise_for_status()
            members = {p: public_keys(p) for p in ("a", "b")}
            break
        except (requests.RequestException, OSError) as e:
            if time.time() > deadline:
                raise
            print(f"waiting for the Authority and the keys of a and b: {e}", flush=True)
            time.sleep(1)
    # Without any user LightHouse's admin API is open, so create one first (409: exists already).
    requests.post(ADMIN + "/users/", json={"username": USER, "password": PASSWORD}, timeout=10,
                  auth=(USER, PASSWORD))
    if requests.get(ADMIN + "/subordinates", timeout=10).status_code != 401:
        raise RuntimeError("the admin API still answers without a password")

    have = {e["type"] for e in api("GET", "/federation-endpoints").json() or []}
    for endpoint in ({"type": "fetch", "path": "/fetch"}, {"type": "list", "path": "/list"},
                     # Only used by the tests, to compare our resolver with LightHouse's.
                     # (LightHouse wants `config` as a JSON string.)
                     {"type": "resolve", "path": "/resolve", "config": json.dumps({"allowed_trust_anchors": [AUTHORITY_ID]})}):
        if endpoint["type"] not in have:
            api("POST", "/federation-endpoints", json=endpoint)
    set_lifetime(STATEMENT_LIFETIME)
    for p, keys in members.items():
        register(p, f"https://kc-{p}/realms/{p}", keys)

    anchor = {"entity_id": AUTHORITY_ID, "jwks": api("GET", "/entity-configuration/jwks").json()}
    with open("/anchor/anchor.json", "w") as f:
        json.dump(anchor, f)
    print(f"Authority ready: members {sorted(members)}, statements live {STATEMENT_LIFETIME} s", flush=True)


if __name__ == "__main__":
    setup()
