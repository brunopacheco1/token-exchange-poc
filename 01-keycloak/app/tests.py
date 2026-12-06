"""Automated tests T1-T12 from docs/scenario.md, for every pair of participants.

Participants a, b, c. Each has:
  - a LINKED user (alice, bob, chloe): has a local record at the other participants,
  - an UNLINKED user (anna, ben, carl): has none,
  - a gateway with /catalog (remote mode) and /orders (local mode).

At start a and b are members. c runs but is not in the registry: it joins in T12.
Runs inside the compose network, so it sees the same hostnames (and token
issuers) as the services. Exits non-zero if any test fails.

Changes made during the tests are reverted at the end, so the tests can run again.
"""

import base64
import json
import os
import sys
import time
import uuid

import jwt
import requests
from cryptography.hazmat.primitives.asymmetric import rsa

PARTICIPANTS = ["a", "b", "c"]
LINKED = {"a": "alice", "b": "bob", "c": "chloe"}
UNLINKED = {"a": "anna", "b": "ben", "c": "carl"}
KC = {p: f"http://kc-{p}:8080" for p in PARTICIPANTS} | {"authority": "http://kc-authority:8080"}
GW = {p: f"http://gateway-{p}:8080" for p in PARTICIPANTS}
AUD = os.environ["DATASPACE_AUDIENCE"]
ADMIN_USER = os.environ["KC_ADMIN_USER"]
ADMIN_PW = os.environ["KC_ADMIN_PASSWORD"]
PROPAGATION_WAIT = float(os.environ.get("PROPAGATION_WAIT", "12"))  # > registry TTL + sync interval

results: list[tuple[str, str, bool, str]] = []


def check(test_id: str, name: str, ok: bool, detail: str = "") -> None:
    results.append((test_id, name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'}  {test_id:4} {name}" + (f"  [{detail}]" if not ok and detail else ""), flush=True)


# --- helpers ----------------------------------------------------------------------------

def password(user: str) -> str:
    return os.environ[f"{user.upper()}_PASSWORD"]


def user_token(p: str, user: str) -> str:
    r = requests.post(
        f"{KC[p]}/realms/{p}/protocol/openid-connect/token",
        data={"grant_type": "password", "client_id": f"app-{p}", "username": user, "password": password(user)},
        timeout=20,
    )
    r.raise_for_status()
    return r.json()["access_token"]


def admin(kc: str) -> requests.Session:
    r = requests.post(
        f"{KC[kc]}/realms/master/protocol/openid-connect/token",
        data={"grant_type": "password", "client_id": "admin-cli", "username": ADMIN_USER, "password": ADMIN_PW},
        timeout=20,
    )
    r.raise_for_status()
    s = requests.Session()
    s.headers["Authorization"] = f"Bearer {r.json()['access_token']}"
    return s


def call(p: str, path: str, token: str) -> requests.Response:
    return requests.get(f"{GW[p]}{path}", headers={"Authorization": f"Bearer {token}"}, timeout=30)


def claims(token: str) -> dict:
    return jwt.decode(token, options={"verify_signature": False})


def idp_state(p: str) -> dict[str, bool]:
    """Identity providers in participant p's Keycloak -> enabled, as trust-sync left them."""
    idps = admin(p).get(f"{KC[p]}/admin/realms/{p}/identity-provider/instances", timeout=20).json()
    return {i["alias"]: bool(i.get("enabled")) for i in idps}


def gateway_allowed(p: str) -> list[str]:
    c = admin(p).get(f"{KC[p]}/admin/realms/{p}/clients", params={"clientId": f"gateway-{p}"}, timeout=20).json()[0]
    return [x for x in c.get("attributes", {}).get("oauth2.jwt.authorization.grant.idp", "").split("##") if x]


# --- Authority actions (what the operator does) -----------------------------------------

def orgs(s: requests.Session) -> list[dict]:
    return s.get(f"{KC['authority']}/admin/realms/authority/organizations",
                 params={"briefRepresentation": "false"}, timeout=20).json()


def register_participant(alias: str) -> None:
    s = admin("authority")
    s.post(f"{KC['authority']}/admin/realms/authority/organizations", json={
        "name": f"Participant {alias.upper()}", "alias": alias, "enabled": True,
        "domains": [{"name": f"participant-{alias}.test"}],
        "attributes": {"issuer": [f"{KC[alias]}/realms/{alias}"],
                       "jwks_uri": [f"{KC[alias]}/realms/{alias}/protocol/openid-connect/certs"]},
    }, timeout=20).raise_for_status()


def deregister_participant(alias: str) -> None:
    s = admin("authority")
    for o in orgs(s):
        if o["alias"] == alias:
            s.delete(f"{KC['authority']}/admin/realms/authority/organizations/{o['id']}", timeout=20).raise_for_status()


def set_participant_enabled(alias: str, enabled: bool) -> None:
    s = admin("authority")
    org = next(o for o in orgs(s) if o["alias"] == alias)
    org["enabled"] = enabled
    s.put(f"{KC['authority']}/admin/realms/authority/organizations/{org['id']}", json=org, timeout=20).raise_for_status()


# --- Participant-local actions ------------------------------------------------------------

def set_user_enabled(p: str, username: str, enabled: bool) -> None:
    s = admin(p)
    base = f"{KC[p]}/admin/realms/{p}/users"
    u = s.get(base, params={"username": username, "exact": "true"}, timeout=20).json()[0]
    s.put(f"{base}/{u['id']}", json={"enabled": enabled}, timeout=20).raise_for_status()


def set_client_token_lifespan(p: str, client_id: str, seconds: str | None) -> None:
    s = admin(p)
    base = f"{KC[p]}/admin/realms/{p}/clients"
    c = s.get(base, params={"clientId": client_id}, timeout=20).json()[0]
    c.setdefault("attributes", {})["access.token.lifespan"] = seconds  # None removes the override
    s.put(f"{base}/{c['id']}", json=c, timeout=20).raise_for_status()


# --- readiness ----------------------------------------------------------------------------

def members_trust_each_other(members: list[str]) -> bool:
    for p in members:
        state, allowed = idp_state(p), gateway_allowed(p)
        for q in members:
            if q != p and not (state.get(q) and q in allowed):
                return False
    return True


def wait_for(cond, what: str, timeout: float = 300) -> None:
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            if cond():
                return
        except Exception as e:  # services may still be starting
            last = e
        time.sleep(3)
    raise TimeoutError(f"timed out waiting for: {what} ({last})")


def gateways_up() -> bool:
    return all(requests.get(f"{GW[p]}/health", timeout=5).status_code == 200 for p in PARTICIPANTS)


# --- the pair checks (T3-T6) --------------------------------------------------------------

def fresh_tokens() -> dict:
    """User tokens live 4 minutes; the run can be longer, so refresh between phases."""
    return {u: user_token(p, u) for p in PARTICIPANTS for u in (LINKED[p], UNLINKED[p])}


def check_pair(home: str, target: str, tokens: dict) -> None:
    pair = f"{home}->{target}"
    linked, unlinked = tokens[LINKED[home]], tokens[UNLINKED[home]]

    r = call(target, "/catalog", unlinked)
    check("T3", f"{pair}: {UNLINKED[home]} /catalog (remote) -> 200", r.status_code == 200, f"{r.status_code} {r.text}")
    r = call(target, "/orders", unlinked)
    check("T4", f"{pair}: {UNLINKED[home]} /orders (local, unknown) -> 403", r.status_code == 403, f"{r.status_code} {r.text}")
    r = call(target, "/orders", linked)
    check("T5", f"{pair}: {LINKED[home]} /orders (local) -> 200", r.status_code == 200, f"{r.status_code} {r.text}")
    body = r.json() if r.status_code == 200 else {}
    check("T6", f"{pair}: service-{target} sees user, home, local record, roles",
          body.get("service") == f"service-{target}" and body.get("user") == LINKED[home]
          and body.get("home_participant") == home and body.get("trust_mode") == "local"
          and body.get("local_user") == f"{LINKED[home]}@{home}" and "orders-reader" in body.get("roles", []),
          json.dumps(body))


def main() -> None:
    # Start from the known state, even after an aborted run.
    wait_for(gateways_up, "gateways")
    deregister_participant("c")
    set_participant_enabled("a", True)
    for p in PARTICIPANTS:
        for q in PARTICIPANTS:
            if q != p:
                set_user_enabled(p, f"{LINKED[q]}@{q}", True)
    wait_for(lambda: members_trust_each_other(["a", "b"]), "trust-sync: a and b trust each other")
    wait_for(lambda: not idp_state("a").get("c") and not idp_state("b").get("c"),
             "trust-sync: a and b do not trust c yet")

    # T1: every user gets a token from their home IdP, with the dataspace audience.
    tokens = {}
    for p in PARTICIPANTS:
        for user in (LINKED[p], UNLINKED[p]):
            try:
                tokens[user] = user_token(p, user)
                c = claims(tokens[user])
                ok = c["iss"] == f"{KC[p]}/realms/{p}" and c["aud"] == AUD
                check("T1", f"{user}@{p} gets a token (iss kc-{p}, aud dataspace)", ok, f"iss={c.get('iss')} aud={c.get('aud')}")
            except Exception as e:
                check("T1", f"{user}@{p} gets a token", False, str(e))
    if not all(r[2] for r in results):
        return finish()

    # T2: services are only reachable through their gateway.
    for p in PARTICIPANTS:
        try:
            requests.get(f"http://service-{p}:8000/catalog", timeout=3)
            check("T2", f"service-{p} not reachable without gateway-{p}", False, "service answered")
        except requests.RequestException:
            check("T2", f"service-{p} not reachable without gateway-{p}", True)

    # T7: each participant's own users, at their own gateway.
    for p in PARTICIPANTS:
        for user in (LINKED[p], UNLINKED[p]):
            r1, r2 = call(p, "/catalog", tokens[user]), call(p, "/orders", tokens[user])
            check("T7", f"{p}->{p}: own user {user} /catalog and /orders -> 200",
                  r1.status_code == 200 and r2.status_code == 200 and r2.json().get("trust_mode") == "local-user",
                  f"{r1.status_code} {r2.status_code}")

    # T3-T6 between the current members.
    for home, target in [("a", "b"), ("b", "a")]:
        check_pair(home, target, tokens)

    # T12: participant c joins. Before: a and b reject c's users. Only the Authority acts.
    before = {t: (call(t, "/catalog", tokens["carl"]).status_code, call(t, "/orders", tokens["chloe"]).status_code)
              for t in ("a", "b")}
    check("T12", "before joining: c's users -> 401 at a and b",
          all(v == (401, 401) for v in before.values()), json.dumps(before))
    register_participant("c")
    time.sleep(PROPAGATION_WAIT)
    try:
        wait_for(lambda: members_trust_each_other(["a", "b", "c"]), "every trust-sync trusts every member", timeout=60)
        check("T12", "after joining: every trust-sync created the IdPs (no manual step at a, b or c)", True)
    except TimeoutError as e:
        check("T12", "after joining: every trust-sync created the IdPs", False, str(e))

    # T3-T6 for every pair that involves c.
    tokens = fresh_tokens()
    for home, target in [("a", "c"), ("b", "c"), ("c", "a"), ("c", "b")]:
        check_pair(home, target, tokens)

    tokens = fresh_tokens()
    # T8: an issuer that is not a participant, at every gateway.
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = int(time.time())
    forged = jwt.encode({"iss": "http://kc-evil:8080/realms/evil", "sub": "mallory", "aud": AUD, "iat": now,
                         "exp": now + 120, "jti": str(uuid.uuid4())}, key, algorithm="RS256")
    codes = {p: (call(p, "/catalog", forged).status_code, call(p, "/orders", forged).status_code) for p in PARTICIPANTS}
    check("T8", "non-participant issuer -> 401 at every gateway", all(v == (401, 401) for v in codes.values()), json.dumps(codes))

    # T11: tampered, signed with the wrong key, expired - at the other gateways.
    alice = tokens["alice"]
    head, payload, sig = alice.split(".")
    pl = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    pl["preferred_username"] = "admin"
    tampered = ".".join([head, base64.urlsafe_b64encode(json.dumps(pl).encode()).decode().rstrip("="), sig])
    wrong_key = jwt.encode({**claims(alice), "jti": str(uuid.uuid4())}, key, algorithm="RS256",
                           headers={"kid": jwt.get_unverified_header(alice)["kid"]})
    set_client_token_lifespan("a", "app-a", "2")
    try:
        expired = user_token("a", "alice")
    finally:
        set_client_token_lifespan("a", "app-a", None)
    time.sleep(4)
    bad = {"tampered": tampered, "wrong-key": wrong_key, "expired": expired}
    codes = {f"{name}@{p}": (call(p, "/catalog", t).status_code, call(p, "/orders", t).status_code)
             for name, t in bad.items() for p in ("b", "c")}
    check("T11", "tampered / wrong key / expired -> 401 at b and c", all(v == (401, 401) for v in codes.values()), json.dumps(codes))

    # T10: b blocks alice's local record. Only b is affected, only local mode.
    set_user_enabled("b", "alice@a", False)
    try:
        r1, r2, r3 = call("b", "/orders", alice), call("b", "/catalog", alice), call("c", "/orders", alice)
        check("T10", "b disables alice@a: b /orders 403, b /catalog 200, c /orders still 200",
              (r1.status_code, r2.status_code, r3.status_code) == (403, 200, 200),
              f"{r1.status_code} {r2.status_code} {r3.status_code}")
    finally:
        set_user_enabled("b", "alice@a", True)

    # T9: the Authority removes a. a's users are rejected everywhere; b <-> c keeps working.
    set_participant_enabled("a", False)
    try:
        time.sleep(PROPAGATION_WAIT)
        codes = {t: (call(t, "/catalog", tokens["anna"]).status_code, call(t, "/orders", alice).status_code) for t in ("b", "c")}
        others = (call("c", "/orders", tokens["bob"]).status_code, call("b", "/orders", tokens["chloe"]).status_code)
        check("T9", "a removed: a's users -> 401 at b and c; b<->c still 200",
              all(v == (401, 401) for v in codes.values()) and others == (200, 200),
              f"{json.dumps(codes)} b<->c={others}")
    finally:
        set_participant_enabled("a", True)

    # Back to the initial state: c leaves again.
    deregister_participant("c")
    time.sleep(PROPAGATION_WAIT)
    finish()


def finish() -> None:
    failed = [r for r in results if not r[2]]
    print(f"\n{len(results) - len(failed)}/{len(results)} passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
