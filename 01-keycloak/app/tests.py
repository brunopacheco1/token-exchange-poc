"""Automated tests T1-T20 from docs/scenario.md, for every pair of participants.

Participants a, b, c. Each has:
  - a LINKED user (alice, bob, chloe): has a local record at the other participants,
  - an UNLINKED user (anna, ben, carl): has none,
  - an app backend (users log in there), an egress (the way out) and a gateway
    with /catalog (remote) and /orders (local).

Users log in at their app backend and call with the session cookie:
    POST http://app-<home>:8080/login, then GET http://app-<home>:8080/<target>/<path>.

At start a and b are members. c runs but is not in the registry: it joins in T12.
Runs inside the compose network, so it sees the same hostnames (and token
issuers) as the services. It is on every X-users network (it plays the users)
and on the dataspace network (it plays an outsider). Exits non-zero if any test fails.

For the replay tests (T11, T13-T18, T20) the tests also play A's app backend and
egress-a: they get real user tokens and DPoP-bound tokens, then try to misuse them
the way an attacker would.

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

import dpop

PARTICIPANTS = ["a", "b", "c"]
LINKED = {"a": "alice", "b": "bob", "c": "chloe"}
UNLINKED = {"a": "anna", "b": "ben", "c": "carl"}
KC = {p: f"http://kc-{p}:8080" for p in PARTICIPANTS} | {"authority": "http://kc-authority:8080"}
ISSUER = {p: f"{KC[p]}/realms/{p}" for p in PARTICIPANTS}
GW = {p: f"http://gateway-{p}:8080" for p in PARTICIPANTS}
APP = {p: f"http://app-{p}:8080" for p in PARTICIPANTS}
EGRESS_A = "http://egress-a:8080"  # from the tests: its dataspace address (T19)
ADMIN_USER = os.environ["KC_ADMIN_USER"]
ADMIN_PW = os.environ["KC_ADMIN_PASSWORD"]
EGRESS_A_SECRET = os.environ["EGRESS_A_SECRET"]
APP_A_SECRET = os.environ["APP_A_SECRET"]
PROPAGATION_WAIT = float(os.environ.get("PROPAGATION_WAIT", "12"))  # > registry TTL + sync interval

results: list[tuple[str, str, bool, str]] = []


def check(test_id: str, name: str, ok: bool, detail: str = "") -> None:
    results.append((test_id, name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'}  {test_id:4} {name}" + (f"  [{detail}]" if not ok and detail else ""), flush=True)


# --- helpers ----------------------------------------------------------------------------

def password(user: str) -> str:
    return os.environ[f"{user.upper()}_PASSWORD"]


def login(p: str, user: str) -> requests.Session:
    """What a user does: log in at the home app backend. Returns a session with the cookie."""
    s = requests.Session()
    s.post(f"{APP[p]}/login", data={"username": user, "password": password(user)}, timeout=30).raise_for_status()
    return s


def alice_token() -> str:
    """alice's user token, as A's app backend holds it (the tests play the backend)."""
    r = requests.post(f"{ISSUER['a']}/protocol/openid-connect/token", auth=("app-a", APP_A_SECRET), timeout=60,
                      data={"grant_type": "password", "username": "alice", "password": password("alice")})
    r.raise_for_status()
    return r.json()["access_token"]


_admin_cache: dict[str, tuple[float, requests.Session]] = {}


def admin(kc: str) -> requests.Session:
    """Admin session for one Keycloak. Reused for 50 s (admin tokens live 60 s):
    every login hashes the password, which is slow on a busy laptop."""
    cached = _admin_cache.get(kc)
    if cached and time.time() < cached[0]:
        return cached[1]
    r = requests.post(
        f"{KC[kc]}/realms/master/protocol/openid-connect/token",
        data={"grant_type": "password", "client_id": "admin-cli", "username": ADMIN_USER, "password": ADMIN_PW},
        timeout=60,
    )
    r.raise_for_status()
    s = requests.Session()
    s.headers["Authorization"] = f"Bearer {r.json()['access_token']}"
    _admin_cache[kc] = (time.time() + 50, s)
    return s


def call(home: str, target: str, path: str, session: requests.Session) -> requests.Response:
    """What a user does: call `target` through the home app backend, with the session cookie."""
    return session.get(f"{APP[home]}/{target}{path}", timeout=60)


def claims(token: str) -> dict:
    return jwt.decode(token, options={"verify_signature": False})


# --- playing egress-a / an attacker -------------------------------------------------------

def bound_token(user_tok: str, target: str, key: dpop.Key) -> str:
    """Do what egress-a does: exchange alice's token for a DPoP-bound token aimed at `target`."""
    ep = f"{ISSUER['a']}/protocol/openid-connect/token"
    r = requests.post(ep, auth=("egress-a", EGRESS_A_SECRET), headers={"DPoP": key.proof("POST", ep)}, data={
        "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange", "subject_token": user_tok,
        "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
        "requested_token_type": "urn:ietf:params:oauth:token-type:access_token", "audience": ISSUER[target]}, timeout=60)
    r.raise_for_status()
    return r.json()["access_token"]


def direct(target: str, path: str, token: str, proof: str | None, scheme: str = "DPoP") -> requests.Response:
    """Call a gateway directly, with whatever token and proof we have."""
    headers = {"Authorization": f"{scheme} {token}"}
    if proof:
        headers["DPoP"] = proof
    return requests.get(f"{GW[target]}{path}", headers=headers, timeout=30)


def signed_call(target: str, path: str, token: str, key: dpop.Key) -> requests.Response:
    return direct(target, path, token, key.proof("GET", f"{GW[target]}{path}", token))


# --- Keycloak state, as trust-sync left it ---------------------------------------------------

def idp_state(p: str) -> dict[str, bool]:
    idps = admin(p).get(f"{KC[p]}/admin/realms/{p}/identity-provider/instances", timeout=60).json()
    return {i["alias"]: bool(i.get("enabled")) for i in idps}


def client(p: str, client_id: str) -> dict:
    return admin(p).get(f"{KC[p]}/admin/realms/{p}/clients", params={"clientId": client_id}, timeout=60).json()[0]


def gateway_allowed(p: str) -> list[str]:
    c = client(p, f"gateway-{p}")
    return [x for x in c.get("attributes", {}).get("oauth2.jwt.authorization.grant.idp", "").split("##") if x]


def egress_targets(p: str) -> set[str]:
    """Participants egress-p may aim tokens at (one audience mapper each)."""
    c = client(p, f"egress-{p}")
    ms = admin(p).get(f"{KC[p]}/admin/realms/{p}/clients/{c['id']}/protocol-mappers/models", timeout=60).json()
    return {m["name"][len("target-"):] for m in ms if m["name"].startswith("target-")}


# --- Authority actions (what the operator does) -----------------------------------------

def orgs(s: requests.Session) -> list[dict]:
    return s.get(f"{KC['authority']}/admin/realms/authority/organizations",
                 params={"briefRepresentation": "false"}, timeout=60).json()


def register_participant(alias: str) -> None:
    s = admin("authority")
    s.post(f"{KC['authority']}/admin/realms/authority/organizations", json={
        "name": f"Participant {alias.upper()}", "alias": alias, "enabled": True,
        "domains": [{"name": f"participant-{alias}.test"}],
        "attributes": {"issuer": [ISSUER[alias]],
                       "jwks_uri": [f"{ISSUER[alias]}/protocol/openid-connect/certs"],
                       "gateway_url": [GW[alias]]},
    }, timeout=60).raise_for_status()


def deregister_participant(alias: str) -> None:
    s = admin("authority")
    for o in orgs(s):
        if o["alias"] == alias:
            s.delete(f"{KC['authority']}/admin/realms/authority/organizations/{o['id']}", timeout=60).raise_for_status()


def set_participant_enabled(alias: str, enabled: bool) -> None:
    s = admin("authority")
    org = next(o for o in orgs(s) if o["alias"] == alias)
    org["enabled"] = enabled
    s.put(f"{KC['authority']}/admin/realms/authority/organizations/{org['id']}", json=org, timeout=60).raise_for_status()


# --- Participant-local actions ------------------------------------------------------------

def set_user_enabled(p: str, username: str, enabled: bool) -> None:
    s = admin(p)
    base = f"{KC[p]}/admin/realms/{p}/users"
    u = s.get(base, params={"username": username, "exact": "true"}, timeout=60).json()[0]
    s.put(f"{base}/{u['id']}", json={"enabled": enabled}, timeout=60).raise_for_status()


def set_client_token_lifespan(p: str, client_id: str, seconds: str | None) -> None:
    s = admin(p)
    c = client(p, client_id)
    c.setdefault("attributes", {})["access.token.lifespan"] = seconds  # None removes the override
    s.put(f"{KC[p]}/admin/realms/{p}/clients/{c['id']}", json=c, timeout=60).raise_for_status()


# --- readiness ----------------------------------------------------------------------------

def members_trust_each_other(members: list[str]) -> bool:
    """Inbound (IdP + gateway allowed list) and outbound (egress targets) are in place."""
    for p in members:
        state, allowed, targets = idp_state(p), gateway_allowed(p), egress_targets(p)
        for q in members:
            if q != p and not (state.get(q) and q in allowed and q in targets):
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


def services_up() -> bool:
    return all(requests.get(f"{u}/health", timeout=5).status_code == 200
               for p in PARTICIPANTS for u in (GW[p], APP[p]))


# --- the pair checks (T3-T6) --------------------------------------------------------------

def fresh_sessions() -> dict:
    """User tokens live 4 minutes; the run can be longer, so log in again between phases."""
    return {u: login(p, u) for p in PARTICIPANTS for u in (LINKED[p], UNLINKED[p])}


def check_pair(home: str, target: str, tokens: dict) -> None:
    pair = f"{home}->{target}"
    linked, unlinked = tokens[LINKED[home]], tokens[UNLINKED[home]]

    r = call(home, target, "/catalog", unlinked)
    check("T3", f"{pair}: {UNLINKED[home]} /catalog (remote) -> 200", r.status_code == 200, f"{r.status_code} {r.text}")
    r = call(home, target, "/orders", unlinked)
    check("T4", f"{pair}: {UNLINKED[home]} /orders (local, unknown) -> 403", r.status_code == 403, f"{r.status_code} {r.text}")
    r = call(home, target, "/orders", linked)
    check("T5", f"{pair}: {LINKED[home]} /orders (local) -> 200", r.status_code == 200, f"{r.status_code} {r.text}")
    body = r.json() if r.status_code == 200 else {}
    check("T6", f"{pair}: service-{target} sees user, home, local record, roles",
          body.get("service") == f"service-{target}" and body.get("user") == LINKED[home]
          and body.get("home_participant") == home and body.get("trust_mode") == "local"
          and body.get("local_user") == f"{LINKED[home]}@{home}" and "orders-reader" in body.get("roles", []),
          json.dumps(body))


# --- replay tests (T13-T19) ---------------------------------------------------------------

def replay_tests(alice: str) -> None:
    key = dpop.Key()  # the "egress-a" key, in the hands of the tests

    # T13: a token aimed at b, replayed at c (by b, or by anyone who saw it).
    t = bound_token(alice, "b", key)
    r_c = signed_call("c", "/catalog", t, key)
    r_b = signed_call("b", "/catalog", t, key)
    check("T13", "token aimed at b, replayed at c -> 401 (and it works at b)",
          (r_c.status_code, r_b.status_code) == (401, 200), f"c={r_c.status_code} {r_c.text} b={r_b.status_code}")

    # T14: a stolen DPoP-bound token without a proof, or presented as a plain bearer token.
    t = bound_token(alice, "b", key)
    r1 = direct("b", "/catalog", t, None)
    r2 = direct("b", "/catalog", t, None, scheme="Bearer")
    check("T14", "bound token without DPoP proof, or as Bearer -> 401",
          (r1.status_code, r2.status_code) == (401, 401), f"{r1.status_code} {r2.status_code}")

    # T15: a captured request (token + proof) sent again.
    t = bound_token(alice, "b", key)
    proof = key.proof("GET", f"{GW['b']}/catalog", t)
    r1, r2 = direct("b", "/catalog", t, proof), direct("b", "/catalog", t, proof)
    check("T15", "same request replayed (same proof) -> first 200, replay 401",
          (r1.status_code, r2.status_code) == (200, 401), f"{r1.status_code} {r2.status_code} {r2.text}")

    # T16: the same token again, even with a new valid proof: one token per request.
    t = bound_token(alice, "b", key)
    r1, r2 = signed_call("b", "/orders", t, key), signed_call("b", "/orders", t, key)
    check("T16", "same token, new proof -> first 200, second 401",
          (r1.status_code, r2.status_code) == (200, 401), f"{r1.status_code} {r2.status_code} {r2.text}")

    # T17: a stolen token, proof made with the attacker's own key.
    t = bound_token(alice, "b", key)
    attacker = dpop.Key()
    r = signed_call("b", "/catalog", t, attacker)
    check("T17", "stolen bound token, proof by another key -> 401", r.status_code == 401, f"{r.status_code} {r.text}")

    # T18: alice's own user token (stolen from A's app backend) sent straight to another participant.
    r1 = direct("b", "/catalog", alice, None, scheme="Bearer")
    r2 = direct("b", "/catalog", alice, attacker.proof("GET", f"{GW['b']}/catalog", alice))
    check("T18", "stolen user token at another gateway (Bearer or with a proof) -> 401",
          (r1.status_code, r2.status_code) == (401, 401), f"{r1.status_code} {r2.status_code}")

    # T19: the egress can only be used by A's app backend. From the dataspace network,
    # even with a valid user token of A, it refuses. (Users have no route to a-apps at all.)
    r = requests.get(f"{EGRESS_A}/b/catalog", headers={"Authorization": f"Bearer {alice}"}, timeout=10)
    check("T19", "egress-a refuses callers outside a-apps (valid user token from the dataspace -> 403)",
          r.status_code == 403, f"{r.status_code} {r.text}")

    # T20: the internal path and the app backend are closed to outsiders.
    r1 = direct("a", "/catalog", alice, None, scheme="Bearer")  # from the dataspace, not from a-apps
    r2 = requests.get(f"{APP['a']}/a/catalog", timeout=10)  # no session cookie
    r3 = requests.get(f"{APP['a']}/a/catalog", cookies={"session": "guessed"}, timeout=10)
    check("T20", "own gateway refuses bearer tokens from outside; app backend refuses calls without a session",
          (r1.status_code, r2.status_code, r3.status_code) == (401, 401, 401),
          f"{r1.status_code} {r2.status_code} {r3.status_code}")


def main() -> None:
    # Start from the known state, even after an aborted run.
    wait_for(services_up, "egress and gateways")
    deregister_participant("c")
    set_participant_enabled("a", True)
    for p in PARTICIPANTS:
        for q in PARTICIPANTS:
            if q != p:
                set_user_enabled(p, f"{LINKED[q]}@{q}", True)
    wait_for(lambda: members_trust_each_other(["a", "b"]), "trust-sync: a and b trust each other")
    # c is not a member yet, but its own trust-sync already reads the registry: wait for
    # it, so T12 "before" tests the members' gateways, not c's first sync.
    wait_for(lambda: {"a", "b"} <= egress_targets("c"), "trust-sync: c can aim tokens at a and b")
    wait_for(lambda: not idp_state("a").get("c") and not idp_state("b").get("c")
             and "c" not in egress_targets("a") | egress_targets("b"), "trust-sync: a and b do not trust c yet")

    # T1: every user logs in at their home app backend. The token stays there; it is
    # from the home IdP and only for the home egress and gateway.
    tokens = {}
    for p in PARTICIPANTS:
        for user in (LINKED[p], UNLINKED[p]):
            try:
                tokens[user] = login(p, user)
                me = tokens[user].get(f"{APP[p]}/me", timeout=10).json()
                aud = me.get("aud") if isinstance(me.get("aud"), list) else [me.get("aud")]
                ok = me.get("user") == user and me.get("iss") == ISSUER[p] and set(aud) == {f"egress-{p}", f"gateway-{p}"}
                check("T1", f"{user}@{p} logs in at app-{p} (token: iss kc-{p}, aud egress-{p} + gateway-{p} only)", ok,
                      json.dumps(me))
            except Exception as e:
                check("T1", f"{user}@{p} logs in at app-{p}", False, str(e))
    if not all(r[2] for r in results):
        return finish()

    # T2: services are only reachable through their gateway.
    for p in PARTICIPANTS:
        try:
            requests.get(f"http://service-{p}:8000/catalog", timeout=3)
            check("T2", f"service-{p} not reachable without gateway-{p}", False, "service answered")
        except requests.RequestException:
            check("T2", f"service-{p} not reachable without gateway-{p}", True)

    # T7: each participant's own users, at their own gateway (internal path, from the app backend).
    for p in PARTICIPANTS:
        for user in (LINKED[p], UNLINKED[p]):
            r1, r2 = call(p, p, "/catalog", tokens[user]), call(p, p, "/orders", tokens[user])
            check("T7", f"{p}->{p}: own user {user} /catalog and /orders -> 200",
                  r1.status_code == 200 and r2.status_code == 200 and r2.json().get("trust_mode") == "local-user",
                  f"{r1.status_code} {r2.status_code} {r2.text}")

    # T3-T6 between the current members.
    for home, target in [("a", "b"), ("b", "a")]:
        check_pair(home, target, tokens)

    # T12: participant c joins. Before: no traffic between c and the members. Only the Authority acts.
    before = {f"c->{t}": (call("c", t, "/catalog", tokens["carl"]).status_code,
                          call("c", t, "/orders", tokens["chloe"]).status_code) for t in ("a", "b")}
    before |= {f"{h}->c": (call(h, "c", "/catalog", tokens[UNLINKED[h]]).status_code,) for h in ("a", "b")}
    check("T12", "before joining: c's users -> 401 at a and b; a and b cannot aim tokens at c (403)",
          all(v == (401, 401) for k, v in before.items() if k.startswith("c->"))
          and all(v == (403,) for k, v in before.items() if k.endswith("->c")), json.dumps(before))
    register_participant("c")
    time.sleep(PROPAGATION_WAIT)
    try:
        wait_for(lambda: members_trust_each_other(["a", "b", "c"]), "every trust-sync trusts every member", timeout=60)
        check("T12", "after joining: every trust-sync set up inbound and outbound trust (no manual step)", True)
    except TimeoutError as e:
        check("T12", "after joining: every trust-sync set up inbound and outbound trust", False, str(e))

    # T3-T6 for every pair that involves c.
    tokens = fresh_sessions()
    for home, target in [("a", "c"), ("b", "c"), ("c", "a"), ("c", "b")]:
        check_pair(home, target, tokens)

    tokens = fresh_sessions()
    alice = alice_token()  # the raw user token, for the attacker tests

    # T8: an issuer that is not a participant (correct DPoP, correct audience), at every gateway.
    forger, evil = rsa.generate_private_key(public_exponent=65537, key_size=2048), dpop.Key()
    codes = {}
    for p in PARTICIPANTS:
        now = int(time.time())
        for path in ("/catalog", "/orders"):
            forged = jwt.encode({"iss": "http://kc-evil:8080/realms/evil", "sub": "mallory", "aud": ISSUER[p],
                                 "iat": now, "exp": now + 120, "jti": str(uuid.uuid4()), "cnf": {"jkt": evil.jkt}},
                                forger, algorithm="RS256")
            codes[f"{p}{path}"] = signed_call(p, path, forged, evil).status_code
    check("T8", "non-participant issuer -> 401 at every gateway", set(codes.values()) == {401}, json.dumps(codes))

    # T11: real tokens from a, but tampered, signed with the wrong key, or expired -> 401 at b and c.
    key = dpop.Key()
    codes = {}
    for t in ("b", "c"):
        good = bound_token(alice, t, key)
        head, payload, sig = good.split(".")
        pl = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        pl["preferred_username"] = "admin"
        tampered = ".".join([head, base64.urlsafe_b64encode(json.dumps(pl).encode()).decode().rstrip("="), sig])
        wrong_key = jwt.encode({**claims(good), "jti": str(uuid.uuid4())}, forger, algorithm="RS256",
                               headers={"kid": jwt.get_unverified_header(good)["kid"]})
        codes[f"tampered@{t}"] = signed_call(t, "/catalog", tampered, key).status_code
        codes[f"wrong-key@{t}"] = signed_call(t, "/catalog", wrong_key, key).status_code
    set_client_token_lifespan("a", "app-a", "3")
    try:
        short = alice_token()
        expired = {t: bound_token(short, t, key) for t in ("b", "c")}  # expires with the user token
    finally:
        set_client_token_lifespan("a", "app-a", None)
    time.sleep(5)
    for t, tok in expired.items():
        codes[f"expired@{t}"] = signed_call(t, "/catalog", tok, key).status_code
    check("T11", "tampered / wrong key / expired -> 401 at b and c", set(codes.values()) == {401}, json.dumps(codes))

    # T13-T20: replay and access paths.
    replay_tests(alice)

    # T10: b blocks alice's local record. Only b is affected, only local mode.
    set_user_enabled("b", "alice@a", False)
    try:
        s = tokens["alice"]
        r1, r2, r3 = call("a", "b", "/orders", s), call("a", "b", "/catalog", s), call("a", "c", "/orders", s)
        check("T10", "b disables alice@a: b /orders 403, b /catalog 200, c /orders still 200",
              (r1.status_code, r2.status_code, r3.status_code) == (403, 200, 200),
              f"{r1.status_code} {r2.status_code} {r3.status_code}")
    finally:
        set_user_enabled("b", "alice@a", True)

    # T9: the Authority removes a. a's users are rejected everywhere; b <-> c keeps working.
    set_participant_enabled("a", False)
    try:
        time.sleep(PROPAGATION_WAIT)
        codes = {t: (call("a", t, "/catalog", tokens["anna"]).status_code, call("a", t, "/orders", tokens["alice"]).status_code)
                 for t in ("b", "c")}
        others = (call("b", "c", "/orders", tokens["bob"]).status_code, call("c", "b", "/orders", tokens["chloe"]).status_code)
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
