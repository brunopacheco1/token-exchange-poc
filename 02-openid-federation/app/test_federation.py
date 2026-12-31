"""Unit tests of the trust chain resolver, with a fake network. No stack needed:

    python -m unittest -v test_federation
"""

import json
import time
import unittest
from unittest import mock

import jwt
import requests
from cryptography.hazmat.primitives.asymmetric import ec

import federation
from federation import Federation, InvalidChain, Unavailable

TA, OTHER_TA = "https://authority", "https://other-authority"
A, B = "https://kc-a/realms/a", "https://kc-b/realms/b"
WELL_KNOWN = "/.well-known/openid-federation"


class Key:
    def __init__(self, kid: str):
        self.kid, self.private = kid, ec.generate_private_key(ec.SECP256R1())
        self.jwk = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(self.private.public_key())) | {"kid": kid, "alg": "ES256"}

    def sign(self, claims: dict, typ: str = "entity-statement+jwt") -> str:
        return jwt.encode(claims, self.private, "ES256", headers={"typ": typ, "kid": self.kid})


class World:
    """The Authority, its members, and the network between them and us."""

    def __init__(self):
        self.ta, self.keys = Key("ta"), {A: Key("a"), B: Key("b")}
        self.names = {A: "a", B: "b"}
        self.life = 600
        self.down: set[str] = set()       # hosts that do not answer
        self.changes: dict[str, dict] = {}  # url (or "statement:<id>") -> claims to change
        self.signer: dict[str, Key] = {}    # same keys -> sign with another key
        self.typ = {}
        self.calls: list[str] = []

    def make(self, name: str, claims: dict, key: Key) -> str:
        now = int(time.time())
        claims = {"iat": now, "exp": now + self.life} | claims | self.changes.get(name, {})
        claims = {k: v for k, v in claims.items() if v is not None}
        return self.signer.get(name, key).sign(claims, self.typ.get(name, "entity-statement+jwt"))

    def get(self, url: str, params: dict | None = None) -> tuple[int, str]:
        self.calls.append(url)
        if any(url.startswith(d) for d in self.down):
            raise requests.ConnectionError("down")
        if url == TA + WELL_KNOWN:
            return 200, self.make(url, {"iss": TA, "sub": TA, "jwks": {"keys": [self.ta.jwk]}, "metadata": {
                "federation_entity": {"federation_fetch_endpoint": TA + "/fetch", "federation_list_endpoint": TA + "/list"}}}, self.ta)
        if url == TA + "/list":
            return 200, json.dumps(list(self.names))
        if url == TA + "/fetch":
            sub = params["sub"]
            if sub not in self.names:
                return 404, '{"error":"not_found"}'
            return 200, self.make("statement:" + sub, {
                "iss": TA, "sub": sub, "jwks": {"keys": [self.keys[sub].jwk]},
                "metadata": {"dataspace_participant": {"participant_id": self.names[sub]}}}, self.ta)
        for e, key in self.keys.items():
            if url == e + WELL_KNOWN:
                return 200, self.make(url, {
                    "iss": e, "sub": e, "jwks": {"keys": [key.jwk]}, "authority_hints": [TA], "metadata": {
                        "openid_provider": {"issuer": e, "jwks_uri": e + "/certs"},
                        "dataspace_participant": {"gateway_url": "https://gw"}}}, key)
        raise AssertionError(f"unexpected call to {url}")


class Base(unittest.TestCase):
    def setUp(self):
        self.w = World()
        self.now = 1000.0  # our clock for refresh intervals
        self.enterContext(mock.patch.object(federation.time, "monotonic", lambda: self.now))
        self.enterContext(mock.patch.object(federation, "log", lambda m: None))
        self.f = Federation(TA, [self.w.ta.jwk], refresh=5, get=self.w.get)

    def later(self, seconds: float = 6):
        self.now += seconds

    def refused(self, entity=A):
        self.assertIsNone(self.f.participant_for_issuer(entity))


class ValidChain(Base):
    def test_member_is_accepted(self):
        p = self.f.participant_for_issuer(A)
        self.assertEqual((p["id"], p["issuer"], p["jwks_uri"], p["gateway_url"]), ("a", A, A + "/certs", "https://gw"))

    def test_all_members_and_by_name(self):
        self.assertEqual([p["id"] for p in self.f.participants()], ["a", "b"])
        self.assertEqual(self.f.participant_by_id("b")["issuer"], B)
        self.assertIsNone(self.f.participant_by_id("x"))

    def test_answers_are_reused_within_the_refresh_interval(self):
        self.f.participant_for_issuer(A)
        n = len(self.w.calls)
        self.f.participant_for_issuer(A)
        self.assertEqual(len(self.w.calls), n)

    def test_chain_expires_with_its_first_statement(self):
        soon = int(time.time()) + 50
        for name in (A + WELL_KNOWN, "statement:" + A, TA + WELL_KNOWN):
            w = World()
            w.changes[name] = {"exp": soon}
            self.assertEqual(Federation(TA, [w.ta.jwk], get=w.get).participant_for_issuer(A)["expires"], soon, name)


class RefusedChain(Base):
    def test_unknown_entity_is_refused_and_never_contacted(self):
        self.refused("https://kc-evil/realms/evil")
        self.assertFalse([c for c in self.w.calls if "evil" in c])

    def test_issuer_that_is_not_text(self):
        for issuer in (None, "", 5, ["x"], {"a": 1}):
            self.refused(issuer)
        self.assertEqual(self.w.calls, [])

    def test_wrong_signature(self):
        for name in (A + WELL_KNOWN, "statement:" + A):
            for kid in ("a", "ta", "attacker"):  # also when it reuses the right key id
                with self.subTest(name=name, kid=kid):
                    self.setUp()
                    self.w.signer[name] = Key(kid)
                    self.refused()

    def test_configuration_that_brings_its_own_key(self):
        """Correctly self-signed, but not with the key the Authority vouches for."""
        attacker = Key("attacker")
        self.w.signer[A + WELL_KNOWN] = attacker
        self.w.changes[A + WELL_KNOWN] = {"jwks": {"keys": [attacker.jwk]}}
        self.refused()

    def test_changed_after_signing(self):
        real = self.w.get
        def tamper(url, params=None):
            status, body = real(url, params)
            if url == A + WELL_KNOWN:
                h, p, s = body.split(".")
                claims = jwt.decode(body, options={"verify_signature": False})
                claims["metadata"]["openid_provider"]["jwks_uri"] = "https://attacker/certs"
                body = ".".join([h, jwt.utils.base64url_encode(json.dumps(claims).encode()).decode(), s])
            return status, body
        self.f._get = tamper
        self.refused()

    def test_unsigned_statement(self):
        real = self.w.get
        def unsigned(url, params=None):
            status, body = real(url, params)
            if url == A + WELL_KNOWN:
                body = jwt.encode(jwt.decode(body, options={"verify_signature": False}), None, "none",
                                  headers={"typ": "entity-statement+jwt", "kid": "a"})
            return status, body
        self.f._get = unsigned
        self.refused()

    def test_expired_or_from_the_future(self):
        now = int(time.time())
        for name in (A + WELL_KNOWN, "statement:" + A):
            for change in ({"exp": now - 60}, {"iat": now + 600, "exp": now + 900}):
                with self.subTest(name=name, change=change):
                    self.setUp()
                    self.w.changes[name] = change
                    self.refused()

    def test_missing_or_wrong_claims(self):
        cases = [
            ("statement:" + A, {"sub": B}), ("statement:" + A, {"iss": OTHER_TA}), ("statement:" + A, {"exp": None}),
            ("statement:" + A, {"jwks": None}), ("statement:" + A, {"jwks": {"keys": []}}),
            (A + WELL_KNOWN, {"iss": B, "sub": B}), (A + WELL_KNOWN, {"sub": B}), (A + WELL_KNOWN, {"iat": None}),
            (A + WELL_KNOWN, {"metadata": None}),
        ]
        for name, change in cases:
            with self.subTest(name=name, change=change):
                self.setUp()
                self.w.changes[name] = change
                self.refused()

    def test_wrong_type(self):
        for name in (A + WELL_KNOWN, "statement:" + A):
            with self.subTest(name=name):
                self.setUp()
                self.w.typ[name] = "JWT"
                self.refused()

    def test_what_we_do_not_support(self):
        for claim in ("metadata_policy", "metadata_policy_crit", "constraints", "crit"):
            with self.subTest(claim=claim):
                self.setUp()
                self.w.changes["statement:" + A] = {claim: {"x": 1}}
                self.refused()

    def test_member_of_another_authority(self):
        self.w.changes[A + WELL_KNOWN] = {"authority_hints": [OTHER_TA]}
        self.refused()

    def test_authority_with_another_key(self):
        f = Federation(TA, [Key("ta").jwk], get=self.w.get)  # we pinned a different key
        with self.assertRaises(Unavailable):
            f.participant_for_issuer(A)


class Impersonation(Base):
    def config(self, provider=None, member=None):
        self.w.changes[A + WELL_KNOWN] = {"metadata": {
            "openid_provider": {"issuer": A, "jwks_uri": A + "/certs"} | (provider or {}),
            "dataspace_participant": {"gateway_url": "https://gw"} | (member or {})}}

    def test_own_short_name_is_overruled_by_the_authority(self):
        self.config(member={"participant_id": "b"})
        self.assertEqual(self.f.participant_for_issuer(A)["id"], "a")

    def test_own_short_name_does_not_count_if_the_authority_gave_none(self):
        self.config(member={"participant_id": "b"})
        self.w.changes["statement:" + A] = {"metadata": None}
        self.refused()

    def test_http_member_is_never_contacted(self):
        plain = A.replace("https://", "http://")
        self.refused(plain)
        self.assertEqual(self.w.calls, [])

    def test_http_addresses(self):
        for kind, name in (("openid_provider", "jwks_uri"), ("dataspace_participant", "gateway_url")):
            with self.subTest(name):
                self.setUp()
                own = {"openid_provider": {"issuer": A, "jwks_uri": A + "/certs"},
                       "dataspace_participant": {"gateway_url": "https://gw"}}
                own[kind][name] = "http://plain"
                self.w.changes[A + WELL_KNOWN] = {"metadata": own}
                self.refused()

    def test_http_endpoint_at_the_authority(self):
        self.w.changes[TA + WELL_KNOWN] = {"metadata": {"federation_entity": {
            "federation_fetch_endpoint": "http://authority/fetch", "federation_list_endpoint": TA + "/list"}}}
        self.refused()
        self.assertNotIn("http://authority/fetch", self.w.calls)

    def test_http_authority(self):
        with self.assertRaises(InvalidChain):
            Federation("http://authority", [])

    def test_values_set_by_the_authority_win(self):
        self.w.changes["statement:" + A] = {"metadata": {
            "dataspace_participant": {"participant_id": "a", "gateway_url": "https://set-by-authority"}}}
        self.assertEqual(self.f.participant_for_issuer(A)["gateway_url"], "https://set-by-authority")

    def test_another_issuer(self):
        self.config(provider={"issuer": B})
        self.refused()

    def test_two_members_with_one_name_are_both_ignored(self):
        self.w.names = {A: "a", B: "a"}
        self.assertEqual(self.f.participants(), [])


class Changes(Base):
    def test_removed_member(self):
        self.f.participants()
        del self.w.names[A]
        self.later()
        self.refused()
        self.assertEqual([p["id"] for p in self.f.participants()], ["b"])

    def test_new_member(self):
        del self.w.names[B]
        self.assertEqual([p["id"] for p in self.f.participants()], ["a"])
        self.w.names[B] = "b"
        self.later()
        self.assertEqual([p["id"] for p in self.f.participants()], ["a", "b"])

    def test_member_key_change_needs_the_authority(self):
        self.f.participant_for_issuer(A)
        new = Key("a2")
        self.w.signer[A + WELL_KNOWN] = new
        self.later()
        self.refused()
        self.w.keys[A] = new
        self.later()
        self.assertEqual(self.f.participant_for_issuer(A)["id"], "a")

    def test_authority_key_change(self):
        """Spec 11.2: publish the new key first, sign with it later."""
        self.f.participant_for_issuer(A)
        new, name = Key("ta2"), TA + WELL_KNOWN
        self.w.changes[name] = {"jwks": {"keys": [self.w.ta.jwk, new.jwk]}}
        self.later()
        self.f.participant_for_issuer(A)
        self.w.ta = new
        self.w.changes = {}
        self.later()
        # b was never seen before: it cannot come from an older, still valid chain.
        self.assertEqual(self.f.participant_for_issuer(B)["id"], "b")


class Outage(Base):
    def test_authority_down_known_members_stay_until_expiry(self):
        self.f.participants()
        self.w.down = {TA}
        self.later()
        self.assertEqual(self.f.participant_for_issuer(A)["id"], "a")
        self.assertEqual([p["id"] for p in self.f.participants()], ["a", "b"])
        with mock.patch.object(federation.time, "time", lambda t=time.time(): t + 601):
            with self.assertRaises(Unavailable):
                self.f.participant_for_issuer(A)
            self.assertEqual(self.f.participants(), [])
            with self.assertRaises(Unavailable):  # not None: that would mean "not a member"
                self.f.participant_by_id("a")

    def test_member_down_stays_until_expiry(self):
        self.f.participant_for_issuer(A)
        self.w.down = {A}
        self.later()
        self.assertEqual(self.f.participant_for_issuer(A)["id"], "a")

    def test_a_dead_member_is_asked_once_per_interval(self):
        self.f.participant_for_issuer(A)
        self.w.down = {A}
        self.later()
        self.w.calls.clear()
        for _ in range(20):
            self.f.participant_for_issuer(A)
        self.assertEqual(self.w.calls.count(A + WELL_KNOWN), 1)

    def test_started_during_an_outage_we_know_nobody_and_say_so(self):
        self.w.down = {TA}
        with self.assertRaises(Unavailable):
            self.f.participant_for_issuer(A)
        with self.assertRaises(Unavailable):  # never an empty list: trust-sync would disable everyone
            self.f.participants()

    def test_recovers(self):
        self.w.down = {TA}
        with self.assertRaises(Unavailable):
            self.f.participant_for_issuer(A)
        self.w.down = set()
        self.later()
        self.assertEqual(self.f.participant_for_issuer(A)["id"], "a")

    def test_a_dead_authority_is_asked_once_per_interval(self):
        self.f.participants()
        self.w.down = {TA}
        self.later()
        self.w.calls.clear()
        for _ in range(20):
            self.f.participants()
        self.assertEqual(len(self.w.calls), 1)

    def test_invented_issuers_do_not_fill_the_memory(self):
        with mock.patch.object(federation, "MAX_UNKNOWN", 10):
            self.f.participant_for_issuer(A)
            for i in range(50):
                self.refused(f"https://evil-{i}")
            self.assertLessEqual(len(self.f._checked), 11)
            self.assertEqual(self.f.participant_for_issuer(A)["id"], "a")


if __name__ == "__main__":
    unittest.main()
