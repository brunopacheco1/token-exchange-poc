"""Who is a member of the dataspace? Answered with OpenID Federation 1.0 trust chains.

Replaces PoC 1's registry. The only thing a participant configures is the
Authority's entity identifier and its public keys (the "trust anchor").

The chain for a participant has three signed statements:

    1. the participant's Entity Configuration    signed by the participant
    2. the Authority's statement about it        signed by the Authority: "a member, this is its key"
    3. the Authority's own Entity Configuration  signed by the Authority, checked with the pinned keys

Supported on purpose: ONE level (participant -> Authority). Anything this code does
not understand (metadata_policy, constraints, crit) makes the chain invalid.

Freshness. Every member is checked again every `refresh` seconds:
  - the Authority says "not found"            -> no longer a member, at once.
  - a statement is invalid                    -> not trusted, at once.
  - the Authority or the member cannot answer -> keep the last valid chain, until it expires.
So a removal works quickly, and an outage of the Authority is survived for as long
as the statements live. When nothing valid is left: Unavailable (callers must refuse).

Order matters: an issuer named in a token is chosen by the caller. The Authority is
asked first, so we never contact an address that the Authority does not vouch for.

Only https. A wrong certificate counts as "cannot answer", not as "not a member": someone
on the network can block us, but cannot make us trust anything or forget a member early.
"""

import json
import os
import threading
import time

import jwt
import requests

ALGORITHMS = ["ES256", "ES384", "ES512", "RS256", "PS256"]
STATEMENT_TYPE = "entity-statement+jwt"
PARTICIPANT_TYPE = "dataspace_participant"  # our own entity type: participant_id, gateway_url
NOT_SUPPORTED = ("metadata_policy", "metadata_policy_crit", "constraints", "crit")
CLOCK_SKEW = 5
MAX_UNKNOWN = 1000  # how many "not a member" answers to remember


class Unavailable(Exception):
    """Membership cannot be decided now: no answer, and no valid chain left."""


class NotAMember(Exception):
    """The Authority does not vouch for this entity."""


class InvalidChain(Exception):
    """A statement is wrong: signature, name, date, or content."""


def http_get(url: str, params: dict | None = None) -> tuple[int, str]:
    # No redirects: only the exact address we were given.
    r = requests.get(url, params=params, timeout=3, allow_redirects=False)
    return r.status_code, r.text


def verify(token: str, keys: list[dict], issuer: str, subject: str) -> dict:
    """Check one entity statement (spec 3.2 and 10.2) and return its claims."""
    try:
        header = jwt.get_unverified_header(token)
        if header.get("typ") != STATEMENT_TYPE:
            raise InvalidChain(f"wrong typ: {header.get('typ')}")
        matching = [k for k in keys if k.get("kid") and k["kid"] == header.get("kid")]
        if len(matching) != 1:
            raise InvalidChain(f"statement by {issuer} about {subject}: signed by an unknown key")
        claims = jwt.decode(
            token, jwt.PyJWK(matching[0]), algorithms=ALGORITHMS, issuer=issuer, leeway=CLOCK_SKEW,
            options={"require": ["iss", "sub", "iat", "exp"], "verify_aud": False},
        )
    except (jwt.PyJWTError, ValueError, TypeError, AttributeError) as e:
        raise InvalidChain(f"statement by {issuer} about {subject}: {e}")
    if claims["sub"] != subject:
        raise InvalidChain(f"statement by {issuer} is about {claims['sub']}, not {subject}")
    if not isinstance(claims.get("jwks"), dict) or not claims["jwks"].get("keys"):
        raise InvalidChain(f"statement by {issuer} about {subject}: no keys")
    unsupported = [c for c in NOT_SUPPORTED if c in claims]
    if unsupported:
        raise InvalidChain(f"statement by {issuer} about {subject}: not supported: {unsupported}")
    return claims


def require_https(url: str) -> str:
    """Spec 1.2: entity identifiers use https. We ask the same of every other address."""
    if not isinstance(url, str) or not url.startswith("https://"):
        raise InvalidChain(f"not an https address: {url!r}")
    return url


def participant_from_chain(entity_id: str, config: dict, statement: dict, anchor: dict) -> dict:
    """Apply the Authority's metadata over the member's own, and read what we need."""
    if anchor["iss"] not in (config.get("authority_hints") or []):
        raise InvalidChain(f"{entity_id} does not name our Authority as its superior")
    own, assigned = config.get("metadata") or {}, statement.get("metadata") or {}
    # Spec 3.1.1: the superior's values win, for entity types the member itself declares.
    merged = {t: {**own[t], **(assigned.get(t) or {})} for t in own}
    provider, member = merged.get("openid_provider") or {}, merged.get(PARTICIPANT_TYPE) or {}

    if provider.get("issuer") != entity_id:  # spec 5.1.3
        raise InvalidChain(f"{entity_id} claims another issuer: {provider.get('issuer')}")
    # The short name (a, b, c) decides who a user "belongs to". Only the Authority may give it.
    short_name = (assigned.get(PARTICIPANT_TYPE) or {}).get("participant_id")
    if not short_name:
        raise InvalidChain(f"the Authority gave {entity_id} no participant_id")
    if not provider.get("jwks_uri") or not member.get("gateway_url"):
        raise InvalidChain(f"{entity_id}: jwks_uri or gateway_url missing")
    return {
        "id": short_name, "enabled": True, "issuer": entity_id,
        "jwks_uri": require_https(provider["jwks_uri"]), "gateway_url": require_https(member["gateway_url"]),
        "expires": min(config["exp"], statement["exp"], anchor["exp"]),  # spec 10.4
    }


class Federation:
    def __init__(self, anchor_id: str, anchor_keys: list[dict], refresh: float = 5, get=http_get):
        self.anchor_id = require_https(anchor_id)
        self.refresh = refresh
        self._pinned = anchor_keys
        self._get = get
        self._lock = threading.RLock()
        self._anchor: dict | None = None
        self._anchor_checked = float("-inf")
        self._anchor_ok = False
        self._members: dict[str, dict] = {}       # entity id -> last valid participant
        self._checked: dict[str, float] = {}      # entity id -> when we last asked (monotonic)
        self._listed: list[str] = []
        self._list_checked = float("-inf")

    @classmethod
    def from_env(cls) -> "Federation":
        with open(os.environ["TRUST_ANCHOR_FILE"]) as f:
            pinned = json.load(f)
        return cls(pinned["entity_id"], pinned["jwks"]["keys"], float(os.environ.get("FEDERATION_REFRESH", "5")))

    # --- public -----------------------------------------------------------------------

    def participant_for_issuer(self, issuer: str) -> dict | None:
        """The member with this token issuer, or None. Raises Unavailable if we cannot know."""
        if not isinstance(issuer, str) or not issuer:
            return None
        with self._lock:
            return self._resolve(issuer)

    def participant_by_id(self, participant_id: str) -> dict | None:
        """The member with this short name, or None. Raises Unavailable if we cannot know."""
        members, undecided = self._all()
        found = [p for p in members if p["id"] == participant_id]
        if not found and undecided:  # it may be one of those: "cannot check" is not "not a member"
            raise Unavailable(f"cannot check whether '{participant_id}' is a member: {undecided[0]}")
        return found[0] if found else None

    def participants(self) -> list[dict]:
        """All current members. Raises Unavailable if the member list was never received."""
        return self._all()[0]

    # --- internals ----------------------------------------------------------------------

    def _all(self) -> tuple[list[dict], list[str]]:
        """The members with a valid chain, and why others could not be checked."""
        with self._lock:
            self._refresh_list()
            # Also re-check members that left the list: their statement decides, not the (unsigned) list.
            members, undecided = [], []
            for entity_id in dict.fromkeys([*self._listed, *self._members]):
                try:
                    members.append(self._resolve(entity_id))
                except Unavailable as e:
                    undecided.append(str(e))  # this one only; the others are still usable
                    log(str(e))
            members = [m for m in members if m]
            names = [m["id"] for m in members]
            for name in {n for n in names if names.count(n) > 1}:
                log(f"several members are called '{name}': ignoring all of them")
                members = [m for m in members if m["id"] != name]
            return members, undecided

    def _anchor_config(self) -> dict | None:
        """The Authority's Entity Configuration if the Authority answers now, else None."""
        now = time.monotonic()
        if now - self._anchor_checked > self.refresh:
            self._anchor_checked = now  # also after a failure: at most one attempt per interval
            self._anchor_ok = False
            try:
                status, body = self._get(f"{self.anchor_id}/.well-known/openid-federation")
                if status != 200:
                    raise requests.RequestException(f"status {status}")
                keys = self._anchor["jwks"]["keys"] if self._anchor else self._pinned
                self._anchor = verify(body, keys, self.anchor_id, self.anchor_id)
                self._anchor_ok = True
            except (requests.RequestException, InvalidChain) as e:
                log(f"Authority not usable now: {e}")
        return self._anchor if self._anchor_ok else None

    def _endpoint(self, name: str) -> str:
        url = ((self._anchor["metadata"] or {}).get("federation_entity") or {}).get(name)
        if not url:
            raise InvalidChain(f"the Authority publishes no {name}")
        return require_https(url)

    def _refresh_list(self) -> None:
        if time.monotonic() - self._list_checked <= self.refresh:
            return
        if self._anchor_config() is not None:
            try:
                status, body = self._get(self._endpoint("federation_list_endpoint"))
                listed = json.loads(body) if status == 200 else None
                if isinstance(listed, list):
                    self._listed = [e for e in listed if isinstance(e, str)]
                    self._list_checked = time.monotonic()
                    return
            except (requests.RequestException, ValueError, InvalidChain) as e:
                log(f"member list not usable now: {e}")
        if self._list_checked == float("-inf"):
            raise Unavailable("the Authority has not answered yet: members unknown")

    def _resolve(self, entity_id: str) -> dict | None:
        now = time.monotonic()
        if now - self._checked.get(entity_id, float("-inf")) > self.refresh:
            try:
                self._members[entity_id] = self._fetch_chain(entity_id)
                self._checked[entity_id] = now
            except NotAMember:
                self._forget(entity_id, now)
            except InvalidChain as e:
                log(f"chain refused: {e}")
                self._forget(entity_id, now)
            except requests.RequestException as e:
                # Cannot check now. The last valid chain counts until it expires.
                if entity_id not in self._members:
                    raise Unavailable(f"cannot check {entity_id}: {e}")
                self._checked[entity_id] = now  # one attempt per interval: a slow member must not slow every call
        member = self._members.get(entity_id)
        if member and member["expires"] <= time.time():
            # Not refreshed in time. Forget it, and ask again on the next call.
            self._members.pop(entity_id)
            self._checked.pop(entity_id, None)
            raise Unavailable(f"the trust chain of {entity_id} has expired and cannot be renewed")
        return member

    def _forget(self, entity_id: str, now: float) -> None:
        if len(self._checked) >= MAX_UNKNOWN:  # callers can invent issuers: keep memory bounded
            self._checked = {e: t for e, t in self._checked.items() if e in self._members}
        self._members.pop(entity_id, None)
        self._checked[entity_id] = now

    def _fetch_chain(self, entity_id: str) -> dict:
        require_https(entity_id)
        anchor = self._anchor_config()
        if anchor is None:
            raise requests.RequestException("the Authority does not answer")
        # 1. Does the Authority vouch for it?
        status, body = self._get(self._endpoint("federation_fetch_endpoint"), {"sub": entity_id})
        if status in (400, 404):
            raise NotAMember(entity_id)
        if status != 200:
            raise requests.RequestException(f"fetch endpoint: status {status}")
        statement = verify(body, anchor["jwks"]["keys"], self.anchor_id, entity_id)
        # 2. Only then contact the entity itself. Its configuration must be signed by the
        #    key the Authority named, not by whatever key it presents.
        status, body = self._get(f"{entity_id.rstrip('/')}/.well-known/openid-federation")
        if status != 200:
            raise requests.RequestException(f"{entity_id}: status {status}")
        config = verify(body, statement["jwks"]["keys"], entity_id, entity_id)
        return participant_from_chain(entity_id, config, statement, anchor)


def log(msg: str) -> None:
    print(f"[federation] {msg}", flush=True)
