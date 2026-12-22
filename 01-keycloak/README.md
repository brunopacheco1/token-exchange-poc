# PoC 1 – Multiple Keycloaks with a central Authority

Implements [the common scenario](../docs/scenario.md) with Keycloak.
Design and reasoning: [docs/keycloak.md](../docs/keycloak.md).

- [C4 diagrams](docs/c4-diagrams.md) – container view and dynamic flows, editable in draw.io.
- [Keycloak options compared](docs/grant-options.md) – why identity chaining, and what else exists.

**Keycloak version: 26.8.4** (latest stable on 2026-12-22). Every feature used
is supported (not preview), so no feature flag is needed.

## What runs

Symmetric: every participant X (`a`, `b`, `c`) runs the same six containers.

| Container | What it is |
|-----------|------------|
| `kc-authority` | Authority. Registry of participants = Keycloak **Organizations** in realm `authority` (attributes `issuer`, `jwks_uri`, `gateway_url`; `enabled` = member or not). One registry client per participant. |
| `kc-X` | Participant X's Keycloak, realm `X`. A linked and an unlinked user, local records for the linked users of the others, clients `app-X`, `egress-X`, `gateway-X`, `trust-sync`. |
| `trust-sync-X` | Generic agent. Reads the registry. Inbound: an identity provider in `kc-X` per other participant. Outbound: a target client per participant, so `egress-X` can aim tokens at it. |
| `app-X` | Backend of X's application (**Backend-for-Frontend**). Users `POST /login`, get a session cookie, then call `http://app-X:8080/<target>/<path>`. The user's token stays here. Other participants: through `egress-X`. X's own services: through `gateway-X`'s internal path. |
| `egress-X` | The way **out**. Only `app-X` calls it. It exchanges the user's token for a token valid **only at the target, only once, only with its own key** (DPoP), then calls the target's gateway. Accepts calls only from `X-apps`. |
| `gateway-X` | The way **in**, in front of `service-X`. From other participants: checks the DPoP proof, the audience, one-time use and the registry. From `app-X` (own users): accepts the user's token, only from `X-apps`. `/catalog` = remote mode, `/orders` = local mode. Port `127.0.0.1:8091` (a), `8092` (b), `8093` (c). |
| `service-X` | Dummy API on the internal network `X-internal`. Echoes the identity it received. |

Users: `alice` (A), `bob` (B) and `chloe` (C) are **linked**: the other
participants hold a local record for them. `anna` (A), `ben` (B) and `carl` (C)
are **unlinked**.

At start A and B are members. **C runs but is not in the registry**: it joins
during the tests (T12) and leaves again at the end.

Each container gets **only its own variables** from `.env` (see `compose.yaml`).

## How a call works (alice at A → B's `/orders`)

1. alice logs in at `app-a` (the backend). The backend gets the token from kc-a
   and keeps it; alice gets a session cookie. The token is for `egress-a` and
   `gateway-a` only.
2. alice calls `app-a/b/orders` with the cookie; `app-a` calls `egress-a/b/orders` with the token.
3. egress-a exchanges it at kc-a (RFC 8693) with a DPoP proof. It gets a token
   with `aud` = kc-b's issuer only, bound to egress-a's key.
4. egress-a calls `gateway-b/orders` with that token and a fresh DPoP proof.
5. gateway-b checks issuer (registry), signature, audience, proof, one-time use.
   In local mode it trades the token at kc-b (RFC 7523, once) for B's roles.
6. service-b gets alice's identity and B's roles.

alice calling A's own `/orders`: `app-a` → `gateway-a` (internal path, on `a-apps`) → `service-a`.

## Run

Needs Docker with Compose, or Podman with `podman compose`, and about 3 GB of free memory
(four Keycloaks, each limited to a 384 MB heap).

```bash
./run-tests.sh
```

The first start takes a few minutes: four Keycloaks import their realms.
The script copies `.env.example` to `.env` if needed, starts the stack, runs
the tests in a container on the same networks, and exits non-zero on failure.
The stack keeps running so you can run the tests again:

```bash
docker compose --profile tests run --rm tests
```

Stop and remove everything:

```bash
docker compose --profile tests down -v
```

(With Podman, use `podman compose` instead of `docker compose`.)

## Tests

Pair tests (T3–T6) run for every ordered pair: a→b and b→a, then, after C
joins, a→c, b→c, c→a, c→b. See [docs/scenario.md](../docs/scenario.md).
Every user logs in at the home app backend and calls with the session cookie.
For the replay tests the test script also plays A's app backend and egress-a
(it gets real tokens) and then an attacker.

Result of a clean run on 2026-12-22 with Keycloak 26.8.4 (new stack): **53/53 checks pass**, and again on the same stack.

| ID | What | Runs for | Result |
|----|------|----------|--------|
| T1 | every user logs in at the home app backend; token: home issuer, for the home egress and gateway only | 6 users | pass |
| T2 | each service is not reachable without its gateway | a, b, c | pass |
| T3 | unlinked user → target `/catalog` (remote) = 200 | 6 pairs | pass |
| T4 | unlinked user → target `/orders` (local) = 403 | 6 pairs | pass |
| T5 | linked user → target `/orders` (local) = 200 | 6 pairs | pass |
| T6 | target service sees user, home, local record, target's roles | 6 pairs | pass |
| T7 | own users at own gateway (internal path), both endpoints = 200 | a, b, c | pass |
| T8 | issuer that is not a participant → 401 | every gateway | pass |
| T9 | Authority disables A → A's users 401 at B and C; B ↔ C still 200 | – | pass |
| T10 | B disables alice@a → B `/orders` 403, B `/catalog` 200, C `/orders` 200 | – | pass |
| T11 | tampered, wrong-key, expired tokens → 401 | b, c | pass |
| T12 | C registered only at the Authority → before 401 / 403; after, every trust-sync set up trust by itself | – | pass |
| T13 | token aimed at B, replayed at C → 401 (works at B) | – | pass |
| T14 | bound token without proof, or as Bearer → 401 | – | pass |
| T15 | captured request sent again → first 200, replay 401 | – | pass |
| T16 | same token, new proof → first 200, second 401 | – | pass |
| T17 | stolen bound token, proof by another key → 401 | – | pass |
| T18 | user's login token sent to another gateway → 401 | – | pass |
| T19 | egress-a refuses callers outside `a-apps` (valid user token from the dataspace → 403) | – | pass |
| T20 | bearer token at gateway-a from outside → 401; app-a without a session → 401 | – | pass |

A full run takes several minutes on a laptop: four Keycloaks start, and the
tests wait for registry changes to propagate (about 12 s each time).

The tests undo their changes (participant disabled, user disabled, C registered),
so they can run again on the same stack.

## How a new participant joins (T12)

1. The Authority creates an Organization with the participant's `issuer`,
   `jwks_uri` and `gateway_url`.
2. That's it. Within one sync interval:
   - every gateway trusts the new issuer (it reads the registry, cached 5 s);
   - every egress can send to it (registry), and every `trust-sync` creates the
     target client for it, so the home Keycloak can aim tokens at it;
   - every `trust-sync` creates the identity provider and adds it to its
     gateway client, so local mode works too (once a local record exists).

The new participant runs the same generic `trust-sync`, app backend, egress and gateway,
pointed at the Authority. It configures nothing per peer.

## Things learned while building

- **Admin API audience (new in 26.8):** a service account calling the Admin REST
  API needs the client scope `kc-admin-api` (it adds the admin API audience).
  Without it the call fails with 401 ("Expected audience not available in the token").
- **Config keys** (read from the 26.8.2 code, the docs only show UI labels):
  - IdP type `jwt-authorization-grant`, config `issuer`, `jwksUrl`, `useJwksUrl`,
    `jwtAuthorizationGrantEnabled`, `jwtAuthorizationGrantAssertionReuseAllowed`,
    `jwtAuthorizationGrantMaxAllowedAssertionExpiration`, `jwtAuthorizationGrantAllowedClockSkew`.
  - Client attributes `oauth2.jwt.authorization.grant.enabled`,
    `oauth2.jwt.authorization.grant.idp` (aliases joined by `##`),
    `standard.token.exchange.enabled`, `dpop.bound.access.tokens`.
- **Client admins may not create protocol mappers by default.** Without
  `manage-realm`, Keycloak only allows the mapper types listed in the realm
  attribute `allowedProtocolMapperTypesForClientAdministrators` (empty by default;
  found in the 26.8.2 code). Each participant realm lists `oidc-audience-mapper`
  only, so `trust-sync` can add audience mappers without getting `manage-realm`.
- **Token exchange aims only at clients of the same realm.** So kc-a holds a
  client per target, with the target's **issuer URL as client id**. The
  exchanged token then has `aud` = kc-b's issuer, which kc-b's JWT grant accepts
  by default.
- **Token exchange needs a confidential client.** Public clients (a browser app)
  cannot do it: hence a server-side egress.
- **Two clients for one backend path.** `app-X` (login) and `egress-X` (exchange)
  are separate Keycloak clients. The exchange may only aim at audiences the
  requesting client's own settings provide; if `app-X` did both, every login
  token would carry every target's audience.
- **kc-b does not check DPoP on a JWT grant assertion.** It accepted a
  DPoP-bound token without a proof. The gateway must check the proof first.
- **Linked users can be imported before the IdP exists:** `federatedIdentities`
  in `a.json` and `b.json` point to IdP `c`, which `trust-sync` creates only when C joins. It works.
- **One audience only:** `app-X` and `egress-X` have `fullScopeAllowed: false`.
  Otherwise Keycloak adds the `account` audience. The realm roles are mapped
  to them explicitly (`scopeMappings`), or own users lose their roles.

## Test-only shortcuts (do not copy to production)

- Password grant at the app backends' `/login` (no browser in tests). A real app uses the authorization code flow.
- Sessions are in memory, per app backend instance.
- HTTP, no TLS. Dev mode Keycloak with H2 database.
- Secrets in `.env.example`.
- `trust-sync`, egress and gateway read the registry through the Admin API with a
  service account. A real Authority would publish a signed, public list instead.
- One-time memory (DPoP proof and token ids) is in memory, per gateway instance.
- The egress DPoP key is created at start and kept in memory (no HSM, no rotation).
