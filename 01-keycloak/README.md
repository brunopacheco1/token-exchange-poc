# PoC 1 – Multiple Keycloaks with a central Authority

Implements [the common scenario](../docs/scenario.md) with Keycloak.
Design and reasoning: [docs/keycloak.md](../docs/keycloak.md).

- [C4 diagrams](docs/c4-diagrams.md) – container view and dynamic flows, editable in draw.io.
- [Keycloak options compared](docs/grant-options.md) – why the JWT Authorization Grant, and what else exists.

**Keycloak version: 26.8.2** (latest stable on 2026-12-06).
JWT Authorization Grant is a supported feature since 26.6, so no feature flag is needed.

## What runs

Symmetric: every participant X (`a`, `b`, `c`) runs the same four containers.

| Container | What it is |
|-----------|------------|
| `kc-authority` | Authority. Registry of participants = Keycloak **Organizations** in realm `authority` (attributes `issuer`, `jwks_uri`; `enabled` = member or not). One registry client per participant. |
| `kc-X` | Participant X's Keycloak, realm `X`. A linked and an unlinked user, local records for the linked users of the others, clients `app-X`, `gateway-X`, `trust-sync`. |
| `trust-sync-X` | Generic agent. Reads the registry and creates / enables / disables an identity provider in `kc-X` for every other participant. |
| `gateway-X` | Auth gateway in front of `service-X`. `/catalog` = remote mode, `/orders` = local mode. Port `127.0.0.1:8091` (a), `8092` (b), `8093` (c). |
| `service-X` | Dummy API on the internal network `X-internal`. Echoes the identity it received. |

Users: `alice` (A), `bob` (B) and `chloe` (C) are **linked**: the other
participants hold a local record for them. `anna` (A), `ben` (B) and `carl` (C)
are **unlinked**.

At start A and B are members. **C runs but is not in the registry**: it joins
during the tests (T12) and leaves again at the end.

Each container gets **only its own variables** from `.env` (see `compose.yaml`).

## Run

Needs Docker with Compose, or Podman with `podman compose`, and about 2.5 GB of free memory
(four Keycloaks, each limited to a 384 MB heap).

```bash
./run-tests.sh
```

The first start takes a few minutes: four Keycloaks import their realms.
The script copies `.env.example` to `.env` if needed, starts the stack, runs
the tests in a container on the same network, and exits non-zero on failure.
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

Result of a clean run on 2026-12-06 (all containers recreated): **45/45 checks pass**.

| ID | What | Runs for | Result |
|----|------|----------|--------|
| T1 | every user gets a token with home issuer and dataspace audience | 6 users | pass |
| T2 | each service is not reachable without its gateway | a, b, c | pass |
| T3 | unlinked user → target `/catalog` (remote) = 200 | 6 pairs | pass |
| T4 | unlinked user → target `/orders` (local) = 403 | 6 pairs | pass |
| T5 | linked user → target `/orders` (local) = 200 | 6 pairs | pass |
| T6 | target service sees user, home, local record, target's roles | 6 pairs | pass |
| T7 | own users at own gateway, both endpoints = 200 | a, b, c | pass |
| T8 | issuer that is not a participant → 401 | every gateway | pass |
| T9 | Authority disables A → A's users 401 at B and C; B ↔ C still 200 | – | pass |
| T10 | B disables alice@a → B `/orders` 403, B `/catalog` 200, C `/orders` 200 | – | pass |
| T11 | tampered, wrong-key, expired tokens → 401 | b, c | pass |
| T12 | C registered only at the Authority → before 401; after, every trust-sync set up trust by itself | – | pass |

A full run takes several minutes on a laptop: four Keycloaks start, and the
tests wait for registry changes to propagate (about 12 s each time).

The tests undo their changes (participant disabled, user disabled, C registered),
so they can run again on the same stack.

## How a new participant joins (T12)

1. The Authority creates an Organization with the participant's `issuer` and `jwks_uri`.
2. That's it. Within one sync interval:
   - every gateway trusts the new issuer (it reads the registry, cached 5 s),
   - every participant's `trust-sync` creates the identity provider and adds it
     to its gateway client, so local mode works too (once a local record exists).

The new participant runs the same generic `trust-sync` and gateway, pointed at
the Authority. It configures nothing per peer. User tokens carry one
**dataspace-wide audience** (`DATASPACE_AUDIENCE`), so the home IdP needs no
per-peer audience either.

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
    `oauth2.jwt.authorization.grant.audience` (JSON list of `{"key": idpAlias, "value": audience}`).
- **Linked users can be imported before the IdP exists:** `federatedIdentities`
  in `a.json` and `b.json` point to IdP `c`, which `trust-sync` creates only when C joins. It works.
- **One audience only:** `app-X` has `fullScopeAllowed: false`. Otherwise Keycloak
  adds the `account` audience and the JWT grant rejects the token (it accepts exactly one).
  The realm roles `catalog-reader` and `orders-reader` are then mapped to `app-X`
  explicitly (`scopeMappings`), or own users lose their roles (found by T7).
- **Assertion reuse is allowed** on each IdP, so the gateway can send the same
  user token on every call. Only the confidential `gateway-X` client can use the
  grant, which limits the risk. Alternative: cache the B token per assertion.

## Test-only shortcuts (do not copy to production)

- Password grant on `app-a`, `app-b`, `app-c` (no browser in tests).
- HTTP, no TLS. Dev mode Keycloak with H2 database.
- Secrets in `.env.example`.
- `trust-sync` and gateway read the registry through the Admin API with a
  service account. A real Authority would publish a signed, public list instead.
