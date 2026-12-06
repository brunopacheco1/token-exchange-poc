# PoC 1 – Multiple Keycloaks with a central Authority

Folder: [`01-keycloak/`](../01-keycloak/README.md) – built, 45/45 checks pass: T1–T12 for every pair of A, B, C (Keycloak 26.8.2).

Implements both trust modes of [scenario.md](scenario.md): **remote** and
**local**, side by side.

- C4 diagrams (container + dynamic, editable in draw.io): [01-keycloak/docs/c4-diagrams.md](../01-keycloak/docs/c4-diagrams.md).
- Comparison of the Keycloak options (token exchange V1/V2, JWT Authorization Grant, identity chaining, ID-JAG): [01-keycloak/docs/grant-options.md](../01-keycloak/docs/grant-options.md).

## Decisions

| Date | # | Decision | Effect |
|------|---|----------|--------|
| 2026-12-05 | D1 | The Authority is **not in the request path**. | It decides *who* is trusted; tokens go from A to B directly. |
| 2026-12-05 | D2 | A **gateway** in front of `service-b` does all authentication and authorization. | `service-b` stays simple. |
| 2026-12-05 | D3 | Users and links are **pre-created by sample data** (realm import). | No browser step needed to set up tests. |
| 2026-12-06 | D4 | **Both trust modes**, chosen per endpoint. | Gateway has two paths: validate A's token itself (remote), or exchange it at `kc-b` (local). |
| 2026-12-06 | D5 | **Trust anchoring**: a new participant registers only at the Authority. | Generic `trust-sync` + gateway at every participant derive trust from the registry. |
| 2026-12-06 | D6 | Registry = Keycloak **Organizations** in the `authority` realm. | `enabled` = member or not; attributes `issuer`, `jwks_uri`. |
| 2026-12-06 | D7 | User tokens carry one **dataspace-wide audience** (`urn:dataspace:poc`). | No per-peer audience config at the home IdP. See trade-off below. |
| 2026-12-06 | D8 | Gateway = small Python service; forwards identity as headers. | Simple to read. Each service is on an internal network only. |
| 2026-12-06 | D9 | **Symmetric**: A, B and C each run Keycloak, trust-sync, gateway and service. C is a real Keycloak. | Every participant is home and target. Tests cover every pair. |
| 2026-12-06 | D10 | **Secrets per service**: each container gets only its own variables; one registry client per participant. | A leaked gateway secret of B does not expose A or C. |

## Components

All in one `docker compose`. Each Keycloak is its own container, with its
own issuer and keys (real cross-domain trust, not just cross-realm).
Every participant X (`a`, `b`, `c`) runs the **same four containers**:

| Container | Role |
|-----------|------|
| `kc-X` | X's IdP. Realm `X`. Its users, local records for linked users of the others, clients `app-X`, `gateway-X`, `trust-sync`. |
| `trust-sync-X` | Generic agent. Reads the registry; creates / enables / disables identity providers in `kc-X`; keeps `gateway-X`'s allowed list and audience mapping in sync (needed for local mode). |
| `gateway-X` | Auth gateway. Routes `/catalog` (remote mode) and `/orders` (local mode) to `service-X`. Port `809N` on localhost (a=8091, b=8092, c=8093). |
| `service-X` | Dummy API. Returns the identity and roles it receives. Only on the internal network `X-internal`. |

Plus `kc-authority`: the Authority. Holds the **participant registry**
(Organizations): per participant, issuer URL and JWKS URL. One registry client
per participant (`registry-reader-X`).

## Trust anchoring – how a participant joins

```
Authority (kc-authority)        Participants A and B                    Participant C (new)
  registry: A, B ── add C ──▶  trust-sync-a/-b: create IdP "c"         trust-sync-c: already trusts A and B
                               gateway-a/-b: trust C's issuer (≤ 5 s)   (it reads the same registry)
```

Only step: the Authority adds an Organization for C. Nothing is configured by
hand at A, B or C for each other. Test T12 proves it for A and B, then runs
every pair involving C.
Removal works the same way in reverse (T9): disable the Organization.

## Gateway logic

```
request with Bearer token
│
├─ issuer = own Keycloak?  ──yes──▶ validate with own keys ──▶ own user (roles decide) ──▶ forward
│
├─ issuer in registry (from kc-authority)?  ──no──▶ 401
│
├─ validate signature (JWKS from registry), exp, aud  ──fail──▶ 401
│
└─ which mode is this endpoint?
     ├─ remote (/catalog): authorize on A's claims ──▶ forward
     └─ local  (/orders):  JWT Authorization Grant at kc-b with A's token
                            ├─ no linked / disabled user ──▶ 403
                            └─ token from kc-b with B's roles ──▶ authorize on roles ──▶ forward
```

The gateway checks the registry **first, in both modes**. So the registry is
the one place that decides if A is trusted. Disabling A's IdP entry in `kc-b`
(via `trust-sync`) is a second line of defence for local mode.

## Flows

### Remote mode – anna calls `/catalog`

```mermaid
sequenceDiagram
    actor anna
    participant appA as app-a
    participant KA as kc-a
    participant GW as gateway-b
    participant AUTH as kc-authority
    participant SB as service-b

    anna->>appA: use catalog
    appA->>KA: login
    KA-->>appA: T_A (iss=kc-a, aud=urn:dataspace:poc)
    appA->>GW: GET /catalog, Bearer T_A
    GW->>AUTH: registry (cached)
    Note over GW: kc-a is a participant.<br/>Verify T_A with kc-a JWKS.
    GW->>SB: forward (user=anna, home=a)
    SB-->>GW: 200
    GW-->>appA: 200
```

### Local mode – alice calls `/orders`

```mermaid
sequenceDiagram
    actor alice
    participant appA as app-a
    participant KA as kc-a
    participant GW as gateway-b
    participant KB as kc-b
    participant SB as service-b

    alice->>appA: use orders
    appA->>KA: login
    KA-->>appA: T_A (iss=kc-a, aud=urn:dataspace:poc)
    appA->>GW: GET /orders, Bearer T_A
    Note over GW: registry + signature check, as in remote mode
    GW->>KB: JWT Authorization Grant (assertion=T_A)
    Note over KB: IdP "a" enabled.<br/>Finds local record linked to alice.
    KB-->>GW: T_B (iss=kc-b, roles=[orders-reader])
    GW->>SB: forward with T_B
    SB-->>GW: 200
    GW-->>appA: 200
```

For anna the grant fails (no linked record), so the gateway returns 403 (T4).

## Which Keycloak feature does the exchange (local mode)?

Checked against the Keycloak docs on 2026-12-05 (latest docs list 26.6 – 26.8):

| Feature | Use for us? | Status |
|---------|-------------|--------|
| **Standard Token Exchange (V2)**, RFC 8693 | No – only **internal → internal** (same realm). | Supported, on by default |
| **Legacy Token Exchange (V1)**, external → internal | Technically yes. | **Deprecated preview**. Needs `--features=token-exchange` and Fine-grained admin permissions **v1**. Avoid. |
| **JWT Authorization Grant**, RFC 7523 | **Yes – our choice.** Replacement for V1 external → internal. | Preview in 26.5, **supported since 26.6**. Used with 26.8.2, no feature flag. |
| Identity Assertion JWT Authorization Grant (ID-JAG) | No. | Experimental (`--features=identity-assertion-jwt`). |

How this relates to the IETF draft
[Identity and Authorization Chaining Across Domains](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-chaining/):
the draft has two steps. (1) At the home domain (A), the client trades its token
for a JWT grant aimed at the target domain (RFC 8693). (2) At the target domain
(B), that JWT is redeemed for a local token (RFC 7523). This PoC implements
**step 2 with Keycloak's JWT Authorization Grant**. It skips step 1: A's normal
access token, with the dataspace-wide audience, is used as the assertion.
Adding step 1 is the way to narrow the audience per target (trade-off 1 below).

Request from `gateway-b` to `kc-b`:

```
POST /realms/b/protocol/openid-connect/token
grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
assertion=<T_A>
client_id=gateway-b
client_secret=<test secret>
```

Requirements from the docs, and how we meet them:

| Requirement | How |
|-------------|-----|
| Calling client is confidential, has "JWT Authorization Grant" enabled, IdP in its allowed list | `gateway-b` client in realm `b`; `trust-sync` adds each IdP to the list. |
| IdP has issuer + keys (JWKS URL recommended) | Taken from the registry by `trust-sync`. |
| Assertion `aud` = kc-b issuer (or token endpoint), unless a custom audience mapping is set | `trust-sync` sets the client's custom audience mapping: every participant IdP → `urn:dataspace:poc`. The gateway checks the same `aud` in remote mode. |
| `jti` one-time use unless reuse allowed; max age 5 min by default | Reuse allowed on each IdP, so the gateway can send the same `T_A` on every call. `T_A` lifetime is 4 min. |
| **Local user already linked** to the IdP | That is exactly the local-mode record. Sample data (D3). |
| No refresh token; transient session | Fine: the gateway repeats the grant (cache `T_B` until it expires). |

Remote mode needs no Keycloak feature at B: the gateway validates `T_A` with a
standard JWT library.

## Sample data

Realm imports with **fixed user IDs**, because a local record stores the
user's `sub` from the home participant and it must not change between runs.
The realm files are in `01-keycloak/realms/`; test passwords are in
`01-keycloak/.env.example`.

| Participant | Linked user (known at the others) | Unlinked user | Local records it holds (role `orders-reader`) |
|-------------|-----------------------------------|---------------|-----------------------------------------------|
| A | `alice` | `anna` | `bob@b`, `chloe@c` |
| B | `bob` | `ben` | `alice@a`, `chloe@c` |
| C | `chloe` | `carl` | `alice@a`, `bob@b` |

- Own users have a password and the roles `catalog-reader` and `orders-reader`.
- A local record has no password. It has a federated identity link: IdP =
  home participant, user ID = the user's ID at home.
- Local records can be imported before their IdP exists (C's records at A and B
  point to IdP `c`, which `trust-sync` creates only when C joins).

Test T8 (non-participant): the test script signs a JWT with a throwaway key and
an issuer that is not in the registry.

## Trade-offs and open questions

1. **Dataspace-wide audience (D7).** A token of alice is valid at *every*
   participant, not only at B. A participant that receives it could replay it
   elsewhere. Options: keep tokens short; or let the home IdP narrow the audience
   per target (RFC 8693 at A, with the target list taken from the registry).
2. **Registry access.** Today `trust-sync` and the gateway read the registry
   through the Authority's Admin API with a service account. A real Authority
   would publish a **signed, public** list (this is what OpenID Federation
   standardises – roadmap item 3).
3. **Assertion reuse allowed.** Simplifies the gateway, weakens replay
   protection at `kc-b`. Alternative: cache `T_B` per `T_A` (then a local block,
   T10, takes effect only when `T_B` expires).
4. **Joining before admission.** C's `trust-sync` already trusts A and B before C
   is admitted (it can read the registry). Whether a candidate may read the
   registry, or trust members before joining, is a policy for the Authority.
5. **Local record creation in real life** (invite by B's admin, or automatic
   on first visit) is still open – see [scenario.md](scenario.md).
6. **Revocation delay** is ≤ registry cache (5 s) + sync interval (5 s) for
   new requests. Tokens already issued by `kc-b` stay valid until they expire (2 min).

## Sources

- [Keycloak – Configuring and using token exchange](https://www.keycloak.org/securing-apps/token-exchange)
- [Keycloak – JWT Authorization Grant](https://www.keycloak.org/securing-apps/jwt-authorization-grant)
- [Keycloak blog – JWT Authorization Grant and Identity Chaining in 26.5](https://www.keycloak.org/2026/01/jwt-authorization-grant)
- [IETF draft – OAuth Identity and Authorization Chaining Across Domains](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-chaining/)
