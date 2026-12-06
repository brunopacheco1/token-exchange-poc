# PoC 1 – Multiple Keycloaks with a central Authority

Folder: [`01-keycloak/`](../01-keycloak/README.md) – built, 52/52 checks pass: T1–T19, pair tests for every pair of A, B, C (Keycloak 26.8.2).

Implements both trust modes of [scenario.md](scenario.md), **remote** and
**local**, side by side, with **no token replay**.

- C4 diagrams (container + dynamic, editable in draw.io): [01-keycloak/docs/c4-diagrams.md](../01-keycloak/docs/c4-diagrams.md).
- Comparison of the Keycloak options (token exchange V1/V2, JWT Authorization Grant, identity chaining, ID-JAG): [01-keycloak/docs/grant-options.md](../01-keycloak/docs/grant-options.md).

## Decisions

| Date | # | Decision | Effect |
|------|---|----------|--------|
| 2026-12-05 | D1 | The Authority is **not in the request path**. | It decides *who* is trusted; tokens go from A to B directly. |
| 2026-12-05 | D2 | A **gateway** in front of `service-b` does all authentication and authorization. | `service-b` stays simple. |
| 2026-12-05 | D3 | Users and links are **pre-created by sample data** (realm import). | No browser step needed to set up tests. |
| 2026-12-06 | D4 | **Both trust modes**, chosen per endpoint. | Gateway has two paths: validate A's token itself (remote), or trade it at `kc-b` (local). |
| 2026-12-06 | D5 | **Trust anchoring**: a new participant registers only at the Authority. | Generic `trust-sync`, egress and gateway at every participant derive trust from the registry. |
| 2026-12-06 | D6 | Registry = Keycloak **Organizations** in the `authority` realm. | `enabled` = member or not; attributes `issuer`, `jwks_uri`, `gateway_url`. |
| 2026-12-06 | ~~D7~~ | ~~User tokens carry one dataspace-wide audience.~~ | **Replaced by D11**: it let a token be replayed at any participant. |
| 2026-12-06 | D8 | Egress and gateway = small Python services; the gateway forwards identity as headers. | Simple to read. Each service is on an internal network only. |
| 2026-12-06 | D9 | **Symmetric**: A, B and C each run Keycloak, trust-sync, egress, gateway and service. C is a real Keycloak. | Every participant is home and target. Tests cover every pair. |
| 2026-12-06 | D10 | **Secrets per service**: each container gets only its own variables; one registry client per participant. | A leaked secret of B does not expose A or C. |
| 2026-12-06 | D11 | **No token replay**: identity chaining (RFC 8693 at home, RFC 7523 at target) + DPoP (RFC 9449) + one-time tokens. | A token works at one participant, once, and only with the egress's private key. Tests T13–T19. |
| 2026-12-06 | D12 | **Separate egress and gateway** per participant (way out / way in). | Different sides, different secrets: a bug in the gateway (faces the dataspace) does not expose the egress key. |

## Components

All in one `docker compose`. Each Keycloak is its own container, with its
own issuer and keys (real cross-domain trust, not just cross-realm).
Every participant X (`a`, `b`, `c`) runs the **same five containers**:

| Container | Role |
|-----------|------|
| `kc-X` | X's IdP. Realm `X`. Its users, local records for linked users of the others, clients `app-X`, `egress-X`, `gateway-X`, `trust-sync`, and one **target client** per reachable participant. |
| `trust-sync-X` | Generic agent. Reads the registry. **Inbound**: creates / enables / disables identity providers in `kc-X` and keeps `gateway-X`'s allowed list. **Outbound**: creates a target client per participant and the matching audience mapper on `egress-X`. |
| `egress-X` | The way **out**. X's users call `egress-X/<target>/<path>`. Exchanges the user's token for a one-target, DPoP-bound token and calls the target's gateway. Listens only on `X-users`. |
| `gateway-X` | The way **in**. Checks DPoP proof, audience, one-time use, registry. Routes `/catalog` (remote mode) and `/orders` (local mode) to `service-X`. Port `809N` on localhost (a=8091, b=8092, c=8093). |
| `service-X` | Dummy API. Returns the identity and roles it receives. Only on the internal network `X-internal`. |

Plus `kc-authority`: the Authority. Holds the **participant registry**
(Organizations): per participant, issuer URL, JWKS URL and gateway URL. One
registry client per participant (`registry-reader-X`).

Networks: `dataspace` (between participants), `X-users` (X's users → `egress-X`),
`X-internal` (`gateway-X` → `service-X`).

## No token replay – how

| Threat | Blocked by | Test |
|--------|-----------|------|
| B (or anyone who sees the token) uses alice's token at C | The token's audience is **B's issuer only**. Every gateway requires `aud` = exactly its own issuer. kc-b's JWT grant checks the same. | T13 |
| Someone steals a token in transit | The token is **DPoP-bound** (`cnf.jkt`) to egress-a's key. Without a proof signed by that key it is refused. | T14, T17 |
| Someone captures a whole request and sends it again | Each DPoP proof is for one method + URL + token (`htm`, `htu`, `ath`), at most 60 s old, and **used once** (`jti`). | T15 |
| The token is sent again with a fresh proof | Every token is **used once** at the gateway (token `jti`), and once at kc-b (JWT grant reuse off). egress-a gets a new token per request. | T16 |
| alice's login token leaks inside A | Its audience is **`egress-a` only**. Gateways refuse it, and only `egress-a` (with its secret) can exchange it. | T18 |
| Someone outside A uses egress-a with a stolen login token | egress-a listens only on `a-users`, not on the dataspace network. | T19 |

Limits, on purpose for a PoC:
- The one-time memory (proof and token `jti`) is per gateway instance, in memory.
  Several instances need a shared store.
- The DPoP key of each egress is created at start and kept in memory.
- Inside A, the hop alice → `egress-a` is a plain bearer token. It cannot be
  DPoP-bound *and* exchanged by `egress-a`: Keycloak only accepts a DPoP-bound
  subject token from the client it was issued to. Its narrow audience and
  the private network limit the damage.

## Trust anchoring – how a participant joins

```
Authority (kc-authority)        Participants A and B                         Participant C (new)
  registry: A, B ── add C ──▶  trust-sync-a/-b: create IdP "c" (inbound)    trust-sync-c: already set up
                               and target "c" on the egress (outbound)       for A and B (same registry)
                               gateway-a/-b, egress-a/-b: see C (≤ 5 s)
```

Only step: the Authority adds an Organization for C. Nothing is configured by
hand at A, B or C for each other. Test T12 proves it, then runs every pair
involving C. Removal works the same way in reverse (T9): disable the
Organization. The other participants' egress can then no longer aim tokens at
it, and their gateways refuse its tokens.

## Egress logic

```
GET /<target>/<path>, Bearer <user token>          (only reachable from X-users)
│
├─ user token: issuer = own Keycloak, aud = egress-X only, signature, exp  ──fail──▶ 401
├─ target = self, or ENABLED participant in the registry                    ──no────▶ 403
├─ token exchange at own Keycloak (RFC 8693), with a DPoP proof:
│     audience = target issuer  ──▶  token aimed at the target, bound to the egress key
└─ GET <target gateway>/<path>, Authorization: DPoP <token>, DPoP: <fresh proof>
```

## Gateway logic

```
GET /<path>, Authorization: DPoP <token>, DPoP: <proof>
│
├─ no DPoP scheme or no proof                                     ──▶ 401
├─ issuer = own Keycloak, or ENABLED participant in the registry  ──no──▶ 401
├─ signature (issuer's JWKS), exp, aud = exactly own issuer       ──fail──▶ 401
├─ proof: key = token's cnf.jkt, htm, htu, ath, age, never seen   ──fail──▶ 401
├─ token jti never seen (one token per request)                   ──fail──▶ 401
│
├─ own user?  ──yes──▶ own roles decide ──▶ forward
└─ which mode is this endpoint?
     ├─ remote (/catalog): authorize on A's claims ──▶ forward
     └─ local  (/orders):  JWT Authorization Grant at kc-b with the token
                            ├─ no linked / disabled user ──▶ 403
                            └─ token from kc-b with B's roles ──▶ authorize on roles ──▶ forward
```

The gateway checks DPoP **itself**: kc-b's JWT grant accepts a DPoP-bound
assertion without asking for a proof (tested on 26.8.2). That is safe here
because only the confidential `gateway-b` client may use the grant, and only
after the gateway has checked the proof.

## Flows

### Remote mode – anna calls B's `/catalog`

```mermaid
sequenceDiagram
    actor anna
    participant appA as app-a
    participant KA as kc-a
    participant EA as egress-a
    participant GW as gateway-b
    participant AUTH as kc-authority
    participant SB as service-b

    anna->>appA: use catalog
    appA->>KA: login
    KA-->>appA: T_A (aud = egress-a only)
    appA->>EA: GET /b/catalog, Bearer T_A
    EA->>AUTH: registry (cached): B active, gateway URL
    EA->>KA: token exchange (subject T_A, audience = kc-b issuer) + DPoP proof
    KA-->>EA: T_A→B (aud = kc-b only, cnf = egress-a key, one-time)
    EA->>GW: GET /catalog, DPoP T_A→B + fresh proof
    GW->>AUTH: registry (cached): kc-a is a participant
    Note over GW: Verify signature, aud = B,<br/>proof matches cnf, proof and token unused.
    GW->>SB: forward (user=anna, home=a)
    SB-->>GW: 200
    GW-->>EA: 200
    EA-->>appA: 200
```

### Local mode – alice calls B's `/orders`

```mermaid
sequenceDiagram
    actor alice
    participant appA as app-a
    participant KA as kc-a
    participant EA as egress-a
    participant GW as gateway-b
    participant KB as kc-b
    participant SB as service-b

    alice->>appA: use orders
    appA->>KA: login
    KA-->>appA: T_A (aud = egress-a only)
    appA->>EA: GET /b/orders, Bearer T_A
    EA->>KA: token exchange + DPoP proof
    KA-->>EA: T_A→B (aud = kc-b only, DPoP-bound)
    EA->>GW: GET /orders, DPoP T_A→B + fresh proof
    Note over GW: same checks as remote mode
    GW->>KB: JWT Authorization Grant (assertion = T_A→B, once)
    Note over KB: IdP "a" enabled.<br/>Finds local record linked to alice.
    KB-->>GW: T_B (iss=kc-b, roles=[orders-reader])
    GW->>SB: forward with B's roles
    SB-->>GW: 200
    GW-->>EA: 200
    EA-->>appA: 200
```

For anna the grant fails (no linked record), so the gateway returns 403 (T4).

## Which Keycloak features

Checked against the Keycloak 26.8.2 docs and code, and tested on 26.8.2:

| Step | Feature | Status in 26.8.2 |
|------|---------|------------------|
| egress-a gets a token for B only | **Standard Token Exchange (V2)**, RFC 8693, `audience` = a client in realm `a` whose client id is B's issuer URL | Supported, on by default; client switch `standard.token.exchange.enabled` |
| …bound to egress-a's key | **DPoP**, RFC 9449; client switch `dpop.bound.access.tokens` on `egress-a` | Supported |
| kc-b trades it for a local token (local mode) | **JWT Authorization Grant**, RFC 7523, reuse off | Supported since 26.6, no feature flag |

Together this is the IETF draft
[Identity and Authorization Chaining Across Domains](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-chaining/):
step 1 (RFC 8693) at the home domain, step 2 (RFC 7523) at the target domain.
[grant-options.md](../01-keycloak/docs/grant-options.md) compares this with the
other options (V1 token exchange, ID-JAG).

What was verified by test on 26.8.2:
- The exchanged token has **only** the requested audience (`aud` = B's issuer)
  and expires with the user's token at the latest.
- With a DPoP proof on the exchange request, the result is `token_type: DPoP`
  with `cnf.jkt` = the egress key.
- kc-b's JWT grant accepts it with its **default** audience check (its own
  issuer): no audience setting is needed at B. A second use fails with
  "Token reuse detected".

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
an issuer that is not in the registry, with a valid DPoP proof.

## Trade-offs and open questions

1. **One token exchange per request.** Each call costs one extra request to the
   home Keycloak (and, in local mode, one JWT grant at the target). The price of
   one-time tokens. A per-request cache is not possible by design.
2. **Registry access.** Today `trust-sync`, egress and gateway read the registry
   through the Authority's Admin API with a service account. A real Authority
   would publish a **signed, public** list (this is what OpenID Federation
   standardises – roadmap item 3).
3. **Target clients at the home IdP.** Keycloak's token exchange only aims
   tokens at clients of the same realm, so each participant's Keycloak holds one
   client per other participant (created by `trust-sync`, named after the
   target's issuer). Generic, but it is a workaround, not a dedicated feature.
4. **Joining before admission.** C's `trust-sync` already trusts A and B before C
   is admitted (it can read the registry). Whether a candidate may read the
   registry, or trust members before joining, is a policy for the Authority.
5. **Local record creation in real life** (invite by B's admin, or automatic
   on first visit) is still open – see [scenario.md](scenario.md).
6. **Revocation delay** is ≤ registry cache (5 s) + sync interval (5 s). No
   token is reused, so a local block (T10) applies to the next request.

## Sources

- [Keycloak – Configuring and using token exchange](https://www.keycloak.org/securing-apps/token-exchange)
- [Keycloak – JWT Authorization Grant](https://www.keycloak.org/securing-apps/jwt-authorization-grant)
- [Keycloak – DPoP](https://www.keycloak.org/securing-apps/dpop)
- [RFC 9449 – OAuth 2.0 Demonstrating Proof of Possession (DPoP)](https://www.rfc-editor.org/rfc/rfc9449)
- [IETF draft – OAuth Identity and Authorization Chaining Across Domains](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-chaining/)
