# Roadmap – technologies to compare

Each line is a candidate PoC folder. All implement [scenario.md](scenario.md).
Order is a suggestion: from most familiar to most "decentralised". Item 3 goes
before item 2, because item 2 would put the Authority in the request path.

Items marked *(to verify)* were not checked in depth yet. Check the current
product docs before starting that PoC.

## Built

### 1. Keycloak – Authority registry + participant Keycloaks
- Folder: [`01-keycloak/`](../01-keycloak/README.md). Design: [keycloak.md](keycloak.md).
- Status: built, 53/53 checks pass (T1–T20) on Keycloak 26.8.4.
- Mechanism: A's egress exchanges the user's token (RFC 8693) for a one-time
  token aimed at B only and bound to the egress's key (DPoP, RFC 9449). B's
  gateway validates it itself (remote mode), or also trades it at B's Keycloak
  with a JWT Authorization Grant, RFC 7523 (local mode).
- Trust model: trust list. The Authority carries no user traffic, but it must be
  online: see "Runtime dependency" in the table below.

## Candidates

### 2. Keycloak – Authority as hub
- Same as 1, but every token goes A → Authority → B. Participants trust only
  the Authority's issuer.
- Compares: hub vs. trust list with the same product.

### 3. OpenID Federation 1.0 – next
- Folder: `02-openid-federation/` (not built yet). Plan: [openid-federation.md](openid-federation.md).
- The Authority is a **Trust Anchor**. Participants publish signed entity
  statements. B resolves a trust chain to A at runtime.
- Closest standard to "an authority that binds all participants".
- Trust Anchor: LightHouse (tested in a spike). Keycloak 26.8.4 has no built-in
  support that we could find, so the trust layer is built around it.

### 4. Other OAuth servers with token exchange / JWT grants
- Same scenario, other products, to see if the pattern is portable:
  - Ory Hydra – JWT bearer grant (RFC 7523) with "trust relationships" *(to verify)*.
  - ZITADEL – token exchange (RFC 8693) *(to verify status)*.
  - Authentik, WSO2 Identity Server *(to verify)*.

### 5. Verifiable Credentials with a user wallet (OID4VCI / OID4VP)
- A issues alice a credential ("member of A"). alice presents it to B.
  B checks the signature of A and that A is on the Authority's trust list.
- No runtime call to A or the Authority: the most decentralised option.
- Tools to look at *(to verify)*: walt.id, Keycloak OID4VCI (experimental),
  EUDI wallet reference implementation.

### 6. Eclipse Dataspace Components (EDC) – Identity Hub + DCP
- The standard identity stack for EDC-based dataspaces (Catena-X style).
- Note: DCP is about **participant (organisation)** identity, not end users.
  Useful to see how user identity can be combined with it.

### 7. DIDs (did:web) for participant keys
- Each participant publishes its keys as `did:web`. The Authority lists the DIDs.
- Can be combined with 3, 5 or 6 as the key-discovery layer.

### 8. SAML federation (eduGAIN style)
- Mature, real-world multi-party federation with a signed metadata aggregate.
- Baseline to compare against: "how is this done today in research networks".

## Not a fit (noted to avoid re-checking)

- **SPIFFE / SPIRE federation** – workload (service) identity, not end users.
  Could be useful later for service-to-service trust.

## How we compare them

One column per PoC. Values are measured, or come from the PoC's own docs.

| Criterion | Question | 1. Keycloak registry |
|-----------|----------|----------------------|
| Tests passed | Which of T1–T20 pass? | All: 53/53 checks, every pair of A, B, C |
| Trust modes | Remote, local, or both at the same time? | Both, chosen per endpoint |
| Runtime dependency | Must the Authority be online for each request? | **Almost.** The registry is cached for 5 s. With the Authority down, calls between participants fail (503) after about 5 s; own users at their own services still work |
| Onboarding cost | What changes when participant C joins? | One entry at the Authority, plus a registry client and secret for C. Nothing at A or B. Local mode also needs a local record per user |
| Revocation | How fast does removing A take effect (T9)? Can B block one user (T10)? | A: about 5 s at B's gateway (measured three times, ≤ 10 s by design). One user: yes, from the next request, local mode only |
| User provisioning | Does B need a local copy of alice? | Remote mode: no. Local mode: yes, a linked record without a password |
| Maturity | RFC / draft / preview / experimental? | RFCs 8693, 7523 and 9449, all supported in Keycloak. Combining 8693 + 7523 is an IETF draft. The registry format is our own |
| Effort | Lines of config + code, time to build. | 885 lines of Python, 417 of Compose, 810 of realm config, 472 of tests. Time to build was not recorded |

The Authority-down and removal values were measured on 2026-12-22, for calls
from A to B's `/catalog`, with the default 5 s cache and 5 s sync interval.
