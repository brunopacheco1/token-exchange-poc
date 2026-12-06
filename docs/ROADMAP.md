# Roadmap – technologies to compare

Each line is a candidate PoC folder. All implement [scenario.md](scenario.md).
Order is a suggestion: from most familiar to most "decentralised".

Items marked *(to verify)* were not checked in depth yet. Check the current
product docs before starting that PoC.

## Planned

### 1. Keycloak – Authority registry + participant Keycloaks
- Folder: `01-keycloak/`
- Mechanism: B's gateway validates A's token itself (remote mode), or trades it
  at B's Keycloak with a JWT Authorization Grant, RFC 7523 (local mode).
  See [keycloak.md](keycloak.md).
- Trust model: trust list. The Authority is not in the request path.
- Why first: well known, open source, easy to run in Docker.

## Candidates

### 2. Keycloak – Authority as hub
- Same as 1, but every token goes A → Authority → B. Participants trust only
  the Authority's issuer.
- Compares: hub vs. trust list with the same product.

### 3. OpenID Federation 1.0
- The Authority is a **Trust Anchor**. Participants publish signed entity
  statements. B resolves a trust chain to A at runtime.
- Closest standard to "an authority that binds all participants".
- Implementations to look at *(to verify)*: Connect2id, Authlete, open source
  federation libraries (Python/Java). Keycloak support is not built in *(to verify)*.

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

For each PoC, record in its README:

| Criterion | Question |
|-----------|----------|
| Tests passed | Which of T1–T11 pass? |
| Trust modes | Remote, local, or both at the same time? |
| Runtime dependency | Must the Authority be online for each request? |
| Onboarding cost | What changes when participant C joins? |
| Revocation | How fast does removing A take effect (T9)? Can B block one user (T10)? |
| User provisioning | Does B need a local copy of alice? |
| Maturity | RFC / draft / preview / experimental? |
| Effort | Lines of config + code, time to build. |
