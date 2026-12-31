# PoC 2 – OpenID Federation

Folder: [`02-openid-federation/`](../02-openid-federation/README.md) – steps 0–5 are built, 68/68
checks pass (T1–T26), with TLS. The final comparison (step 6) is still to do.
Implements [the common scenario](scenario.md). Compare with [PoC 1](keycloak.md).

## The question

Can a **standard, signed** trust list replace PoC 1's home-made registry, and
what does it change in practice?

PoC 1 reads the registry through the Authority's Admin API every 5 s. We
measured the effect on 2026-12-22 (Keycloak 26.8.4):

| Event | PoC 1 result |
|-------|--------------|
| Authority disables A | A's users refused at B after about 5 s |
| **Authority goes down** | **All calls between participants fail (503) after about 5 s.** Own users at their own services still work |

So the Authority carries no user traffic, but it must be online all the time.
OpenID Federation uses signed statements with an expiry date, which can be kept
and checked without asking the Authority again.

**Hypothesis:** calls keep working while the Authority is down, until the
statements expire, and a removal still takes effect within about 5–10 s while it is up.

**Result: confirmed** (T21 and T9, 2026-12-22). See the [comparison table](ROADMAP.md#how-we-compare-them).

## What changes, what stays

| Part | PoC 1 | PoC 2 |
|------|-------|-------|
| Authority | `kc-authority`, Keycloak Organizations | **Trust Anchor**: [LightHouse](https://github.com/go-oidfed/lighthouse) 0.24.1 (open source, MIT, public image) |
| How a member is described | Attributes typed in at the Authority | The member publishes its own signed **Entity Configuration**; the Authority signs a **Subordinate Statement** about it |
| `registry.py` | Reads the Admin API | Replaced by `federation.py`: builds and checks the trust chain |
| New per participant | – | `fed-X`: answers on `kc-X`'s address, serves `<issuer>/.well-known/openid-federation`, passes everything else to Keycloak |
| Secrets for reading the registry | One client secret per participant | None. Each participant has its own federation key and the Authority's public key |
| Keycloak A, B, C, `trust-sync`, `app-X`, `egress-X`, `gateway-X`, DPoP, `service-X` | – | **Same**, except that they get their peers from `federation.py` |

Changing only the trust layer keeps the comparison fair.

## How B decides to trust A

```
A's Entity Configuration        signed by A's federation key
        ▲ checked with
Authority's statement about A   signed by the Authority: "A is a member, this is its federation key"
        ▲ checked with
Authority's public key          given to B once, by hand (the only thing B configures)
```

1. The gateway sees a token with issuer A. It fetches A's Entity Configuration.
2. It fetches the Authority's statement about A.
3. It checks both signatures, the names and the expiry dates.
4. It takes A's `jwks_uri` and gateway URL from the result, then checks the
   user's token exactly as in PoC 1.

## Facts checked (2026-12-22)

From the [spec source](https://github.com/openid/federation) (1.0, final, February 2026):

| Fact | Section | Effect on us |
|------|---------|--------------|
| The provider's `issuer` must equal its Entity Identifier, and the configuration is served at `<identifier>/.well-known/openid-federation` | 5.1.3, 9 | Something must answer on `kc-a`'s own address: hence `fed-X` |
| Entity Identifiers must use `https` | 1.2, 9 | See decision P2 |
| There is no revocation process; members are expected to re-check often | 11.4 | We choose the re-check interval ourselves: P3 |
| A chain expires when its first statement expires | 10.4 | This is the longest Authority outage we survive |
| Metadata set by the superior is applied over the member's own | 6.1.4.2 | The Authority can assign the short name (`a`, `b`, `c`), so C cannot call itself `b` |
| Extra entity types may be defined | 5.1 | We can publish the gateway URL |

Keycloak 26.8.4 has no OpenID Federation support that we could find in its source
file list or release notes, so Keycloak itself stays unaware of the federation.

**Spike, done:** LightHouse 0.24.1 ran as Trust Anchor. We registered A through
its admin API, and checked a full chain in Python using only PyJWT. After
setting A to `blocked`, the Authority stopped serving its statement at once
(404) and dropped A from the member list. It also accepted `http` identifiers.

## Decisions

P2 and P3 were confirmed on 2026-12-22. P1, P4 and P5 follow the plan.

| # | Decision | Why | Price |
|---|----------|-----|-------|
| P1 | Write our own small resolver, for **one level only** (member → Authority). Refuse anything it does not know: `metadata_policy`, `constraints`, `crit`. | We found no maintained general Python library on PyPI (`fedservice` dates from 2020; `spid-cie-oidc` targets the Italian SPID/CIE federation). | It is security code we wrote. We compare its answers with LightHouse's resolve endpoint in the tests. |
| P2 | Start with **HTTP**, as in PoC 1. Add TLS with a test CA as a last, separate step. | Finds trust problems before certificate problems. | Not compliant with the spec until that step was done (2026-12-31). |
| P3 | Statements live **10 min**; members re-check every **5 s**. If the Authority says "not found": distrust now. If it does not answer: keep the last valid chain until it expires. | Fast removal and outage tolerance together. | During an outage, or if someone blocks the link to the Authority, a removed member stays trusted for up to 10 min. |
| P4 | Each participant checks chains itself. No central resolver. | Asking the Authority's resolver would put it back in the path of every decision. | More code at each participant. |
| P5 | Copy PoC 1's code into the new folder instead of sharing it. | Every folder stays complete, and PoC 1 stays frozen as a baseline. | Fixes must be made twice. |

## Steps

Each step ends with a check. If it fails, we stop and rethink before going on.

| Step | Work | Done when |
|------|------|-----------|
| 0. Spike | LightHouse + one chain | **Done**, see above |
| 1. Resolver | `federation.py` and its unit tests | **Done.** Valid chain accepted. Refused: wrong signature, expired, wrong anchor, wrong name, unknown policy |
| 2. First pair | Compose with the Authority, A and B; `fed-X` in front of each Keycloak | **Done.** T1–T8 pass for A ↔ B, both trust modes |
| 3. Membership | C joins, A is removed | **Done.** T9, T10 and T12 pass, and **only the Authority** acts when C joins |
| 4. Attacks and outage | T11, T13–T20 and the new tests below | **Done.** All pass on a fresh stack, and twice more on the same stack |
| 5. TLS | Test CA, `https` identifiers | **Done.** All tests pass again, and T26 |
| 6. Compare | **Next.** README, C4 diagram, the PoC 2 column in the [roadmap table](ROADMAP.md#how-we-compare-them) | Every row filled with a measured or sourced value |

New tests. PoC 1 would fail T21: there, calls stopped about 5 s after the Authority did (measured).

| ID | What | Expected |
|----|------|----------|
| T21 | Authority down | Calls between members still 200; refused once the chain has expired |
| T22 | Entity Configuration or statement forged, changed or expired | 401 |
| T23 | C publishes B's short name or B's issuer | C is never accepted as B |
| T24 | A is a member of **another** Authority, not ours | 401 |
| T25 | A changes its federation key | Works again after the Authority has the new key, with no step at B or C |
| T26 | Wrong certificate, `http` address, or plain `http` on the dataspace network | Refused by the gateways and by Keycloak. Nothing answers on plain `http` |

## Risks

| Risk | Sign | Answer |
|------|------|--------|
| `fed-X` in front of Keycloak breaks issuer or DPoP URLs | T1 or the token exchange fails in step 2 | Pass the original host through. If that fails, use a Keycloak extension to serve the one path |
| `trust-sync` reads an outage as "everyone left" and disables all peers | T21 fails in local mode only | An outage never disables a peer; only "not found" or an expired chain does |
| LightHouse is young and changes quickly (0.24) | Breaks on update | Pin the version. Fallback: [inmor](https://github.com/SUNET/inmor), or a minimal anchor of our own |
| Scope grows (trust marks, several levels, automatic client registration) | Work that no test needs | Out of scope for PoC 2 |

## Open questions

- `jwks_uri` is signed as an address, but the keys behind it are not: they are protected by
  TLS only. The spec's
  `signed_jwks_uri` fixes that for the gateway. Can Keycloak's identity provider
  use it for local mode? *(to verify)*
- inmor targets a version **1.1** of the spec. What changed since 1.0? *(to verify)*
