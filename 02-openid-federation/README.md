# PoC 2 – OpenID Federation

Implements [the common scenario](../docs/scenario.md). Plan and decisions:
[docs/openid-federation.md](../docs/openid-federation.md).
Compare with [PoC 1](../01-keycloak/README.md).

**The question:** can a standard, signed trust list replace PoC 1's home-made
registry, and what does that change?

**Versions:** Keycloak 26.8.4, LightHouse 0.24.1, OpenID Federation 1.0.

**TLS is always on**, for every connection between two containers, with certificates from a
test CA. No setting turns it off.
Entity identifiers are `https`, as the spec requires.

## How B trusts A

```
A's Entity Configuration        signed by A's federation key
        ▲ checked with
Authority's statement about A   signed by the Authority: "a member, called a, with this key"
        ▲ checked with
Authority's public key          given to B once, by hand
```

`gateway-b` asks the Authority first, and contacts A only if the Authority vouches
for it. The issuer in a token is chosen by the caller, so the gateway must never
call an address just because a token names it.

Every member is checked again every 5 s:

| What happens | Effect |
|--------------|--------|
| The Authority says "not found" | Not a member any more, at once |
| A statement is forged, changed or expired | Not trusted, at once |
| The Authority or the member does not answer | The last valid chain counts, until it expires (10 min) |
| Nothing valid is left | Calls between participants are refused (503). Own users are not affected |

## What TLS adds

The signed statements cover the *address* of a participant's token keys, not the keys.
TLS makes sure that the server at that address is the right one. The two do different jobs:

| Question | Answered by |
|----------|-------------|
| Is this server really `kc-a`? | Its TLS certificate |
| Is `https://kc-a/realms/a` a member, and which one? | The Authority's signed statement |

- A certificate alone gives no access: the resolver asks the Authority first.
- The resolver refuses every address that is not `https`.
- A wrong certificate means "cannot check", not "not a member". Someone on the network can
  block a participant, but cannot take its place.

This also holds inside one participant (browser → `app-X` → `egress-X`, `gateway-X` → `service-X`).
A service does not start if one of its configured addresses is not `https`
([`app/tls.py`](app/tls.py)). The only plain `http` is Keycloak's health port, open inside its
own container only.

## What is different from PoC 1

| Container | What it is |
|-----------|------------|
| `certs` | Runs once: makes the test CA and two certificates per participant. |
| `authority` | The Trust Anchor: [LightHouse](https://github.com/go-oidfed/lighthouse). Signs one statement per member. |
| `authority-setup` | The operator's first steps, runs once: endpoints, lifetimes, members A and B. |
| `fed-X` | Answers on Keycloak's address (`kc-X`). Serves X's signed Entity Configuration and passes everything else to Keycloak. Owns X's federation key. |
| `idp-X` | The Keycloak itself (`kc-X` in PoC 1). It knows nothing about the federation. |

`trust-sync-X`, `app-X`, `egress-X`, `gateway-X` and `service-X` do the same as in
PoC 1. In the gateway and the egress only the lookup of participants changed
(a few lines each). `app.py` and `service.py` only got TLS, and `dpop.py` is an identical copy.

The code to read is [`app/federation.py`](app/federation.py): it builds and checks
the trust chain. It is our own security code, so it is tested in three ways:
unit tests, attacks on the running stack, and a comparison with LightHouse's resolver.

## Run

Needs Docker with Compose, or Podman with `podman compose`, and about 3 GB of free memory.

```bash
./run-tests.sh
```

It runs the unit tests, starts the stack, runs T1–T26 and exits non-zero on failure.
T21 stops the Authority and starts it again. The stack keeps running afterwards.

Only the unit tests (no stack needed):

```bash
docker compose --profile tests run --rm --build unit
```

Stop and remove everything:

```bash
docker compose --profile tests down -v
```

If you ran the version without TLS before, remove it first: its members have `http` names.

To call a gateway from your own machine, use the test CA:

```bash
docker compose cp gateway-b:/ca/ca.pem ca.pem
```

```bash
curl --cacert ca.pem --connect-to gateway-b:443:127.0.0.1:8192 https://gateway-b/health
```

PoC 1 and PoC 2 use different networks and ports (here `127.0.0.1:8191`–`8193`),
but running both at once needs twice the memory.

## Tests

**68 of 68 checks pass** with TLS (2026-12-31): once on a new stack, then again on the same
stack. 38 unit tests pass too. To see if the 36 for the resolver are strict enough, we broke
the resolver on purpose in 31 ways: each time at least one test failed.

Not tested: Podman, and pulling the Keycloak image from `quay.io` (blocked where this was
built; the same version came from Docker Hub).

T1–T20 are the same checks as in PoC 1 (53). T4 and T10 are stricter here: they also check
the reason for the 403. New here:

| ID | What | Result |
|----|------|--------|
| T21 | Authority down: calls between members still work; refused when the chains expire; work again by themselves when it is back | pass |
| T22 | Entity Configuration signed by another key, by another key with the same key id, bringing its own key, changed after signing, or expired → 401 | pass |
| T23 | A member calls itself `b`, claims B's issuer, or signs tokens as B → never accepted as B | pass |
| T24 | Member of another Authority → 401 | pass |
| T25 | A member changes its federation key → 401 until the Authority has the new key, then 200, no step at the others | pass |
| T26 | Certificate from another CA or for another name → refused by the gateways and by Keycloak. Member with an `http` address → refused, never contacted. Nothing answers on plain `http` | pass |
| P1 | Our resolver and LightHouse's agree on issuer, keys address and short name | pass |

For T22–T26 the tests play a fourth, dishonest member "d". One test first shows that
an honest "d" is accepted, so the refusals are caused by the lie and nothing else.
T21 shortens the statements to 60 s so that it can also wait for their end.

## How a new participant joins (T12)

1. C sends the Authority its public federation key. The Authority gives C its own.
2. The Authority registers C: address, key and short name.

Nothing happens at A or B. C needs no password at the Authority (PoC 1 needed a
registry client and secret per participant).

## Things learned while building

- **The provider's issuer must be its entity identifier.** So the Entity Configuration
  has to be served on Keycloak's own address, and Keycloak cannot do that by itself:
  hence `fed-X`. Keycloak accepts this if the original `Host` header is passed on.
- **The Authority must assign the short name.** A member writes its own configuration,
  so it could call itself `b`. The resolver only accepts the name in the Authority's statement.
- **LightHouse caches statements until one minute before they expire.** A member could
  receive one with only a minute left, and then survive an outage of a minute, not ten.
  The cache is switched off in `authority/config.yaml`.
- **LightHouse replaces metadata of entity types it does not know.** The spec (3.1.1)
  overrides only parameters with the same name. LightHouse's resolver (library v0.15.0)
  replaces the whole block, so a member's `gateway_url` is lost there. Our resolver
  follows the spec.
- **"Cannot check" is not "not a member".** An early version of the egress answered 403
  ("not a participant") when the Authority was down and the chains had expired. The
  truth was "cannot check" (503); T21 found it. The same mix-up in `trust-sync` could disable every
  peer after a restart, so the resolver raises an error instead of returning an empty list.

- **A 403 can be right for the wrong reason.** On a second run B's users were refused at A for a
  short time. Java remembers addresses for 30 s; `fed-b` had just moved, so A's Keycloak asked
  the old address for B's keys. T5 failed, but T4 (which expects a 403) passed. The Keycloaks now
  remember addresses for 1 s, and T4 and T10 check the reason. Without TLS, whoever gets an
  old address could have answered with their own keys.
- **Keycloak's `start-dev` always answers on plain `http` too**, even with
  `KC_HTTP_ENABLED=false`. So the Keycloaks run in production mode (`start`). T26 checks it.
- **Our health check for Keycloak was wrong**, here and in PoC 1. It looked for the word `UP`,
  which is also in the answer of a Keycloak that is still starting. Production mode made
  it visible. It now looks at the status code (PoC 1 not changed).

## Test-only shortcuts (do not copy to production)

All shortcuts of [PoC 1](../01-keycloak/README.md#test-only-shortcuts-do-not-copy-to-production)
that still apply, plus:

- Keys are "exchanged by hand" through shared volumes. Every `fed-X` can write to `fed-public`.
- LightHouse's admin API is open until its first user exists. `authority-setup` creates
  that user a moment after start. It is on its own port, but on the dataspace network.
- The test CA is made at the first start, and its key is kept in a volume. Certificates live
  90 days. A new one is made only at a start, on the last day. Running services do not reload it.
- Two certificates per participant: one shared by `fed-X`, `idp-X` and `gateway-X`, one by
  `app-X`, `egress-X` and `service-X`. In production, give each its own.
- Federation keys are files in a volume (no HSM). If the Authority changes its key,
  running participants follow, but a restarted one needs the new key by hand.
