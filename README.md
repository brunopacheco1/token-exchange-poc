# token-exchange-poc

Proofs of concept for **decentralised user authentication in a dataspace**.

The question we want to answer:

> A user is registered at participant **A**. Can participant **B** trust that user
> and let them use B's service, without B managing A's passwords?
>
> B may still keep its own roles for some of those users. So B supports two
> trust modes, per use case: **remote** (trust A's claims) and **local**
> (trust A's login plus B's own account data).

Each folder in this repository implements **the same scenario** with a
**different technology**. That way we can compare them side by side.

## Repository layout

```
.
├── README.md          – this file
├── docs/              – shared documentation (start here)
│   ├── README.md      – index of the docs
│   ├── scenario.md    – the common scenario and the tests every PoC must pass
│   ├── concepts.md    – terms, standards and trust models
│   ├── keycloak.md    – design of the first PoC (multiple Keycloaks)
│   ├── openid-federation.md – design of the second PoC (OpenID Federation)
│   └── ROADMAP.md     – technologies we could try next, and the comparison table
├── 02-openid-federation/ – second PoC: signed trust chains instead of the registry
└── 01-keycloak/       – first PoC: Authority registry + participant Keycloaks + app backend, egress, gateway
    └── docs/          – C4 diagrams (editable .drawio.svg) and Keycloak options comparison
```

## Status

| # | Folder         | Technology                                  | Status   |
|---|----------------|---------------------------------------------|----------|
| 1 | `01-keycloak/` | Keycloak 26.8.4: Authority registry + participants A, B, C (each with Keycloak, trust-sync, app backend, egress, gateway, service); no token replay (identity chaining + DPoP) | Built – 53/53 checks pass (T1–T20, every pair) |
| 2 | `02-openid-federation/` | OpenID Federation 1.0: signed trust chains replace the registry | Built except TLS – 64/64 checks pass (T1–T25), see [the design](docs/openid-federation.md) |

See [docs/ROADMAP.md](docs/ROADMAP.md) for other candidates.

## Rules for every PoC folder

- Runs locally with one command (e.g. `docker compose up`).
- Has a `README.md` with how to start, test and stop it.
- Has a test script that runs the scenario in [docs/scenario.md](docs/scenario.md)
  and exits non-zero if a step fails.
- Uses only test users and test secrets. No real credentials.

## License

See [LICENSE](LICENSE).
