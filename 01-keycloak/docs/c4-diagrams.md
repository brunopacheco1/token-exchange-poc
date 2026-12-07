# PoC 1 – C4 diagrams

Diagrams of [PoC 1 (Keycloak)](../../docs/keycloak.md), using the [C4 model](https://c4model.com/):

1. **Container diagram** (level 2): what runs, who owns it, how it talks.
2. **Dynamic diagrams**: numbered steps for the three key flows:
   a new participant joins, a request in remote mode, a request in local mode.

## Editing

The files in [`diagrams/`](diagrams/) are **editable SVGs** (`.drawio.svg`):
any Markdown viewer shows them as images, and [draw.io](https://www.drawio.com/)
(desktop app, web app or the VS Code extension) opens them as editable diagrams.
Save from draw.io in the same format to keep both views in sync.

Names match the containers in [`compose.yaml`](../compose.yaml).
Colours follow the C4 convention: dark blue = person, light blue = container,
grey = software system shown collapsed, dashed box = system boundary (one per organisation).

## 1. Container diagram (level 2)

![C4 container diagram](diagrams/c4-container.drawio.svg)

- Each participant is its own software system, run by its own organisation.
- The **Authority** is the trust anchor. It keeps the participant registry and
  is **not** in the request path.
- **Two kinds of trust.** The registry says *which IdPs* B trusts (all active
  participants). B's own Keycloak says *which foreign users* B knows locally
  (local mode only).
- **Same software at every participant.** A, B and C each run Keycloak,
  `trust-sync`, an app backend, an egress (way out), a gateway (way in) and a service. The view
  shows A as home and B as target; calls go both ways and between every pair.
  A's way in and all of C are collapsed (grey): same containers.
- **App backend (Backend-for-Frontend).** Users log in at `app-a` and get a
  session cookie; their token stays in the backend. `app-a` calls `egress-a` for
  other participants, and A's own gateway (internal path) for A's services.
- **No token replay.** A user's token never leaves A: `egress-a` exchanges it
  for a token aimed at B only, bound to its DPoP key, used once. B's gateway
  checks the proof, the audience and one-time use.
- Every egress, gateway and `trust-sync` reads the registry (the two shared
  lines at the top and bottom).
- Each service is on a network only its own gateway can reach (test T2). Each
  egress, and each gateway's internal path, is on a network only its own app
  backend can reach (tests T19, T20).

## 2. Dynamic diagrams

### 2a. A new participant joins (trust anchoring, test T12)

![C4 dynamic diagram: participant C joins](diagrams/c4-dynamic-join.drawio.svg)

Only step 1 is done by hand, at the Authority. Everything else follows from the
registry. In step 3 each `trust-sync` sets up both directions: the identity
provider for C (C's users coming in) and a target client for C (own users going
to C). A's gateway and egress do step 4 the same way as B's (not drawn). C's
own `trust-sync-c` already trusts A and B, since it reads the same registry.
Removing a participant (test T9) is the same flow with "disable Organization"
in step 1: `trust-sync` disables the IdP (never deletes it, so local records
keep their links) and removes the target, and the gateways reject the issuer.

### 2b. Remote mode – anna (user of A) reads `/catalog` (test T3)

![C4 dynamic diagram: remote mode](diagrams/c4-dynamic-remote.drawio.svg)

B trusts A's token and claims. B keeps no record of anna, and B's Keycloak
is not involved. Steps 4–5 make the token valid only at B, only once, only with
egress-a's key; step 8 checks exactly that.

### 2c. Local mode – alice (user of A) reads `/orders` (test T5)

![C4 dynamic diagram: local mode](diagrams/c4-dynamic-local.drawio.svg)

B also requires its own record of alice, with roles B assigned to it. Step 9 is
Keycloak's **JWT Authorization Grant** (RFC 7523), accepted once per token.
If step 10 finds no linked record (anna, test T4) or a disabled one (test T10),
kc-b refuses the grant and the gateway answers 403.

kc-b does not check the DPoP binding itself: the gateway does it in step 8,
before step 9.

A user of B (bob) calling B's own services does not use the egress: `app-b`
calls `gateway-b`'s internal path with the user's token, and the gateway checks
it with kc-b's keys and roles (test T7).
