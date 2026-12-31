# The common scenario

Every PoC in this repository implements this scenario. Only the technology changes.

## Actors

Three participants with the **same setup**. Every participant is both a home
(its users go elsewhere) and a target (it receives users from elsewhere).

| Actor | Role |
|-------|------|
| **Authority** | Runs the dataspace. Decides who is a participant. Root of trust. |
| **Participant A, B, C** | Each has its own identity provider (IdP), an **app backend**, a business service, an **egress** (the way out), an auth **gateway** in front of the service (the way in), and a **trust-sync** agent. |
| **alice (A), bob (B), chloe (C)** | "Linked" users: the **other** participants have a local record for them, with a local role. |
| **anna (A), ben (B), carl (C)** | "Unlinked" users: no other participant knows them. |
| **app-X** | Backend of participant X's application (Backend-for-Frontend). Users log in there and get a session; their tokens stay in the backend. |
| **egress-X** | X's way out. app-X calls other participants only through it. Turns the user's token into a token for **one** target, bound to its own key. |
| **gateway-X** | X's way in: auth gateway in front of service-X. Does all authn/authz for X. |

At the start A and B are members. **C runs but is not a member yet**: it joins
during the tests (trust anchoring).

The story below uses A → B as the example. It holds for **every pair**.

## Story

1. alice or anna logs in at **A's IdP**. Only A knows their passwords.
2. Through app-a, they call **service-b**: app-a → **egress-a** → **gateway-b** → service-b.
   (For A's own services: app-a → **gateway-a** → service-a, on A's internal network.)
   egress-a gets a token from A's IdP that is valid **only at B**, only once,
   and only together with egress-a's private key.
3. B trusts the user **because A vouches for them** and **A is a participant**
   (the Authority says so).
4. Then, depending on the **use case** (the endpoint called), B applies one of
   two trust modes.

## Trust modes

B decides **per endpoint** which mode applies. Both run at the same time.

| Mode | Endpoint (example) | B trusts | Local record at B needed? | Who decides permissions |
|------|--------------------|----------|---------------------------|-------------------------|
| **Remote** | `/catalog` | A's token and A's claims | No | Gateway rules on A's claims (e.g. `home_participant`) |
| **Local**  | `/orders`  | A's token **and** B's own account data | Yes, linked to the user at A | B (roles B assigned locally) |

A **local** user of B (bob) can use both endpoints with a token from B's IdP.

"Local credentials" here means B manages **roles and account state** for the
user. B does **not** hold a password for users of A. (If that changes, it is a
new decision: it breaks "only A knows the password".)

## Trust rules

- B never stores passwords of A's users.
- B trusts A only because the **Authority** says A is a participant.
- If the Authority removes A, no user of A reaches service-b, in either mode.
- In local mode, B can block a single user of A (disable the local record)
  without involving A.

## No token replay

A token must not work anywhere it was not meant for, nor twice:

- A token sent to B is **aimed at B only**. B (or anyone who sees it) cannot use it at C.
- A token is **bound to the sender's key** (proof of possession). A stolen token
  is useless without the private key.
- Every request carries a **one-time proof**. A captured request cannot be sent again.
- A token is **used once**. The sender gets a new one for every request.
- The user's own login token **stays in the home app backend**; the user only
  holds a session cookie. The token is valid only at the home egress and gateway,
  so even if it leaks it is useless at other participants.

## Trust anchoring (adding a participant)

When a new participant C joins, **only the Authority** registers it. C must not
configure trust with each existing peer, and existing peers must not configure
C by hand. Every participant gets trust in the others from the Authority
(the trust anchor), through a generic mechanism that is the same for all.

## Tests (each PoC must automate these)

"Home → target" means: a user of the home participant calls the target, through
the home's app backend and egress, and the target's gateway.
Pair tests (T3–T6) run for **every ordered pair**: A→B, B→A, and after C joins
A→C, B→C, C→A, C→B.

| ID  | Who | Call | Expected |
|-----|-----|------|----------|
| T1  | every user | Logs in at the home app backend | Session; the token stays in the backend, with the home issuer, valid only at the home egress and gateway |
| T2  | – | Calls each service directly, skipping its gateway | Not reachable |
| T3  | unlinked user (anna, ben, carl) | Target's `/catalog` (remote) | 200 |
| T4  | unlinked user | Target's `/orders` (local) | 403 – target does not know them |
| T5  | linked user (alice, bob, chloe) | Target's `/orders` (local) | 200, with the role the target gave them |
| T6  | linked user | What the target's service sees | User, home participant, local record, target's roles |
| T7  | each participant's own users | Own `/catalog` and `/orders` | 200 |
| T8  | – | Token from an IdP that is **not** a participant, every gateway | 401 |
| T9  | users of A | Authority disables A, then calls to B and C | 401 everywhere; B ↔ C still works |
| T10 | alice | B disables alice's local record | B `/orders` 403; B `/catalog` still 200 *; C `/orders` still 200 |
| T11 | – | Expired, tampered or wrong-key token | 401 |
| T12 | users of C | C registered **only** at the Authority | Before: 401 at A and B, and A and B cannot send to C. After: every trust-sync has set up trust by itself, and all C pairs pass T3–T6 |
| T13 | attacker | Token aimed at B, sent to C | 401 (and it works at B) |
| T14 | attacker | Stolen bound token without a proof, or as a plain bearer token | 401 |
| T15 | attacker | Captured request (token + proof) sent again | First 200, replay 401 |
| T16 | attacker | Same token again, with a new valid proof | First 200, second 401 |
| T17 | attacker | Stolen bound token, proof signed with another key | 401 |
| T18 | attacker | User's own login token sent to another participant | 401 |
| T19 | outsider | Calls A's egress from the dataspace network, with a valid user token of A | Refused (403) |
| T20 | outsider | Bearer token at A's gateway from outside; call to A's app backend without a session | 401 |

\* T10 shows the difference between the modes on purpose, and that a local block
is local: other participants are not affected. If B wants a local
block to apply everywhere, the gateway must check local records in remote mode
too. Open question below.

## Out of scope (for now)

- Organisation-to-organisation (connector) identity, such as the
  Eclipse Dataspace Components (EDC) Decentralized Claims Protocol (DCP).
  We focus on **end users**.
- Usage policies and contracts on the data itself.
- Production hardening (HA, key rotation, monitoring).

## Decisions

| Date       | Decision |
|------------|----------|
| 2026-12-05 | The Authority is **not in the request path**. It publishes who is trusted; tokens go A → B. |
| 2026-12-05 | A **gateway** in front of service-b handles authentication and authorization. |
| 2026-12-05 | Test users are created by **sample data**, not by hand. |
| 2026-12-06 | B supports **both** trust modes at the same time, chosen **per use case** (endpoint). Replaces "B stays stateless". |
| 2026-12-06 | A new participant registers **only at the Authority**. Trust with peers is derived from it automatically (T12). |
| 2026-12-06 | **Symmetric setup**: A, B and C each run an IdP, trust-sync, gateway and service. Tests run for every pair. |
| 2026-12-06 | **No token replay** (see above). Replaces the dataspace-wide audience, which let a token be replayed at any participant. |
| 2026-12-06 | Each participant has a separate **egress** (way out) and **gateway** (way in). Kept apart: they face different sides and hold different secrets. |
| 2026-12-07 | Each participant has an **app backend** (Backend-for-Frontend), separate from the egress. No token in the browser. Own services through the gateway's internal path. |
| 2026-12-31 | **TLS is always on**, for every connection between two components, also inside one participant. No setting turns it off. Applies to every PoC from 2 on. PoC 1 was built before this rule and uses plain `http`. |

## Open questions

- Which claims must cross the boundary? Only identity, or also roles/attributes?
- How fast must removal (T9) take effect? *Answered for PoC 2 (2026-12-22):* seconds while the
  Authority is up; at most 10 minutes if it cannot be reached.
- In local mode, how is the local record created in real life: by B's admin
  (invite), or automatically on first visit (then it starts with no roles)?
- Should a local block (T10) also apply to remote-mode endpoints?
