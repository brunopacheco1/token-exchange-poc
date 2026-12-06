# How B accepts a user of A – options in Keycloak

Checked on **2026-12-06** against the Keycloak 26.8.2 docs and code, and the
latest IETF drafts. Products and drafts move fast: re-check before relying on it.

## The common problem

alice has a token from **kc-a**. **kc-b** only issues tokens about its own users.
Something must turn "A says this is alice" into "B accepts alice". Each option
below does that step differently.

At B, these options matter only for **local mode**: in remote mode `gateway-b`
checks the token itself. At A, option 4 is used for **both** modes: it is what
makes the token valid at B only.

## Summary

| | Crosses A → B? | Status in Keycloak 26.8.2 | Audience per target | Fits trust anchoring | Verdict |
|---|---|---|---|---|---|
| 1. Token Exchange V1 | Yes | Deprecated preview | – | Yes | Avoid |
| 2. Token Exchange V2 | No (same realm only) | Supported | – | – | Only as part of 4 |
| 3. JWT Authorization Grant alone | Yes | Supported | No (dataspace-wide) | Yes | Replaced by 4 (replay risk) |
| **4. Identity Chaining (2 + 3)** + DPoP | **Yes** | **Supported** (A side via one target client per participant) | **Yes** | **Yes** (`trust-sync` at A creates the targets) | **In use** |
| 5. ID-JAG | Yes | B side experimental; A side missing | Yes | Weak (`client_id` at B) | Watch, not now |

**Decision:** option 4, with DPoP and one-time tokens (no token replay; see
[keycloak.md](../../docs/keycloak.md), D11). Option 3 alone was the first build;
its dataspace-wide audience let a token be replayed at any participant.
Revisit option 5 when Keycloak can issue ID-JAGs.

---

## 1. Legacy Token Exchange V1 ("external → internal")

**What it is:** Keycloak's own, older version of RFC 8693 token exchange. kc-b
accepts a token issued by another identity provider and returns its own token.

**Flow:**
1. gateway-b sends A's token to kc-b with `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`
   and `subject_issuer=a`.
2. kc-b validates it against identity provider `a` and returns a kc-b token.

**Status in 26.8.2:** deprecated preview, off by default. Needs
`--features=token-exchange` and Fine-grained admin permissions **v1**. Keycloak
says it will be removed and replaced by option 3.

**Fit:** works technically, but builds on something being removed. **Rejected.**

## 2. Standard Token Exchange V2 (RFC 8693)

**What it is:** Keycloak's supported, standard token exchange. A client trades a
token for another one, for example with another audience or fewer scopes.

**Flow (inside one realm only):**
1. Client X sends its token with `grant_type=...:token-exchange` and `audience=client-Y`.
2. Keycloak returns a token for client Y, in the **same realm**.

**Status in 26.8.2:** fully supported, on by default.

**Fit:** it **cannot accept a token from another Keycloak**, so on its own it
cannot cross from A to B. It is **step 1 of option 4**, at A's side: **in use**.

## 3. JWT Authorization Grant (RFC 7523) – step 2 of option 4

**What it is:** a standard OAuth grant: "here is a signed JWT from an issuer you
trust; give me an access token for its subject". Keycloak's official
replacement for option 1.

**Flow (first build, alone):**
1. alice logs in at kc-a and gets `T_A` (audience `urn:dataspace:poc`).
2. gateway-b sends `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`,
   `assertion=T_A` to kc-b, authenticated as the confidential client `gateway-b`.
3. kc-b checks:
   - the issuer matches identity provider `a`;
   - the signature, with kc-a's public keys;
   - expiry, and the audience (through the client's custom audience mapping);
   - that a **local user is linked** to alice's id at A.
4. kc-b returns `T_B` with B's roles. No refresh token.

**Status in 26.8.2:** preview in 26.5, **fully supported since 26.6**, no feature flag.

**Fit:**
- ✅ Supported and standard.
- ✅ Works with trust anchoring: `trust-sync` creates the identity providers from the registry.
- ⚠️ Needs a pre-linked local user. Fine for local mode: that is its purpose.
- ❌ Alone, it needs one audience that every participant accepts (the
  **dataspace-wide audience**). Then alice's token is accepted at every
  participant, not only at B: **replay risk**. That is why option 4 replaced it.

## 4. IETF Identity Chaining across domains (RFC 8693 at A, then RFC 7523 at B) – used by this PoC

**What it is:** an IETF draft
([draft-ietf-oauth-identity-chaining](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-chaining/),
version 17, approved, waiting for publication as a standard). It combines
options 2 and 3 across organisations: the home domain issues a **short-lived
grant aimed at exactly one target**.

**Flow:**
1. alice logs in at kc-a and gets `T_A` (a normal token).
2. The client sends a **token exchange to kc-a**: `subject_token=T_A`,
   `audience` or `resource` = kc-b.
3. kc-a returns a **JWT authorization grant** with `aud` = kc-b only, valid for
   about 60 seconds.
4. That grant goes to **kc-b** with `grant_type=...:jwt-bearer` (option 3).
5. kc-b returns `T_B`.

**As built:** step 2 is done by **egress-a** (a confidential client; Keycloak
refuses token exchange from public clients). Two additions:
- **DPoP** (RFC 9449): egress-a sends a DPoP proof with the exchange, so the
  grant is bound to egress-a's key. A stolen grant is useless.
- **One-time use**: every grant is used once (gateway-b remembers its `jti`;
  kc-b has assertion reuse off). egress-a gets a new grant per request.
- The grant expires with alice's token at the latest (Keycloak caps it), not 60 s.

**Status in Keycloak 26.8.2 (tested):**
- Step 4 (B's side) is option 3: supported. kc-b's default audience check
  (its own issuer) accepts the grant; no setting needed at B.
- Step 2 (A's side): V2 token exchange only aims tokens at **clients in the same
  realm**. So kc-a has one client per target participant, whose client id is the
  target's issuer URL. `trust-sync-a` creates them from the registry, plus an
  audience mapper per target on `egress-a`. The result has **only** that audience.
- kc-b does **not** check the DPoP binding of the assertion (it accepted it
  without a proof). gateway-b checks the proof before calling kc-b.

**Fit:**
- ✅ Removes the dataspace-wide audience: a token for B cannot be replayed at C (T13).
- ✅ Fits trust anchoring: `trust-sync` creates the per-target entries.
- ⚠️ One more call per request, and more moving parts at A (an egress).
- ⚠️ A's side relies on a workaround (target clients), not a dedicated Keycloak feature.

## 5. ID-JAG – Identity Assertion JWT Authorization Grant

**What it is:** a newer IETF draft
([draft-ietf-oauth-identity-assertion-authz-grant](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/),
version 06, October 2026). A specialised identity-chaining profile for
"Cross-App Access": an app uses the user's enterprise login to get access to
*another* app, without a new login.

**Flow:**
1. alice logs in at A's IdP. The client gets an ID token.
2. The client sends a token exchange to A's IdP with
   `requested_token_type=urn:ietf:params:oauth:token-type:id-jag` and
   `audience` = B's issuer (exactly one).
3. A's IdP returns an **ID-JAG**: a JWT with header `typ: oauth-id-jag+jwt` and
   claims `iss`, `sub`, `aud` (B), **`client_id` (the client's id at B)**,
   `jti`, `exp`, `iat`, and optional `scope` and `resource`.
4. The client sends it to B with `grant_type=...:jwt-bearer`.
5. B returns an access token.

**Status in Keycloak 26.8.2:**
- **Receiving side (B): experimental**, `--features=identity-assertion-jwt`.
  Keycloak says not to use it in production. Its guide follows draft **01**;
  the current draft is **06**, so details may differ. The code is present
  (header type `oauth-id-jag+jwt`, a dedicated validator).
- **Issuing side (A): not implemented.** kc-a cannot produce an ID-JAG.
- The local user must still be linked, as in option 3.

**Fit:**
- ❌ A cannot issue ID-JAGs with Keycloak: needs another IdP or custom code at A.
- ❌ Experimental and still changing.
- ⚠️ Designed for the **client app calling B's authorization server directly**.
  The `client_id` claim means app-a must be registered at B: per-peer
  configuration, against the trust-anchoring requirement unless that is
  automated too. In our design the caller is B's own gateway, a different shape.
- ✅ Good long-term direction for enterprise app-to-app access. Revisit when
  Keycloak implements the issuing side.

## Sources

- [Keycloak – Configuring and using token exchange](https://www.keycloak.org/securing-apps/token-exchange)
- [Keycloak – JWT Authorization Grant](https://www.keycloak.org/securing-apps/jwt-authorization-grant)
- [Keycloak – Identity Assertion JWT Authorization Grant](https://www.keycloak.org/securing-apps/identity-assertion-jwt-authorization-grant)
- [IETF – OAuth Identity and Authorization Chaining Across Domains](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-chaining/)
- [IETF – Identity Assertion JWT Authorization Grant](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/)
