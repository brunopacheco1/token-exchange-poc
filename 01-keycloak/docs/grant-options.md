# How B accepts a user of A – options in Keycloak

Checked on **2026-12-06** against the Keycloak 26.8.2 docs and code, and the
latest IETF drafts. Products and drafts move fast: re-check before relying on it.

## The common problem

alice has a token from **kc-a**. **kc-b** only issues tokens about its own users.
Something must turn "A says this is alice" into "B accepts alice". Each option
below does that step differently.

None of these options matter in **remote mode**: there `gateway-b` checks A's
token itself and kc-b is not involved. They only matter for **local mode**.

## Summary

| | Crosses A → B? | Status in Keycloak 26.8.2 | Audience per target | Fits trust anchoring | Verdict |
|---|---|---|---|---|---|
| 1. Token Exchange V1 | Yes | Deprecated preview | – | Yes | Avoid |
| 2. Token Exchange V2 | No (same realm only) | Supported | – | – | Only as part of 4 |
| **3. JWT Authorization Grant** | **Yes** | **Supported** | No (dataspace-wide) | Yes | **In use** |
| 4. Identity Chaining (2 + 3) | Yes | B side supported; A side by workaround | **Yes** | Yes, if A also syncs | Best next step |
| 5. ID-JAG | Yes | B side experimental; A side missing | Yes | Weak (`client_id` at B) | Watch, not now |

**Recommendation:** keep option 3 as the baseline. Add option 4 as a variant to
remove the replay risk, after testing that kc-a can produce the grant. Revisit
option 5 when Keycloak can issue ID-JAGs.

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
cannot cross from A to B. It is useful as **step 1 of option 4**, at A's side.
**Not used today.**

## 3. JWT Authorization Grant (RFC 7523) – used by this PoC

**What it is:** a standard OAuth grant: "here is a signed JWT from an issuer you
trust; give me an access token for its subject". Keycloak's official
replacement for option 1.

**Flow (as built):**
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
- ⚠️ The **dataspace-wide audience** means alice's token is accepted at every
  participant, not only at B (replay risk; see [keycloak.md](../../docs/keycloak.md), trade-off 1).

## 4. IETF Identity Chaining across domains (RFC 8693 at A, then RFC 7523 at B)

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

**Difference from what we have:** step 2 is new. A decides, per request, which
participant the token is for.

**Status in Keycloak:**
- Step 4 (B's side) is option 3: supported.
- Step 2 (A's side) is the open point. V2 token exchange only issues tokens for
  **clients in the same realm**. To make kc-a produce `aud` = kc-b, kc-a needs
  one client per target participant. `trust-sync` at A could create those from
  the registry. **Not verified end to end yet.**

**Fit:**
- ✅ Removes the dataspace-wide audience: a token for B cannot be replayed at C.
- ✅ Still fits trust anchoring, if `trust-sync` also runs at A and creates the
  per-target entries.
- ⚠️ One more call per request, and more moving parts at A.
- ⚠️ A's side relies on a workaround, not a dedicated Keycloak feature.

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
