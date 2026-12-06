# Concepts

## Terms

| Term | Meaning |
|------|---------|
| **Dataspace** | A group of organisations (participants) that share data under common rules. |
| **Participant** | An organisation in the dataspace. Has its own users and services. |
| **Authority** | The body that admits participants and is the root of trust. |
| **IdP** | Identity Provider. Authenticates users and issues tokens. |
| **Trust domain** | The set of systems that trust the same IdP. Each participant is one. |
| **Home IdP** | The IdP where the user is registered (A for alice). |
| **Token exchange** | Trading one token for another, for a different audience or domain. |
| **Assertion** | A signed statement about a user (here: a JWT) used to get a new token. |
| **Audience (`aud`)** | Who a token is for. A service must refuse tokens not aimed at it. |
| **Token replay** | Using a token again, or somewhere it was not meant for (e.g. B sends alice's token to C). |
| **Proof of possession** | The token is bound to a key; each request must be signed with that key. A stolen token alone is useless. |
| **JIT provisioning** | Creating a local user account automatically on first use. |

## Standards

| Standard | What it does | Status |
|----------|--------------|--------|
| [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693) – OAuth 2.0 Token Exchange | Swap a token for another (`grant_type=urn:ietf:params:oauth:grant-type:token-exchange`). | RFC |
| [RFC 7523](https://www.rfc-editor.org/rfc/rfc7523) – JWT Profile for OAuth 2.0 Authorization Grants | Use a signed JWT from another issuer to get an access token (`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`). | RFC |
| [OAuth Identity and Authorization Chaining Across Domains](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-chaining/) | Combines 8693 + 7523: get a JWT grant in domain A, redeem it in domain B. **This is exactly our case.** | IETF draft (sent to IESG as of late 2026) |
| [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449) – DPoP | Binds a token to the client's key (`cnf.jkt`); each request carries a one-time signed proof. Stops stolen-token and captured-request replay. | RFC |
| [OpenID Federation 1.0](https://openid.net/specs/openid-federation-1_0.html) | A trust anchor signs statements about which entities are trusted. Fits the "Authority" role. | OpenID spec |
| OpenID4VC (OID4VCI / OID4VP) | Issue and present Verifiable Credentials from a user wallet. | OpenID specs |

## Trust models

```
 Hub (broker)                        Mesh (direct)                    Trust list / federation
 ------------                        -------------                    -----------------------
      A ──▶ Authority ──▶ B          A ◀─────────▶ B                  Authority publishes "A, B are in"
                                     A ◀──▶ C ◀──▶ B                  B checks the list, then trusts A directly
 N trust links, Authority            N×(N-1) links, no central        N links to the anchor, no central
 sees every request                  point, hard to manage            runtime hop
```

- **Hub**: simple to manage, but the Authority is a runtime dependency and sees all traffic.
- **Mesh**: no central runtime, but every participant must configure every other one.
- **Trust list / federation**: the Authority only says *who* is trusted; tokens
  flow directly A → B. Closest to "decentralised", but needs tooling to keep
  the list in sync (or a standard like OpenID Federation).
