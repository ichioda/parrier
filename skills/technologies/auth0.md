---
name: auth0
description: Assessing an Auth0 tenant: misconfigured Rules/Actions, scope escalation, MFA bypass, and token confusion between applications
triggers: "auth0, auth0.com"
---

# Auth0

A misconfigured tenant yields account takeover, reads across tenants, and
privilege escalation. Four things drive it: Rules and Actions, sloppy application
settings, an API that never checks what it was given, and consuming apps that
trust any token arriving at them. Test both halves, the tenant configuration and
the downstream validation of what Auth0 issued.

## Attack Surfaces

**Auth0 building blocks**
- Applications: SPA, Regular Web, Native, Machine-to-Machine (M2M)
- APIs (Resource Servers): identifiers, scopes, RBAC, permissions
- Connections: database, social, enterprise (SAML/OIDC)
- Rules (legacy) and Actions (post-login, pre-user-registration, credentials exchange)
- Organizations (multi-tenant B2B), roles, permissions
- Universal Login, custom domains, custom database scripts

**Kinds of token**
- ID Token (OIDC), Access Token (JWT or opaque), Refresh Token
- Management API tokens, client credentials tokens (M2M)
- PAR, PKCE flows for public clients

**Administration**
- Auth0 Management API (`/api/v2/`)
- Tenant settings, attack protection, MFA policies, anomaly detection
- Logs streaming, hooks, custom prompts

## Reconnaissance

**Finding the tenant**
```
# From app config, JS bundles, mobile apps
domain: tenant.us.auth0.com / tenant.eu.auth0.com / login.customdomain.com
client_id, audience, scope values in authorize URLs
```

**OIDC Discovery**
```
GET https://TENANT.auth0.com/.well-known/openid-configuration
GET https://TENANT.auth0.com/.well-known/jwks.json
```

**Authenticated Userinfo** (a bearer access token is required; unauthenticated requests come back 401)
```
GET https://TENANT.auth0.com/userinfo
Authorization: Bearer <access_token>
```

**Fingerprinting the app**
- Login redirects go to `https://TENANT.auth0.com/authorize?client_id=...`
- `auth0-js`, `@auth0/auth0-spa-js`, or `auth0-react` present in frontend bundles
- An `audience` parameter next to token requests sent to the API

**Management API spill**
- M2M credentials out in the open, holding `read:users`, `update:users`, `create:users` scopes
- The browser itself calling the Management API, which points at a CORS misconfiguration

## The Vulnerabilities That Matter

### Application settings

Callback and origin handling breaks first. Watch for Allowed Callback URLs left
wildcarded or wide (`https://app.com/*`, `http://localhost:*`), and for Allowed
Logout URLs, Web Origins, and CORS origins configured just as loosely. In native
apps, custom scheme hijacking (`com.app://callback`) opens the redirect to another
application on the device.

Token settings break next. An ID Token used as the API access token means audience
and scope confusion. Refresh-token rotation disabled with a very long TTL extends
the blast radius of a theft. Algorithm downgrade becomes possible wherever RS256
is not enforced downstream.

### What the API (resource server) must enforce

Scope and RBAC go unenforced in predictable ways. The API accepts any well-formed
access token without consulting the `scope` or `permissions` claim. RBAC is
enabled in Auth0, but the API neither calls `/userinfo` nor reads the `permissions`
array. A wrong `audience` slips through, so the API for App B accepts a token
minted for App A.

**Test:**
```
# Token for audience A used against API B
Authorization: Bearer <token_with_audience_A>
```

### Rules and Actions Abuse

Post-login Rules and Actions are a claim-injection surface. A Rule may stamp
claims straight out of user metadata it never validated:
  ```javascript
  user.app_metadata.role = 'admin'  // if user can set app_metadata via signup/API
  ```
Actions that let code touch `context.authorization` belong in the same category.
So does rule source carrying secrets, which any tenant admin can read and a
Management API leak can expose.

Signup and registration Actions deserve separate attention. A
`pre-user-registration` Action that admits disposable email addresses, or permits
role self-assignment, hands the attacker control at creation time. Linking a
social account on an unverified email is a direct route to account takeover.

### Organizations (B2B, multi-tenant)

The API never validates `org_id`, so a user in Org A reads Org B's data. Invite
flows accept attacker-controlled email domains. Membership goes unchecked after a
role change.

### Getting past MFA

MFA is skipped outright on the Management API, and on high-risk applications. A
remember-browser cookie lets a sensitive action proceed without step-up. The
challenge runs only on Universal Login, while the API happily accepts
password-grant tokens that never faced MFA. Recovery codes and enrollment
endpoints are left open to brute force.

### Routes to account takeover

Reset links stay valid after use, and reset tokens can be predicted. Sensitive
actions are permitted before the email is verified. A password change is allowed
without re-auth or MFA. An attacker's social IdP gets linked onto a victim's
account on the same unverified email.

### The Management API

An M2M application holds scopes it has no business holding: `delete:users`,
`update:users_app_metadata`. Management API tokens are embedded in frontend
JavaScript or inside a mobile app. `/api/v2/users` enumeration runs with no rate
limiting.

### Custom database scripts

A custom login script whose username lookup carries SQL injection is the common
failure. `get_user` returns fields far beyond what the profile needs. Scripts
arrive with credentials baked in, or with hashing too weak to matter.

## Further techniques

**Token confusion across applications**
- One `client_secret` shared between dev and prod
- Several APIs sharing a signing key without checking `aud`

**Resource Owner Password Grant, where enabled**
- The legacy grant still on, so username and password go directly to the token endpoint and bypass Universal Login MFA

**Impersonation and delegation**
- `act_as` or delegation configured wrongly (older tenants still carry these legacy features)

## How to test

1. **Config from the app**: pull domain, client_id, audience, and scopes out of the client
2. **Callback and origin matrix**: throw fuzz at Allowed Callback URLs and Web Origins
3. **Token validation**: swap audiences, drop scopes, replay expired tokens, sign with the wrong key
4. **Org boundary**: give two org users the same request set and watch each reach for the other's resources
5. **MFA coverage**: find sensitive actions that skip step-up, and API routes that never faced MFA
6. **Management API**: hunt leaked M2M creds first, then test where the scopes stop
7. **Claims through Rules/Actions**: trace any injection back to `user_metadata` / `app_metadata`

## Proving it

1. Land account takeover or cross-org access through token, callback, or metadata abuse
2. Show the API accepting a token that lacks the required scope, permission, or audience
3. Walk an MFA bypass on a protected application flow
4. Name the Auth0 object at the root of it (Rule, Application config, API RBAC)
5. Present the authorize → callback → API request chain with evidence attached

## Things that look like findings but aren't

- Every fuzz attempt against callback URL validation comes back rejected
- `aud`, `iss`, and `scope`/`permissions` get checked on each request the API serves
- An Action enforces MFA at every login for the sensitive applications
- Writing `app_metadata` requires an admin, and goes through the Management API, not signup
- `org_id` is bound into the token by Organizations, and the API honours the value

## Impact

- Takeover of accounts across every application the tenant serves
- Data from one tenant visible inside another, in B2B deployments
- Privilege escalation driven by claim or metadata injection in a Rule
- Directory-scale user enumeration and modification by way of the Management API

## Field notes

1. Save the entire authorize URL: it names the APIs worth attacking through `audience` and `scope`
2. Decode the JWT and pull `permissions`, `scope`, `org_id`, `https://.../roles`
3. Do not skip dev and stage tenants, where callback rules tend to be looser
4. Pull in `oauth` and `authentication_jwt` to cover the flow and token layers
5. Chase M2M creds sitting in CI logs: GitHub, buckets, and artifacts are where they surface

## Bottom line

Two things carry Auth0 security. One is tenant configuration: callbacks, MFA,
Rules. The other is what each downstream API checks before trusting a token,
meaning `aud`, `scope`, `permissions`, and `org_id`. Configure Universal Login
flawlessly and the deployment still fails the moment an API takes a token without
enforcing the authorization model behind it.
