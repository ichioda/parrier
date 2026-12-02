---
name: oauth
description: OAuth 2.0 and OIDC flow security testing covering redirect manipulation, token leakage, PKCE downgrade, and client-side misconfiguration
triggers: "oauth, authorization code, openid connect, oidc, client_secret"
---

# OAuth 2.0 / OIDC

OAuth and OIDC flaws produce account takeover, stolen tokens, and tokens honoured by the wrong client, and they do it routinely. Treat every redirect, client identifier, and token exchange as an authorization boundary. None of them is a convenience layer.

## Attack Surface

**Flows**
- Authorization code, with PKCE and without
- Implicit (legacy), hybrid, client credentials, device authorization
- Refresh token rotation, introspection, revocation

**Endpoints**
- `/authorize`, `/token`, `/userinfo`, `/introspect`, `/revoke`, `/logout`
- `/.well-known/openid-configuration`, `/jwks.json`
- Dynamic client registration, where it is enabled

**Token Types**
- Authorization codes, access tokens, refresh tokens, ID tokens
- Opaque tokens against JWTs; reference tokens against self-contained JWTs

**Client Types**
- Public clients (SPAs, mobile) against confidential ones (server-side)
- Several redirect URIs, wildcard and pattern matching, custom URI schemes

## Reconnaissance

**Discovery**
```
GET /.well-known/openid-configuration
GET /oauth2/.well-known/openid-configuration
GET /.well-known/oauth-authorization-server
```

From the document, take `authorization_endpoint`, `token_endpoint`, `registration_endpoint`, the supported `response_types`, `code_challenge_methods_supported`, and `grant_types_supported`.

**Client Enumeration**
- Search JS bundles, mobile APK/IPA configs, and GitHub repos for `client_id`, redirect URIs, and scopes
- Error messages hint at client validation ("invalid redirect_uri", "unregistered client")

## Key Vulnerabilities

### Redirect URI Manipulation

**Open Redirect Chains**
- Register, or guess, a loose redirect pattern: `https://app.com/callback`, prefix-only matching, subdomain wildcards
- Then try appended paths, fragments, query injection, `@` tricks, encoded slashes, and backslash variants

```
https://app.com/callback.evil.com
https://app.com/callback%2f..%2f@evil.com
https://app.com/callback?next=https://evil.com
com.app://callback  (mobile custom scheme)
```

**Redirect URI Validation Bypasses**
- Trailing slash, case, port, and a scheme downgrade (`http` against `https`)
- Path-normalization differences between the validator at the IdP and the app that consumes the redirect
- `redirect_uri` parameter pollution, where either the first copy or the last one wins
- Wildcard subdomain acceptance: `*.app.com` means registering `attacker.app.com`, or finding a dangling subdomain

### Authorization Code Issues

**Code Leakage**
- Codes sitting in URL fragments, Referer headers, browser history, server logs, analytics
- Code replay before expiry, where one-time use goes unenforced
- Code delivered to a redirect_uri it was never bound to

**Code Injection / Mix-Up**
- The attacker starts the flow, the victim logs in, and the code lands on the attacker's redirect
- Mix-up: swap `client_id` between the authorize step and the token step
- `redirect_uri` never bound at the token endpoint

### State and Nonce

- `state` missing, guessable, or reusable, which gives CSRF on OAuth login (session fixation, account linking)
- `nonce` missing in OIDC, which allows ID token injection or replay
- `state` never bound to the client session or to the PKCE verifier

### PKCE Bypass

- `code_challenge_method` downgraded: `plain` accepted where `S256` is required
- Public clients with no PKCE requirement at all
- `code_verifier` unvalidated, or compared weakly and case-insensitively
- A code issued with no challenge, where the token endpoint then takes any verifier

### Client Authentication

**Public Client Abuse**
- Token endpoint accepting requests with no `client_secret` for confidential clients
- `client_id` alone treated as authentication at the token or introspection endpoint
- Dynamic registration that lets an attacker choose the redirect URIs

**Secret Leakage**
- Secrets committed to mobile apps, SPAs, or public repos
- `client_secret` accepted in the query string, or written into access logs

### Scope and Token Issues

- Scope escalation: ask for `admin`, `offline_access`, or `openid profile email` beyond what the app needs, and the server grants everything requested
- Refresh tokens that never rotate, with reuse undetected, so access outlives revocation
- An access token accepted across services with no audience or resource binding
- Token introspection answering `active:true` with no proper auth on the introspection endpoint

### OpenID Connect Specific

- ID token accepted as an access token at resource servers (token confusion)
- `acr`, `amr`, `auth_time` unvalidated for step-up requirements
- Userinfo returning PII whatever scope the access token carries
- `sub` collisions across issuers when `iss` goes unvalidated

## Advanced Techniques

**Referer Leakage**
- Load the authorized redirect as a subresource on an attacker page, then harvest `code` out of the Referer where policy permits

**Device Flow Abuse**
- Poll the `device_code` endpoint with guessed codes; only slow rate limits stand in the way
- Talk a user into approving a device login the attacker started

**Account Linking**
- OAuth login binding the attacker's IdP identity to a victim's local account without re-auth
- Email collision, where one address arrives from two different IdP providers

## Testing Methodology

1. **Map flows**: enumerate grant types, clients, and the redirect URIs actually in use
2. **Redirect matrix**: per client, fuzz redirect_uri validation with encoding and parser tricks
3. **CSRF**: start OAuth with no `state`, then swap sessions partway through the flow
4. **PKCE**: replay codes with a wrong or absent verifier; downgrade the challenge method
5. **Token exchange**: swap codes and tokens across clients; check whether audiences are accepted cross-wise
6. **Mobile and deep links**: custom schemes, intent filters, universal-link hijacking

## Validation

1. Show a stolen authorization code or token obtained through redirect manipulation or a Referer leak
2. Demonstrate account takeover, or access to victim resources, using the attacker's OAuth session
3. Prove CSRF: the victim finishes login inside a session linked to the attacker, with the consent UI absent where it should have intervened
4. Document the exact validation gap: redirect binding, PKCE, state, audience
5. Supply the full authorize, callback, and token request chain with before/after evidence

## False Positives

- Redirect URI rejected the same way across every bypass attempt
- Public client properly demanding PKCE S256 with strict verifier validation
- `state` and `nonce` enforced and bound, with the CSRF test failing exactly as it should
- Token audience and issuer correctly validated at the resource server
- Custom scheme redirects requiring proof of app ownership through verified Android or iOS app links

## Impact

- Full account takeover from stolen authorization codes or tokens
- Persistent access through refresh token theft
- Cross-tenant or cross-client data access through token confusion
- PII exposure from userinfo or leaked ID token claims

## Pro Tips

1. Capture the whole redirect chain, intermediate 302 locations included
2. Compare parameter binding between the authorize step and the token step (`redirect_uri`, `client_id`, PKCE)
3. Exercise both web and mobile clients; their validation rules tend to differ
4. Check logout and revocation; tokens often stay valid after "logout"
5. Chain with an open redirect or XSS on the legitimate redirect_uri to exfiltrate codes

## Tooling

**jwt_tool** sits in the sandbox at `/home/pentester/tools/jwt_tool`, next to `curl`. Between them they cover the token side of OAuth and OIDC.

- **jwt_tool** (ticarpi) inspects and tampers with ID tokens and JWT access tokens: `alg:none`, `HS256`/`RS256` key confusion, `kid` injection, claim editing (`sub`, `aud`, `iss`, `exp`):
  ```
  python3 /home/pentester/tools/jwt_tool/jwt_tool.py <ID_TOKEN>                    # decode/inspect
  python3 /home/pentester/tools/jwt_tool/jwt_tool.py <ID_TOKEN> -X a               # alg:none
  python3 /home/pentester/tools/jwt_tool/jwt_tool.py <ID_TOKEN> -X k -pk pub.pem   # RS256->HS256 confusion
  ```
- **curl** drives the authorize, callback, and token chain by hand, so you own every parameter (`redirect_uri`, `client_id`, `state`, PKCE `code_challenge` and `code_verifier`) and can exercise the binding and downgrade cases above.

For visualising flows, people often reach for Burp's **EsPReSSO** (RUB-NDS) SSO extension. It is GUI-only, so inside the sandbox prefer manual `curl` with `jwt_tool`.

## Summary

OAuth security rests on strict redirect URI binding, unguessable state and nonce, PKCE for public clients, and consistent token audience validation. A gap anywhere in the authorize-to-token chain is a possible account takeover.
