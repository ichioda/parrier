---
name: authentication-jwt
description: JWT and OIDC security testing — token forgery, algorithm confusion, and claim manipulation
triggers: "jwt, json web token, jwks, jws, jwe"
---

# JWT, OIDC, and Authentication

Mistakes in JWT/OIDC handling end in forged tokens, confused token types,
acceptance across service boundaries, and takeover that outlives the session.
None of the three parts of a token (header, claims, opaque-looking body) deserve
trust on sight. Trust follows from validation that is strict and bound to issuer,
audience, key, and context.

## Surface

Three layers to cover: web/mobile/API authentication built on JWT (JWS/JWE) and
OIDC/OAuth2, the token kinds in play (access and ID, refresh, device/PKCE/Backchannel),
and verification inside first-party apps and microservices, gateways, and JWKS
distribution.

## Reconnaissance

### Where to look

- Discovery documents: `/.well-known/openid-configuration`, `/oauth2/.well-known/openid-configuration`
- JWKS surface: `/jwks.json`, rotation endpoints, per-tenant JWKS
- Token lifecycle: `/authorize`, `/token`, `/introspect`, `/revoke`, `/logout`, device code endpoints
- Application side: `/login`, `/callback`, `/refresh`, `/me`, `/session`, `/impersonate`

### Shapes worth noting

Know the two JSON shapes on sight, and know which format you are holding:

- Headers: `{"alg":"RS256","kid":"...","typ":"JWT","jku":"...","x5u":"...","jwk":{...}}`
- Claims: `{"iss":"...","aud":"...","azp":"...","sub":"user","scope":"...","exp":...,"nbf":...,"iat":...}`
- Formats: JWS carries a signature, JWE carries encryption. Also note the unencoded payload option (`"b64":false`) and critical headers (`"crit"`)

## Where It Breaks

### Verifying the Signature

Algorithm confusion is the first door: with no pinning, flip alg to HS256 and
sign using the RSA public key as an HMAC secret (RS256→HS256). The second door is
the "none" algorithm: set `"alg":"none"`, strip the signature, and watch whether
the library still accepts the token. A third, quieter one is ECDSA, where loose
verification settings tolerate non-canonical signatures.

### Header Abuse

Key selection becomes attacker control in four shapes. The first is **kid
manipulation**: path traversal `../../../../keys/prod.key`, SQL/command/template
injection inside the key lookup, or a lookup redirected at world-readable files.

The second is **jku/x5u aimed at your keys**. Host a JWKS/X509 chain you control;
without pinning or whitelisting, the server fetches it and trusts what it finds.

The third is a **JWK smuggled in the header**, since some libraries prefer the inline
JWK to the keys the server was configured with. The fourth is **remote key fetch as
SSRF**, bending the JWKS URL fetch toward internal hosts.

### Key Material and Caching

Caching hides three problems: a JWKS TTL long enough that obsolete keys still
validate, rotation windows you can race, and missing kid pinning so any key with a
matching kty/alg passes. Environments worsen it: one secret across dev/stage/prod,
or keys reused between tenants and services. Implementation bugs finish it:
verification "succeeds" when a kid lookup misses, by trying every key or none at all.

### Unvalidated Claims

Leave iss/aud/azp unchecked and tokens get reused across services, or accepted from
any issuer for any audience. Take scope/roles straight from the token with no
server-side re-derivation and claim edits inflate privilege wherever signature
checking is weak.

Timestamps fail the same way. Unenforced exp/nbf/iat, or clock skew tolerated so
generously that long-expired and not-yet-valid tokens both pass, is a finding. So is
unenforced typ/cty, which lets an ID token be accepted where an access token was
required (token confusion).

### Token Confusion, OIDC Mix-ups

Swapping access for ID is the cheapest test: point an ID token at an API that
verifies the signature but ignores audience/typ. OIDC adds mix-up bugs, where
redirect_uri and client confusion let a token issued to Client A be redeemed at
Client B. Check PKCE for a downgrade path (no S256 requirement, so plain or absent
code_verifier gets accepted), and state/nonce for weak or missing values that open
CSRF and a logical interception of the login. Device and Backchannel flows have
the same failure mode at a different layer: codes and tokens honored by clients or
services they were never meant for.

### Sessions and Refresh

- Refresh rotation unenforced: an old refresh token stays usable indefinitely, with no reuse detection
- Long-lived JWTs with no revocation path: access persists after logout
- Fixated sessions: new tokens bound to an attacker-controlled session identifier or cookie

### Storage and Transport

Tokens parked in localStorage/sessionStorage are open to XSS exfiltration, and the
cookie-versus-header trade-off comes down to SameSite/CSRF. Insecure CORS (wildcard
origins plus credentialed requests) exposes tokens and protected responses at the
same time. Cookie flags and TLS bring their own gaps: missing Secure/HttpOnly, and
no mTLS or DPoP/"cnf" binding, so the token replays from another device.

## Advanced Angles

### Gateways and Microservices

Audience mismatches are the norm: internal services check the signature and skip
aud, so a token minted for another service passes. Header trust is the second
path, where an edge or gateway injects X-User-Id and the backend believes it over
the claims. Async consumers complete the set: workers process messages carrying
bearer tokens and skip verification on replay.

### JWS Edge Cases

Two structures historically break library verification paths. The first is an
unencoded payload (b64=false) combined with a crit header. The second is a nested
JWT (JWT-in-JWT) with verification order errors, where the outer token is accepted
and the inner claims go unread.

## Special Environments

### Mobile

Deep-link and redirect handling bugs leak codes or tokens, and insecure WebView
bridges expose them directly. On the device, look for token storage in plaintext
files, SQLite, Keychain, or SharedPrefs, reachable through backup or adb.

### SSO Federation

Multiple IdPs/SPs with misconfigured trust, mixed metadata, or stale keys end in
foreign tokens being accepted.

## Attack Chains

- XSS → token theft → replay across services whose audience checks are weak
- SSRF → fetch a private JWKS → sign tokens that internal services accept
- Host header poisoning → poisoned OIDC redirect_uri → authorization code captured
- IDOR in session/impersonation endpoints → mint tokens for other users

## Test Process

Inventory the issuers and consumers first: identity providers, API gateways,
services, and every mobile and web client. Capture access and ID tokens across
several roles and record header, claims, and signature for each. Find the verifiers
at `/.well-known` and `/jwks.json`.

Then build a matrix of token type × audience × service and attempt every cross-use.
Mutate one group at a time: headers (alg, kid, jku/x5u/jwk), claims
(iss/aud/azp/sub/exp), signatures. The point is separating what is actually checked
from what everyone assumes.

## Proving It

What you need is acceptance outside the token's intended context: a forged or
cross-context token the server takes (wrong alg, wrong audience/issuer, or a JWKS
you signed).

That covers access-versus-ID confusion against an API, refresh token reuse that goes
undetected with no rotation and no revocation, and header abuse (kid/jku/x5u/jwk)
that puts key selection under your control.

Finish with owner versus non-owner evidence: identical requests that differ only in
token context.

## Ruled Out

Cross-context acceptance is the thing you are chasing, so rule it in or out
deliberately. No finding when audience/issuer enforcement rejects the token, when
key pinning uses a JWKS whitelist plus TLS validation, when tokens are short-lived,
rotated, and revoked at logout, or when APIs that require access tokens refuse ID
tokens.

## Consequences

The account goes with the token, and the session outlives logout. Claim
manipulation or cross-service acceptance turns into privilege escalation, and the
data that follows leaks across tenants or across applications. Where you control keys
or endpoints, you mint tokens yourself.

## Practical Tips

1. Pin verification to issuer and audience, then log the claim sets each service sees and diff them
2. Treat RS256→HS256 and "none" as early tests; once algorithm pinning is confirmed, move to header key control (kid/jku/x5u/jwk)
3. Replay against every service, since plenty of backends check the signature alone and skip audience/typ
4. Spend time on JWKS caching and rotation races: retired keys, missing-kid fallbacks
5. Run OIDC flows with PKCE/state/nonce variants and mixed clients while hunting mix-up
6. With no DPoP/mTLS in place, replay tokens from other devices
7. Give refresh its own treatment: rotation, reuse detection, audience scoping
8. Walk every acceptance path (gateway, service, worker, WebSocket, gRPC)
9. Keep PoCs minimal, so cross-context acceptance and durable access are unmistakable
10. Assume verification differs per stack (mobile vs web vs gateway) and test each one separately

## Tools

- `jwt_tool -t <url> -rh "Authorization: Bearer <token>" -M at` drives the
  whole attack matrix (alg=none, RS→HS confusion, kid injection, claim
  edits) and tells you which mutations still pass.
- `jwt_tool <token> -C -d <wordlist>` attacks HMAC secrets by brute force
  whenever the signature uses the HS family.
- Once an acceptance path turns up (kid/jku/x5u/jwk), use `jwt_tool` to mint a
  token under a key you control, then replay it via `proxy_repeat_request` or `http_request`.

## Takeaway

On every acceptance path, verification has to bind the token to the right
issuer, audience, key, and client context. Miss any one binding and forgery or
confusion follows.
