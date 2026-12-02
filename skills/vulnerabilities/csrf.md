---
name: csrf
description: Cross-origin request forgery testing — token bypasses, SameSite behaviour, CORS gaps, and abuse of state-changing requests
triggers: "cross-site request forgery, xsrf, csrf"
---

# CSRF

Ambient authority is what makes cross-site forgery work: cookies or HTTP authentication ride along on a request another origin caused. CORS does not prevent it, so never count that header set as the defence. Each state change needs two things: a token the attacker cannot replay, and a strict check on who is calling.

## Attack Surface

Session state comes in two basic forms. Cookie-based web sessions and HTTP auth both carry ambient credentials; JSON/REST endpoints, GraphQL over GET or persisted queries, and upload handlers all expose state changes worth forging.

Authentication flows are prime targets: sign-in and sign-out, changing email or password, turning MFA on or off.

OAuth and OIDC add their own surface: authorize, token, logout, and connect or disconnect endpoints.

## High-Value Targets

Edits to profile or credentials (email, password, phone number) let an attacker take over an account. Money movement and payments, plan or subscription changes, carry direct loss. API keys, secrets, PAT rotation, and SSH keys create durable access. Toggling 2FA/TOTP, backup codes, and device trust decisions weaken authentication. OAuth connect and disconnect, logout, and account deletion change who controls the account. Staff and admin operations, impersonation paths, file upload or delete, and access-control changes round out the list.

## Reconnaissance

### Session and Cookies

Read every cookie attribute: HttpOnly, Secure, SameSite (Strict, Lax, None). Lax still sends cookies on a top-level cross-site GET; None requires Secure alongside it. Then decide how the app authenticates. Authorization headers or bearer tokens are normally forgery-resistant; cookies are not.

### Token and Header Checks

Look for anti-CSRF tokens in hidden inputs, meta tags, and custom headers. Remove them, replay one across requests, replay across sessions, and move it to another method or path. Verify that the server actually reads Origin, Referer, or both on each state change, and feed it null, missing, and foreign-origin values.

### Method and Content-Types

Determine whether GET, HEAD, or OPTIONS can mutate state. Choose simple content types so no preflight fires: `application/x-www-form-urlencoded`, `multipart/form-data`, `text/plain`. Then look for server parsers that turn `text/plain` or form bodies into JSON on their own.

### CORS Profile

Note `Access-Control-Allow-Origin` and whether `-Credentials` accompanies it. A permissive CORS policy is no CSRF defence, and it can turn forgery into data theft. Compare CORS endpoint by endpoint; preflight and simple requests do not always agree. **Origin-check bypass patterns** (usable against any `Origin` allowlist logic):

- **Unanchored regex**: `^https?://target[.]example` also accepts `https://target.example.evil.com`; a bare `target.example` pattern matches any evil.com subdomain that merely contains the string
- **Unescaped dot**: the regex `target.example.com` also matches `targetXexample.com`; register or host such a domain
- **Prefix-only match**: admitting any origin that *starts with* `https://target.example` also lets in `https://target.example.attacker.com`
- **Suffix match**: an ends-with rule admits `https://evil-target.example`, and some parsers let `https://target.example` be spoofed through `evil.com#?.target.example`
- **Subdomain takeovers**: an allowed subdomain left dangling (`app.target.example` CNAMEd at an unclaimed service) places attacker infrastructure inside the allowlist; pair with `subdomain_takeover`
- **Preflight gating**: checks that run only on `OPTIONS`. Send the real cross-origin request with no preflight (simple request, `text/plain` POST) and read what comes back

Confirm the pattern in a browser (`agent-browser`) with a credentialed cross-origin read. The finding is that exfiltration works, not that a header looks odd. Pair with `browser_security`.

## Key Vulnerabilities

### Navigation CSRF

A self-submitting form aimed at the target origin works whenever cookies travel and neither a token nor an origin check blocks it. If the server lets GET mutate, or hangs actions off GET callbacks, one top-level GET navigation performs the change.

### Simple Content-Type CSRF

`application/x-www-form-urlencoded` and `multipart/form-data` POSTs pass without a preflight. A `text/plain` body can satisfy validators while the server still parses it as parameters.

### JSON CSRF

When JSON is parsed from `text/plain` or form-encoded bodies, structure the parameters so they reassemble into JSON. Some frameworks read JSON keys out of form fields (for example `data[foo]=bar`) or accept duplicated keys.

### Login/Logout CSRF

Log the victim out so cached CSRF tokens are cleared, then chain login CSRF to bind the victim's browser to an attacker account. Plain login CSRF submits attacker credentials into the victim's browser, so everything afterwards executes as the attacker.

### OAuth/OIDC Flows

Abuse authorize and logout endpoints reachable by GET or a plain form POST with no origin verification. Exploit cookies that are relaxed on top-level navigation. Open redirects or weak `redirect_uri` validation chain into authorizations the user never granted.

### File and Action Endpoints

Upload and delete handlers frequently omit token checks; forge a multipart request and replace stored content. Admin actions exposed as plain POST links are usually forgeable.

### GraphQL CSRF

When queries or mutations ride GET or persisted queries, deliver an encoded payload through a top-level navigation. Batch operations can hide a mutation inside a request that looks benign.

### WebSocket CSRF

Cookies go with the WebSocket handshake without any prompt. Require Origin checks on the server; absent them, a cross-site page opens an authenticated socket and issues actions.

## Bypass Techniques

### SameSite Nuance

Lax-by-default cookies travel on top-level cross-site GET but not POST. Aim at state changes reachable by GET, including GET confirmation steps. Older or nonstandard clients may ignore SameSite; confirm behavior across browsers and devices.

### Origin/Referer Obfuscation

Sandboxed frames and iframes can emit a null Origin, which some frameworks accept by mistake. Referer changes when you arrive through `about:blank` or `data:` URLs. Require the server to demand an explicit Origin or Referer match.

### Method Override

A backend that honors `_method` or `X-HTTP-Method-Override` runs destructive verbs sent as a simple POST.

### Token Weaknesses

Tokens missing or empty are accepted; tokens tied to no session, user, or path; tokens that never expire; tokens placed in GET. Double-submit cookies without Secure/HttpOnly, or built from predictable material, fall over too.

### Content-Type Switching

Shift between form, multipart, and `text/plain` to hit different code paths. Duplicate keys and array-shaped values confuse parsers.

### Header Manipulation

Remove the Referer with a meta refresh, or by navigating out of `about:blank`. Test whether null Origin is accepted. Use misconfigured CORS to inject custom headers the server mistakes for CSRF tokens.

## Special Contexts

### Mobile/SPA

Deep links and embedded WebViews sometimes attach cookies by themselves; build intents or links that fire actions. A pure bearer-token SPA is largely immune; hybrid apps that mix cookies and APIs still break.

### Integrations

Webhooks and back-office tooling sometimes expose state-changing GETs written for staff. Test their CSRF defences too.

## Chaining Attacks

- CSRF with IDOR: with references known, drive actions against other users' resources
- CSRF with Clickjacking: steer clicks so UI confirmations never gate the action
- CSRF with an OAuth mix-up: attach victim sessions to clients that were never intended

## Testing Methodology

1. **Inventory endpoints** - Collect every state-changing endpoint. Include the admin and staff paths that documentation rarely mentions.
2. **Note request details** - Record the method and content type for each, then ask whether a simple cross-origin request can reach it.
3. **Assess session model** - List cookies and their SameSite values, any custom headers, and the tokens in play.
4. **Check defenses** - Look for anti-CSRF tokens and for Origin/Referer enforcement; test both rather than trusting either.
5. **Attempt preflightless delivery** - Try a form POST, `text/plain`, and `multipart/form-data`.
6. **Test navigation** - Repeat with a top-level GET navigation.
7. **Cross-browser validation** - SameSite behavior and navigation context decide the outcome, so confirm per browser.

## Validation

1. Demonstrate a cross-origin page that performs a state change on visit alone.
2. Show the server accepting the request with the anti-CSRF control removed, or show that Origin/Referer are ignored.
3. Repeat in a second browser or context: top-level navigation in one, XHR/fetch in the other.
4. Capture account state before and after.
5. If a defence holds, state the precise condition that defeats it (content type, method override, null Origin).

## False Positives

- Tokens are mandatory and verified, with Origin/Referer checks applied consistently
- Cross-site requests carry no cookies (SameSite=Strict, no HTTP auth), and simple requests cannot change state
- The reachable operations are idempotent and non-sensitive

## Impact

- Account state changed (email, password, MFA), or a session taken over through login CSRF
- Financial transactions and administrative actions
- Long-lived authorization changes (role or permission flips, key rotation) and data loss

## Pro Tips

1. Try preflightless delivery first (form-encoded, multipart, text/plain), along with any top-level GET the app exposes.
2. Spend the first hour on login/logout, OAuth connect and disconnect, and account linking.
3. Verify Origin/Referer behavior yourself; do not assume framework defaults hold.
4. Compare SameSite behavior under navigation and under XHR.
5. GraphQL: send GET queries and persisted queries that carry mutations.
6. Attempt method overrides and parser differentials every time.
7. If a confirmation screen blocks the forgery, bring in clickjacking.

## Summary

CSRF disappears only when a state change requires a secret the attacker cannot obtain and the server verifies the caller. Tokens and origin checks must hold across every method, content type, and transport.
