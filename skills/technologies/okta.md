---
name: okta
description: Testing Okta as an identity provider — enumerating tenants and users through authentication differentials, factor discovery and push-fatigue restraint, OIDC client abuse (tampered redirect_uri, absent PKCE, replayed codes), session and authn-API weaknesses, the admin surface, and probing that respects rate limits
triggers: "okta, okta.com, oktapreview"
---

# Okta

Okta is the identity plane, so every application sitting behind it inherits its
mistakes. Four things are reachable from outside: endpoints that leak account
state, the authn state machine, OIDC client registrations, and any admin API a
stolen token opens. Two constraints govern the whole engagement. Throttling is
aggressive, so hammering through 429 responses amounts to denying login for the
org, and lockout policy lands on real employees. Bring test accounts.

Reach for `oauth` when working OIDC mechanics, `saml` where Okta acts as the IdP,
`mfa_bypass` for challenge flow work, and `password_attacks` for spray discipline.

## Identifying the Tenant

Start with the hostname. Look for `*.okta.com`, `*.okta-emea.com`,
`-admin.okta.com`, or a custom domain such as `login.target.com` that resolves
into Okta through redirects and asset loading.

Then confirm it by asset and header: Sign-in Widget files under `/oauth2/` or
`/idp/idx/`, the `okta-sign-in-widget` JS bundle, or an `x-okta-request-id`
response header.

## Where It Breaks

### Learning Which Users Exist

Run the identifier-first flow and compare what comes back. A `POST /idp/idx/identify`
call separates "no account found" from "password required", and the two answers
also differ in timing. Forgot-password and unlock flows give account
existence away as well.

Two more probes. Request `GET /api/v1/users/<login>` and watch the response shape
shift: authentication is required either way, but a missing user and an existing
user fail differently. Feed an identifier to the legacy `/api/v1/authn` and read
the returned state; `LOCKED_OUT` and `PASSWORD_EXPIRED` disclose more than the
design intended.

Send one probe per state change, and back off whenever a 429 arrives.

### Factors and MFA Behavior

With a test account in hand, or just an identifier and the password-less flows,
enumerate what each user has enrolled (push, SMS, email, WebAuthn, TOTP). Drive
the state machine and read the `factors` array, watching for `mfa_enroll` and
`mfa_challenge` states.

Push fatigue comes next. Each `verify` call fires another notification, so
measure rate limiting on the notify endpoint and keep real users out of it. On
SMS and email OTP, check resend ceilings, code lifetime, and attempt counters,
with bounded probes (see `mfa_bypass`). On factor ranking, ask whether a weaker
factor remains requestable once a strong one exists: SMS while WebAuthn is
enrolled, for example.

### OIDC Clients (With Okta as the Authorization Server)

Every client turns up twice, in the well-known metadata and as the `client_id` on
the sign-in redirect. Work them one at a time.

Exact-match enforcement on `redirect_uri` first: hunt open redirects among the
allowed URIs, schemes validated loosely, and loopback variants that allow
on-device hijack of a native app through its custom scheme. Then PKCE, absent on
public clients, a `code` replayed against a different client, and missing
`state`/`nonce`.

Grant-type confusion follows. `implicit` left on for privileged clients, or the
`password` grant (ROPC) enabled on first-party apps, hands credential stuffing a
welcome mat. Check token audience too: whether app APIs accept org-API access
tokens, or the reverse. Okta-specific behaviour worth probing includes
`prompt=none` exposing session state across applications, and device-sso flows
that stretch a session without a sound basis.

### Sessions

Track the `sid` cookie through its lifecycle: how long it survives, whether
re-authentication rotates it, and whether a password or MFA change revokes it.

`/api/v1/sessions` accepts any session token, which means sessions can be created
and extended, and new tokens minted from them. Watch for session tokens travelling
in URLs, where the Referer header leaks them. Finally, replay session and device
tokens across applications; a "Remember me" that outlives a password reset is the
case worth catching.

### Admin and API Surface

`SSWS` API tokens turn up in source, CI, and browsers. One of them against
`/api/v1/users` returns the entire org directory and permits admin operations,
which is what org compromise looks like. Prove it with a single read-only call
and never mass-dump the directory.

Where `-admin.okta.com` answers, expect console version disclosure and the
default-seeded `administrator@<domain>` account (spray with discipline). A read
token for the System Log API exposes every user's authentication pattern, useful
for recon and a disclosure finding in its own right.

### SAML and Inbound Federation

With Okta as the SAML IdP for service providers, two areas matter: signing key
handling, and assertion fields (audience/recipient). Work the SP side per `saml`.
Findings on the Okta side usually sit in app-integration configs, where groups get
mapped too broadly or `RelayState` keeps its default.

## Working Method

1. **Confirm tenant**: hostname, custom login domain, and `/.well-known/openid-configuration` (issuer, endpoints, supported grants).
2. **User enumeration**: compare the identifier-first flow and the forgot-password flow, staying bounded and rate-limit-aware.
3. **Authn state machine**: walk `identify → challenge → verify` on a test account, map enrolled factors, and note how strictly each is enforced.
4. **OIDC client audit**: for every `client_id`, check redirect URIs, PKCE, grants, and audience.
5. **Session lifecycle**: cookie and token properties, plus the points where rotation and revocation happen.
6. **Leaked-token sweep** (JS bundles, exposed configs): SSWS tokens and private key JWT material, each exercised with one read-only call.
7. **Chain it**: enumeration, a weak factor, or client abuse → an account or session → an application behind Okta.

## Proving It

1. Enumeration: a missing-account response beside an existing-account response, quoted verbatim and timestamped.
2. Factor and flow findings: state-machine transcripts (request plus state JSON) demonstrating the weak behaviour.
3. OIDC: a disallowed URI accepted as a redirect, or a token minted without PKCE on a public client, with request and response shown in full.
4. SSWS: one `GET /api/v1/users/me` (or a single object read), everything else masked, and no directory dumps.
5. Rate-limit behaviour recorded, with every 429 honored; that restraint is part of the scan.

## Not Vulnerabilities

- Identical enumeration responses, which is anti-enumeration hardening working.
- All factors enforced, pushes throttled at the notify endpoint.
- Exact-match redirect URIs, PKCE enforced server-side, `implicit` disabled.
- A 429 mid-test proves the limiter works. Nothing to report; slow down and retry.
- A locked-out test account is policy behaving as designed. Never lock anyone else.

## Impact

- Org-wide account takeover, since the identity plane carries straight into every federated application.
- The directory spilling out (users, factors, auth patterns) through enumeration and SSWS reads.
- Phishing-kit primitives: ROPC endpoints, a weaker factor you can choose, redirect schemes open to hijack.

## Tooling

`curl` and `jq`, plus the proxy, whose capture of the widget's own API calls
documents the flows, and python for JWT/OIDC work. Nothing beyond that is
essential. Utilities in the `okta-aws-cli` class are operator conveniences, and
curl with jq takes testing end to end.

## Wrapping Up

Map tenant endpoints, walk the authn state machine with a test account, audit each
OIDC client for redirect/PKCE/grant handling, and treat a leaked SSWS token as org
compromise once one read-only call proves it. Respect the limiter: the only thing
separating a finding from an outage is that discipline.
