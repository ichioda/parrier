---
name: mfa_bypass
description: Testing MFA/2FA bypass and account-takeover chains — OTP replay and brute force, verification step-skip, sensitive endpoints left without a re-challenge, weak backup and recovery flows, device-trust token forgery, response tampering, and enrollment races; all probing stays bounded and never locks a real account
triggers: "mfa, otp, one-time password, totp, 2fa"
---

# MFA Bypass and Account Takeover

Picture MFA as a state machine running password → challenge → verified session.
Every bypass you will land is a broken edge of that machine. A step gets skipped, a
code survives a second use, an endpoint forgot the challenge ever existed, a trust
token forges cleanly. Attack the machine itself. The login page is only its front
door.

Companion material: `authentication_jwt` for token mechanics, `race_conditions` for
OTP races, `password_attacks` for the credential work that runs ahead of MFA, and
`csrf` for CSRF against the MFA toggle.

Safety before coverage. Probe with **your own test accounts only**, keep OTP
brute-force attempts bounded (a handful, not 10⁶), and never fire attempts at real
users. Lockout policy will lock them, and your finding turns into an incident.

## Attack Surface: List Every Endpoint Touching MFA

Crawl the authenticated app and the login flow, then write down:

- transitions between login → verify/otp/challenge
- enrollment: attach TOTP/WebAuthn/SMS/email factors; QR provisioning
- disable/remove a factor; regenerate backup codes
- recovery: forgot-password → reset; account recovery ("lost device")
- issuance and consumption of remember-device / trust-device tokens
- resend endpoints for SMS/email OTP
- session upgrade endpoints (re-auth ahead of sensitive actions)

Every entry becomes a candidate for the patterns below. An endpoint that never
learned MFA existed (password change, email change) counts exactly as much as one
that did.

## Common Bypasses

### 1. Step-Skip (State Machine Assumption)

Supply the password, then ask for the post-MFA landing page directly: `GET /dashboard`,
`/api/session`, `/home`. The server may have handed out a live session already, or it
may accept the pre-MFA token. Variants: rewrite the flow response on the client (drop
the redirect), or call the "complete login" API without ever calling "verify".

### 2. OTP Replay

A one-time code accepted a second time. Spend a valid code, wait a few minutes, spend
it again. Two adjacent cases: a code honored for a *different* purpose (a login code
accepted on email-change confirm), and codes that outlive a fresh challenge (the old
one still valid after a resend).

### 3. Bounded OTP Brute Force

Six digits is a 10⁶ keyspace. Find out what guards it: per-code rate limit,
per-account lockout, attempt counter, CAPTCHA. A 5–10 attempt probe that neither
throttles nor locks establishes "no per-attempt limit"; put the keyspace arithmetic
in the report and skip the brute force itself. Hunt counter resets as well: does
requesting a new OTP, or starting a fresh login, clear the attempt counter? That is
the classic infinite-attempt bug.

### 4. Race on Validation

Send N parallel verifications of one code. A single request checks-and-burns while
the concurrent ones all read "unused" (pair `race_conditions`). Backup codes behave
the same way, as does "verify and mark device trusted".

### 5. Services That Skip Re-Authentication

Some endpoints ought to demand re-auth or MFA and instead accept the pre-MFA session:
password change, email change, MFA disable, API key creation, money movement, "delete
account". The gate exists at login only, so everything downstream runs on a session
that never finished the challenge.

### 6. Backup and Recovery Weakness

- Password reset hands out a full session **with no MFA re-challenge**: the reset flow becomes the bypass
- Backup codes: unlimited rate, predictable format, endless regeneration, codes that never expire
- "Lost device" recovery resets factors off an email link and nothing else
- SMS-to-email fallback: after an email change, the OTP lands in a mailbox the attacker controls

### 7. Remember-Device / Trust Token

Take apart the cookie issued after "remember this device" (pair
`authentication_jwt`). Four questions. Is the trust decision a forgeable value
(`trusted=1`, a static JWT, a bare user ID with no signature)? Does it ever expire?
Does a password change or MFA disable invalidate it? Does it cross accounts? A trust
cookie signed with a guessable secret, or signed with nothing, is a permanent bypass.

### 8. Response Manipulation

The server announces MFA state in a response the client trusts
(`{"mfa_required": true, "verified": false}`), and enforcement lives in the client.
Flip the response and walk on. Server-side session state is what has to be checked;
where it isn't, the bypass is purely client-side.

### 9. OTP Leak

Four familiar leak sites: the URL (Referer leak), the login page body or headers
(delivered before the user types it, so race the send), error messages ("code 123456
invalid" reveals the expected value), and the old email or phone after a change.

### 10. Empty and Oddly Formatted Codes

Try empty, `null`, `000000`, negatives, repeated digits, unicode digits (`１２３４５６`),
`+`-prefixed values, and a trailing space. A sloppy comparison lets one of them in:
`==` after a partial trim, `startsWith`, length checks defeated by concatenation.

### 11. Enrollment Race / No-Confirm Enrollment

Attach a new TOTP factor without confirming an existing one (parallel enroll plus
verify). Enroll a factor on an account you reached through IDOR (`idor`). Watch for a
QR secret reused across enrollments.

## Account-Takeover Chain Taxonomy

MFA bypass is one path to account takeover among many, and the rest get tested on the
same engagement. Depth for each lives in its own skill:

1. Password-reset flaws (predictable tokens, a host-header-poisoned link: `header_injection`, token reuse or no expiry, Referer leak)
2. Email/username change with no re-authentication and no confirmation from the old address
3. OAuth/SSO account-link CSRF (attacker identity linked onto the victim account: `oauth`)
4. MFA bypass (this skill)
5. Session fixation / no rotation when privilege changes (`authentication_jwt`)
6. Token forgery or manipulation (`authentication_jwt`)
7. IDOR against user/profile objects (`idor`)
8. Enforcement that lives only in the client (`browser_security`)
9. Credential stuffing or weak passwords (`password_attacks`)

## Testing Methodology

Write the state machine down first: every transition (password → challenge → verified
→ sensitive action), every endpoint, and every token or cookie issued per state.

Baseline the challenge once by completing MFA properly, then record precisely what
changes: a cookie, a flag, an `mfa_verified` claim. Starting from the pre-MFA state,
call the post-MFA endpoints directly and watch what answers.

From there, run the patterns above over every MFA-adjacent endpoint, one mutation per
request, and race the operations that burn something. Then chain it: bypass to a
sensitive endpoint to email change to password reset to persistent control.

## Validation

An access transcript with no valid OTP is the strongest evidence available: a request
and response from a post-MFA endpoint returning authenticated data, timestamped
against the moment the code was delivered. That shows the code was both unused and
unexpired.

For replay, produce both successful verifications with timestamps and the one code.
For step-skip, show the session state beforehand (no verified flag) plus the
endpoint's 200 afterwards.

Name the broken edge concretely: "attempt counter resets on resend", "trust cookie
unsigned", "password change accepts pre-MFA session".

## False Positives

Rate limiting doing its job is not a finding. Your bounded attempts were throttled or
locked on a test account, and that is the control working as intended.

A landing page that redirects to the challenge in the client while the server still
enforces it looks like a bypass and is not one: the API answers 401. Same for a
replay refused because codes rotate per challenge, and for a trust cookie that turns
out to be signed, short-lived, and account-bound.

OTP brute-force arithmetic without a demonstrated absence of rate limiting is a
hypothesis, nothing more. Establish the limiter's absence with a bounded probe.

## Impact

MFA is the control meant to blunt credential attacks, so a bypass collapses straight
into complete account takeover. Beat the password-reset plus MFA chain and you hold
persistent control through a recovery path you own. Forge the trust token and the
bypass becomes permanent and silent across devices.

## Tooling

Inside the sandbox: the proxy (capture and replay of state-machine steps), python for
parallel verification races, `agent-browser` for client-side enforcement tests, and
curl for direct endpoint probes. In the human world, Burp Turbo Intruder is the race
tool; python asyncio does the same job headless.

## Summary

Map the MFA state machine, then pull at its edges: jump the step, replay the code,
race the burn, hit the sensitive endpoint with the half-authenticated session, forge
the trust cookie, and treat the reset flow as the bypass it so often is. Bounded
probes, test accounts only, and every finding named by the edge it broke.
