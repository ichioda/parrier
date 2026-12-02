---
name: open-redirect
description: Testing open redirect for phishing pivots, OAuth token theft, and allowlist bypass
---

# Open Redirect

An open redirect is worth more than a phishing page. It hands over OAuth/OIDC code
and token theft, and it breaks allowlists inside any server-side fetcher that
follows redirects. Treat every redirect target as untrusted input: canonicalize
it, then enforce exact allowlists on scheme, host, and path.

## Attack Surface

**Server-Driven Redirects**
- HTTP 3xx Location

**Client-Driven Redirects**
- `window.location`, meta refresh, SPA routers

**OAuth/OIDC/SAML Flows**
- `redirect_uri`, `post_logout_redirect_uri`, `RelayState`, `returnTo`/`continue`/`next`

**Multi-Hop Chains**
- Validation stops at the first hop

## High-Value Targets

Sign-in and sign-out lead, followed by password reset and SSO/OAuth handshakes.
Payment gateways and links carried in email matter because the victim already
trusts them. Invite and verification links, unsubscribe links, and language/locale
switching complete the list, along with dedicated `/out` or `/r` redirectors.

## Reconnaissance

### Injection Points

- Params: `redirect`, `url`, `next`, `return_to`, `returnUrl`, `continue`, `goto`, `target`, `callback`, `out`, `dest`, `back`, `to`, `r`, `u`
- OAuth/OIDC/SAML: `redirect_uri`, `post_logout_redirect_uri`, `RelayState`, `state`
- SPA: `router.push`/`replace`, `location.assign`/`href`, meta refresh, `window.open`
- Headers: `Host`, `X-Forwarded-Host`/`Proto`, `Referer`; server-side Location echo

### Parser Differentials

**Userinfo**
- `https://trusted.com@evil.com` → validators read the host as trusted.com while the browser lands on evil.com
- Variants: `trusted.com%40evil.com`, `a%40evil.com%40trusted.com`

**Backslash and Slashes**
- `https://trusted.com\evil.com`, `https://trusted.com\@evil.com`, `///evil.com`, `/\evil.com`

**Whitespace and Control**
- `http%09://evil.com`, `http%0A://evil.com`, `trusted.com%09evil.com`

**Fragment and Query**
- `trusted.com#@evil.com`, `trusted.com?//@evil.com`, `?next=//evil.com#@trusted.com`

**Unicode and IDNA**
- Punycode/IDN: `truѕted.com` (Cyrillic), `trusted.com。evil.com` (full-width dot), trailing dot

### Encoding Bypasses

- Double encoding: `%2f%2fevil.com`, `%252f%252fevil.com`
- Mixed case plus scheme smuggling: `hTtPs://evil.com`, `http:evil.com`
- IP variants: decimal 2130706433, octal 0177.0.0.1, hex 0x7f.1, IPv6 `[::ffff:127.0.0.1]`
- User-controlled path bases: `/out?url=/\evil.com`

## Key Vulnerabilities

### Allowlist Evasion

Most validators fail in one of four ways. Substring or regex contains checks let
`trusted.com.evil.com` through. A wildcard pattern like `*.trusted.com` also
matches `attacker.trusted.com.evil.net`. Missing scheme pinning accepts `data:`,
`javascript:`, `file:`, and `gopher:`. Case or IDN drift means the validator and
the browser are reading different strings.

Validation that holds looks different: canonicalize through one modern URL parser
(WHATWG URL), pin the exact scheme and hostname (post-IDNA), and allowlist trusted
hosts by name, with exact path prefixes where needed. Demand absolute HTTPS, and
reject protocol-relative `//` along with unknown schemes.

### OAuth/OIDC/SAML

**Redirect URI Abuse**
- An open redirect sitting on a trusted domain, used as redirect_uri, intercepts codes
- Weak prefix/suffix checks: a base of `https://trusted.com` accepts `https://trusted.com.evil.com`
- Path traversal/canonicalization: `/oauth/../../@evil.com`
- `post_logout_redirect_uri` tends to get validated less strictly

### Client-Side Vectors

**JavaScript Redirects**
- `location.href`/`assign`/`replace` fed from user input
- Meta refresh `content=0;url=USER_INPUT`
- SPA routers: `router.push(searchParams.get('next'))`

### Reverse Proxies and Gateways

Host and X-Forwarded-* headers change how absolute URLs get built. Chained
redirects add a second problem: a CDN that chases redirects while checking links
can leak tokens.

### SSRF Chaining

Server-side fetchers (web previewers, link unfurlers) chase 3xx responses. Chain an
open redirect on an allowlisted domain and pivot to internal targets
(169.254.169.254, localhost).

## Exploitation Scenarios

### OAuth Code Interception

1. Point redirect_uri at `https://trusted.example/out?url=https://attacker.tld/cb`
2. The IdP sends the code to trusted.example, which bounces it to attacker.tld
3. Trade the code for tokens; show the resulting account access

### Phishing Flow

1. Send a link on the trusted domain: `/login?next=https://attacker.tld/fake`
2. The victim authenticates and the browser lands on the attacker page
3. Harvest credentials/tokens through the cloned UI

### Internal Evasion

1. A server-side link unfurler fetches `https://trusted.example/out?u=http://169.254.169.254/latest/meta-data`
2. The redirect carries it to the metadata service; confirm through timing/headers

## Testing Methodology

Inventory the surfaces that redirect for a living: sign-in and sign-out, password
reset, SSO/OAuth handshakes, payment gateways, links found in email. For each one, build a matrix of scheme × host × path variants, then add the
encoding and unicode forms.

Run every variant twice: once through whatever validation the server performs, once
through a real browser. The gap between those two answers is the bug. Then go
multi-hop from a trusted domain to a redirector to somewhere external, and convert
whatever you found into impact: credential phishing, OAuth code interception, or
egress into the internal network.

## Validation

Produce the smallest URL that walks to an external domain through the vulnerable
surface, and capture the full address bar alongside it.

Name the validation you bypassed (regex or allowlist) and the canonicalization
variant that did it. For multi-hop cases, prove the first hop is validated and the
second escapes. For OAuth/SAML, show the code or RelayState arriving at an
endpoint you control.

## False Positives

Relative same-origin paths with solid normalization cannot be redirected off-site. An
exact pre-registered OAuth redirect_uri backed by a strict verifier holds. So does a
validator that works off a single canonical parser and compares post-IDNA host plus
scheme.

A prompt that shows the user the exact final destination before navigating is a
control, not a finding.

## Impact

Credential and token theft through phishing and OAuth/OIDC interception is the
primary result. Internal data exposure follows wherever server fetchers obey
redirects, and policy bypass wherever allowlists guard only the first hop. The
long-tail cost is trust: the brand gets abused and cross-application trust erodes.

## Pro Tips

1. Keep server-side canonicalization and real browser navigation side by side throughout; bypasses hide in the difference
2. Try userinfo, protocol-relative, Unicode/IDN, and IP numeric variants before anything exotic
3. On OAuth, take `post_logout_redirect_uri` and the less-discussed flows first; they are usually looser
4. Spread multi-hop tests across distinct subdomains and paths
5. Chaining to SSRF works best against services known to follow redirects
6. Build allowlists from exact origins, with path prefixes only where needed
7. Keep a redirect payload suite per runtime (Java, Node, Python, Go)

## Summary

Redirection stays safe only when the final destination is constrained after
canonicalization. Pin exact origins, verify each hop, and treat client-provided
destinations as untrusted on every stack.
