---
name: header-injection
description: Testing HTTP header injection — CRLF and response splitting, cache poisoning, confusion around the Host header, cookie fixation, and smuggling through proxy and forwarding headers
---

# HTTP Header Injection

User input that reaches a header value without normalization becomes protocol-level control. From there come response splitting, cache poisoning, session fixation, authentication bypass, and parser confusion downstream. The flaw normally sits in an intermediary: a framework that copies a request value into a response header, a proxy that trusts forwarding headers, or a cache whose key covers less than the response. Each layer can normalize differently, and the gap between them is where the bug lives. How much damage follows depends on the component that reads the injected field.

## Attack Surface

**Values that reach headers**
- Query, body, or path input echoed into `Set-Cookie`, `Location`, `Content-Type`, `Content-Disposition`, `Link`, or custom `X-*` headers
- Request headers reflected back out (Referer, User-Agent, X-Forwarded-*, correlation IDs)
- Webhook and callback code that builds an outbound request from a user-supplied URL (Host, Referer)
- Outbound mail headers (To/From/Subject) populated from user input

**Code that permits injection**
- Header values assembled from input with CR/LF left in place
- Frameworks that treat header values as opaque strings and emit them unchanged
- Proxy chains that accept `X-Forwarded-*` / `Forwarded` / `X-Real-IP` from any upstream, including a spoofable one
- Method-shaping headers such as `X-HTTP-Method-Override` honored after authentication has already run

**Transports and parsers**
- HTTP/1.0, HTTP/1.1, HTTP/2, and HTTP/3 each frame messages differently
- A CDN or reverse proxy in front of the app server, with no guarantee the two agree on framing
- Chunked transfer boundaries, and multipart/form-data delimiter handling

## High-Value Targets

- Password reset and recovery flows, where the Host header selects the link sent to the user
- OAuth and SSO redirect endpoints that echo into `Location` or `redirect_uri`
- Auth gateways that base allowlists or rate limits on `X-Forwarded-For` / `X-Real-IP`
- CDN and WAF caches, where a response meant for one user can be served to many
- Tenancy routing keyed on `X-Tenant-Id` or Host
- Download handlers that build the `Content-Disposition` filename from input
- Notification and mail systems that pass input into message headers

## Reconnaissance

### Header Inventory

- Find every response header whose value tracks input. Change query, body, and cookie values one at a time, then diff `Set-Cookie`, `Location`, `Content-Type`, `Content-Disposition`, `ETag`, `Vary`, and custom `X-*`
- For each one, identify the source: user-controlled or computed server-side
- Look for request headers reflected into responses (Referer on an error page, User-Agent in a correlation ID, X-Forwarded-Host echoed back)

### CR/LF and Whitespace Variants

- LF alone (`%0a`), CR alone (`%0d`), or both (`%0d%0a`)
- Double encoding (`%250d%250a`) against WAFs that decode once
- Overlong UTF-8 representations of CR/LF (`%c0%8d`, `%c0%8a`): invalid, but some parsers accept them
- Unicode line and paragraph separators (`%e2%80%a8` U+2028, `%e2%80%a9` U+2029), which some intermediaries normalize to LF
- Tab (`%09`): RFC 7230 allows tabs inside field values, useful against naive `\s+` filters
- Null byte (`%00`): some parsers end the value there

### Parser and Server Fingerprinting

- `Server`, `Via`, `X-Powered-By`, `X-AspNet-Version`, `X-Served-By`, `CF-Ray`, `X-Amzn-RequestId` identify the stack
- `Vary`, `Age`, `X-Cache`, `CF-Cache-Status` reveal the caching layer and its key
- Replay one payload over HTTP/1.1, HTTP/2, and chunked encoding, then compare status, headers, and body length
- Send `Host` and `X-Forwarded-Host` with different values and see which one wins in redirects, links, and logs

## Key Vulnerabilities

### CRLF Response Splitting

A `\r\n\r\n` sequence ends the current response early and lets the attacker prepend a second one. The attacker controls the status line and headers of that second response, not just its body. If a cache or downstream proxy keys on the first response, other users may receive the second.

```
GET /redirect?to=foo%0d%0aSet-Cookie:%20admin=1%0d%0a%0d%0a<html>poisoned</html> HTTP/1.1
```

Do not confuse this with request smuggling. Smuggling is two parsers disagreeing about where a request ends; header injection is a response header emitted with attacker bytes. Switch to `http_request_smuggling` when lengths, transfer coding, HTTP/2 downgrades, or connection desync enter the picture.

### Cache Poisoning

- **Unkeyed input that shapes the response**: an `X-Forwarded-Host` used in a link, or a query parameter the cache ignores while the HTML echoes it
- **`Vary` tampering**: inject `Vary` to split the cache too finely (a DoS effect) or too coarsely (one user's response served to others)
- **`X-Forwarded-Proto` / `X-Forwarded-Host` poisoning**: the backend builds canonical URLs from them, and the CDN stores the attacker's links
- **`Cache-Control` injection**: flip `private` to `public` (or back); `max-age=999999` makes the poison persist, while `max-age=0` or `no-cache` clears it. `Age` belongs to the cache itself and is not a freshness control, so leave it alone
- **Web cache deception**: add a cacheable extension so an authenticated response is stored at a public-looking URL (`/account/profile.css`). Unauthenticated visitors then receive the victim's page from the cache

### Host Header Confusion

When a backend builds absolute URLs (reset emails, OAuth `redirect_uri`, canonical tags), it often trusts `Host` or `X-Forwarded-Host`. Forge the Host and the reset link points at attacker infrastructure while still carrying the victim's token.

```
POST /password-reset HTTP/1.1
Host: attacker.tld
```

Probe further: whether `Host` or `X-Forwarded-Host` wins, IPv6 bracketing (`Host: [::1]:80`), a trailing dot (`Host: example.com.`), and port confusion (`Host: example.com:@attacker.tld`).

### Cookie / Set-Cookie Manipulation

- Add `Domain=.example.com` or `Path=/` to widen an attacker-set cookie's reach
- Add `SameSite=None; Secure` to allow cross-site inclusion
- Add `Max-Age=999999999` to persist it, or `Max-Age=-1` to destroy the victim's session
- Use a name that matches the real session cookie; precedence rules let a same-domain attacker shadow it (cookie tossing)
- Reflected cookie XSS: the header is the injection point, but the value is later rendered unescaped into HTML. The header carries the payload, and the page decodes it as markup

### Spoofing Proxy and Forwarding Headers

The `X-Forwarded-*` family carries claims, and the protocol does not authenticate who made them. Nothing in the header is signed, so any client can set it. Any application that trusts them past its own boundary is exposed.

- `X-Forwarded-For: 127.0.0.1` bypasses IP allowlists or client-IP rate limits
- `X-Forwarded-Proto: https` satisfies "HTTPS-only" checks while traffic stays plaintext
- `X-Forwarded-Host: attacker.tld` produces the Host-confusion cases above
- `Client-IP`, `X-Real-IP`, `CF-Connecting-IP`, `True-Client-IP`, `Forwarded` (RFC 7239) are one trust class in several spellings. Use whichever the observed proxy or CDN honors, and justify it with evidence
- `X-Original-URL` / `X-Rewrite-URL` (IIS, ASP.NET) rewrite the URL after the auth check, the classic admin-panel bypass

### Content-Type / Encoding Confusion

- Add `Content-Type: text/html` to a JSON endpoint; browsers may sniff and render it, giving XSS
- Add `Content-Disposition: inline` to turn a download into an in-page render
- The sniffing above depends on `X-Content-Type-Options: nosniff` being absent. That header is hardening, not an attack surface, though endpoints lacking it are the ones to target
- Compare MIME-validator and browser handling of duplicated or comma-joined `Content-Type` values. Record which member (first or last) each consumer uses, and how each handles an invalid parameter.

### Handler Confusion and Internal Redirects

- Determine whether CGI/FastCGI/WSGI response headers can trigger an internal redirect instead of an external reply.
- Note what survives the redirect: method, path, content type, handler, authorization result, and environment.
- Test whether the response metadata can act as a proxy target, internal handler, template selector, or interpreter choice.
- Compare direct access controls with the internally dispatched resource. A protected URL may be unreachable directly while the handler behind it remains callable through a clean internal redirect.
- Treat CRLF injection and response-controlling SSRF as candidate inputs; identify the selected handler before relying on a privileged one.

### XSS via Response Headers

- `Location: javascript:alert(1)` where the redirect target reflects without escaping (browsers usually block it, but some legacy clients and Electron-style hosts do not)
- `Location: data:text/html,<script>alert(1)</script>`, with the same caveat
- `Refresh: 0; url=javascript:alert(1)`: the legacy `Refresh` header provides a meta-refresh equivalent without JavaScript
- Reflected request-header XSS: `Referer` in a custom error page, `User-Agent` in a debug header. Combine CRLF injection with a body sink

### Open Redirect via Headers

- `Location` is the usual case
- `Refresh: 0; url=https://attacker.tld` escapes filters that only check `Location`
- `Link: <https://attacker.tld>; rel="canonical"` is largely informational, but SEO tooling and some clients read it
- `X-Accel-Redirect: /internal/file` (Nginx): if user input reaches it, internal files become reachable

### HTTP/2 Pseudo-Header and Frame Confusion

- HTTP/2 has pseudo-headers (`:method`, `:path`, `:authority`, `:scheme`) and ordinary fields. Downgrades to HTTP/1.1 can mishandle pseudo-header values, opening smuggling across the H2 → H1 boundary.
- HTTP/2 lowercases header names, so a case-sensitive H1 filter can miss a lowercase variant the H2 backend accepts. The two sides can then disagree about the request target.
- HEADERS and CONTINUATION frames split the payload, and intermediaries disagree on whether to reassemble before filtering.

## Bypass Techniques

**Encoding**
- URL-encode (`%0d%0a`) or double-encode (`%250d%250a`) against WAFs that decode the wrong number of times
- Mix spellings in one payload: `%0d%0A`, `%0D\n`, alternating case
- Newline look-alikes: U+2028 / U+2029 (sometimes folded to LF), and overlong UTF-8 for CR/LF

**Header normalization edges**
- Leading/trailing whitespace and tabs in names and values
- obs-fold from RFC 7230 is formally obsolete, but some parsers still accept continuation lines that start with whitespace
- Duplicate headers: RFC 7230 says join with `,`; real servers pick the first, the last, or something different from the proxy in front

**Method and method-override**
- `X-HTTP-Method-Override: PUT` (also `X-Method-Override`, `X-HTTP-Method`) reaches state-changing handlers when the framework reads the override before method-based authorization
- Useful from server-side or non-browser callers (curl, internal tooling, server-to-server proxies). Browsers treat it as non-safelisted and preflight it, so it is not a CSRF primitive by itself

**Header name games**
- Change case to evade filters keyed on exact casing
- Truncate with a null byte in the name (`X-Forwarded-For\x00Evil`) where the parser stops at NUL

## Testing Methodology

1. **List varying headers**: every response header whose value changes with input
2. **Probe CR/LF handling**: inject `%0d%0a` and the encoding variants at each source; check whether the second line becomes a real header
3. **Test Host / X-Forwarded-Host**: run a reset flow, or any link-generating flow, with a Host you control; confirm the link in the response or email
4. **Probe forwarding headers**: spoof `X-Forwarded-For`, `X-Real-IP`, `True-Client-IP`, `CF-Connecting-IP` against IP-restricted endpoints (admin panels, rate-limited routes)
5. **Split cache key from response**: find inputs that change the body while leaving the key unchanged, then confirm another session receives the poisoned response
6. **Test method override**: `X-HTTP-Method-Override` against state-changing endpoints reachable over POST or GET
7. **Frame discrepancies**: if request boundaries are in dispute, move to `http_request_smuggling`
8. **Cross-protocol**: replay the payloads on HTTP/1.1 and HTTP/2 and diff the behavior
9. **Internal reprocessing**: where response headers can cause subrequests or internal redirects, compare surviving fields and the handler finally selected

## Validation

1. Show two users or sessions receiving content determined by a header the attacker supplied; that proves cache poisoning
2. Capture a reset or OAuth link pointing at an attacker-controlled host; that proves Host injection
3. Show one endpoint making different authorization decisions with and without a forged forwarding header
4. For response splitting, show a downstream cache or proxy serving the injected response to an unrelated request
5. Require a durable artifact (cached response, sent email, log entry, session change); a transient anomaly is not proof
6. For internal redirects, capture both the injected metadata and the internally selected route or handler

## False Positives

- Headers that vary with input but are correctly part of the cache key (intentional personalization, proper `Vary`)
- `X-Forwarded-*` reflected back but used only for logging, with no security boundary
- `Location: javascript:` or `Location: data:` rejected by browsers; the protocol permits it, but most modern browsers refuse to navigate
- CRLF in response headers removed by an outer proxy before any client or cache sees it

## Impact

- Cache poisoning across users (defacement, XSS, account takeover via a cached authenticated response)
- Account takeover through Host-confused reset or OAuth flows
- Authorization bypass where endpoints trust forwarding headers
- Session fixation with cookie tossing, leading to account hijack
- Open redirect for phishing or OAuth `redirect_uri` abuse
- WAF and detection bypass via header-name and encoding tricks

## Pro Tips

1. The cheapest test is Host / `X-Forwarded-Host` in a reset or OAuth flow; it takes one request
2. For cache poisoning, find the *unkeyed* input first (the header that shapes the body but not the key); everything else follows
3. `X-HTTP-Method-Override` works against backends that route on it before method-based auth. Use it from server-side or non-browser callers (browsers preflight it, so it is not CSRF)
4. If a header test exposes disagreement about message boundaries, switch to the request-smuggling workflow and identify the proxy → backend pair
5. `X-Original-URL` / `X-Rewrite-URL` against IIS or ASP.NET admin endpoints is still a high-yield bypass
6. Before declaring a CRLF win, confirm the second line arrived as a real header at the cache or downstream consumer; many servers strip CRLF silently
7. Outbound email is a related surface: input flowing into SMTP headers (To, Cc, Subject, Reply-To) is its own injection class, from the same root cause

## Summary

Header injection is a normalization failure. Somewhere between request and response, user input entered a header value without CR/LF stripping or escaping. The impact grows from open redirect to cache poisoning to request smuggling depending on which downstream component trusts the resulting header. Audit every header whose value moves with input, and treat `X-Forwarded-*` and Host trust as security boundaries that need explicit justification.
