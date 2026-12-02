---
name: http-request-smuggling
description: Testing HTTP request smuggling — CL.TE, TE.CL, H2.CL, H2.TE, and HTTP/2 desync methods, with detection and exploitation worked through in practice
---

# HTTP Request Smuggling

A proxy and the origin behind it can disagree about message boundaries. That disagreement is request smuggling (HRS). When the two sides apply different rules to `Content-Length` and `Transfer-Encoding`, an attacker can leave a hidden request in the back-end's socket buffer, where it rides out attached to the next user's request. The outcomes range from bypassing front-end security controls to hijacking another user's session.

## Attack Surface

**Topologies that expose it**
- A CDN or load balancer in front of the origin (Cloudflare, Nginx, HAProxy, AWS ALB)
- Chained reverse proxies (Nginx → Gunicorn, HAProxy → Node.js, Varnish → Apache)
- API gateways forwarding into microservices
- HTTP/2 front-end translating down to an HTTP/1.1 back-end (H2.CL / H2.TE)
- Tunneling servers, and WAFs that terminate a request and forward it onward

**Versions involved**
- HTTP/1.1: the classic CL.TE and TE.CL pairs
- HTTP/2: H2.CL (a downgrade injects Content-Length) and H2.TE (injects Transfer-Encoding)
- HTTP/3: QUIC-based desync is still emerging (uncommon, research-stage)

**Where parsers differ**
- How each side treats repeated `Content-Length` headers
- What happens to `Transfer-Encoding: chunked` when `Content-Length` arrives beside it
- Chunk sizes disguised with whitespace, tabs, letter case, or bogus extensions

## High-Value Targets

- Front-end security controls (authentication skipped through desync)
- Endpoints with heavy traffic (busy APIs, chat, feeds)
- Endpoints that store what arrives (search, logging, analytics)
- Session-sensitive routes (auth callbacks, account settings)
- Internal admin interfaces proxied over the same connection pool

## Core Concepts

### CL.TE: Front-end uses Content-Length, Back-end uses Transfer-Encoding

The front-end counts the bytes named by `Content-Length: X` and forwards exactly that. The back-end ignores the count and reads until the `0\r\n\r\n` chunk terminator. Hide a request after the `0` and the front-end still treats it as body while the back-end starts parsing it as a new request.

```http
POST / HTTP/1.1
Host: target.com
Content-Length: 6
Transfer-Encoding: chunked

0

G
```
The dangling `G` remains in the back-end socket and gets prepended to the next request that arrives.

### TE.CL: Front-end uses Transfer-Encoding, Back-end uses Content-Length

Here the front-end consumes the entire chunked body. The back-end stops at `Content-Length` bytes, leaving the remainder in the socket.

```http
POST / HTTP/1.1
Host: target.com
Content-Type: application/x-www-form-urlencoded
Content-Length: 3
Transfer-Encoding: chunked

8
SMUGGLED
0


```

### H2.CL: HTTP/2 Front-end Downgrades to HTTP/1.1, Injects Content-Length

HTTP/2 framing does not admit a `Content-Length` vs `TE` dispute. The problem appears when the front-end downgrades to HTTP/1.1 for the back-end: the attacker can insert a `content-length` header into the HTTP/2 request that contradicts the actual body length. Note that `content-length` is an ordinary HTTP/2 header; the pseudo-headers are only `:method`, `:path`, `:authority`, and `:scheme`:
```
:method POST
:path /
:authority target.com
content-type application/x-www-form-urlencoded
content-length: 0

SMUGGLED_PREFIX
```

### H2.TE: HTTP/2 Injects Transfer-Encoding Header

Insert `transfer-encoding: chunked` into the HTTP/2 headers. The HTTP/2 spec forbids it, but some front-ends relay it anyway. The back-end then sees both headers and may favor TE over CL.

```
:method POST
:path /
transfer-encoding: chunked

0

SMUGGLED
```

## Key Vulnerabilities

### Front-End Security Control Bypass

Proxies enforce authentication or IP restrictions by inspecting request headers and deciding allow or block. A smuggled prefix passes underneath: to the front-end it looks like the body of an earlier request, while the back-end processes it with no security check.

**PoC structure (CL.TE):**
```http
POST /not-restricted HTTP/1.1
Host: target.com
Content-Length: 100
Transfer-Encoding: chunked

0

GET /admin HTTP/1.1
Host: target.com
X-Forwarded-Host: target.com
Content-Length: 10

x=1
```
From the back-end's point of view, `GET /admin` is a fresh, legitimate request coming from the trusted proxy's address.

### Cross-User Request Capture

Leave a partial request prefix in the back-end socket. The next victim's request, cookies, tokens and body included, is then swallowed into the response from an endpoint you control (search, comment submission).

**PoC structure (CL.TE capture):**
```http
POST /search HTTP/1.1
Host: target.com
Content-Length: 120
Transfer-Encoding: chunked

0

POST /search HTTP/1.1
Host: target.com
Content-Type: application/x-www-form-urlencoded
Content-Length: 100

q=
```
The smuggled prefix declares `Content-Length: 100`, which exceeds the body it actually carries. The back-end waits for the missing bytes and takes them from the *next* user's request. `/search` echoes the query back, so the following request's headers and body appear in the answer.

### Response Queue Poisoning

On a pipelined connection, force a response to go to the wrong user (HTTP/1.1 response queue poisoning). You can then serve content of your choosing or read a response meant for someone else.

### Request Reflection / Cache Poisoning Chain

Smuggle a prefix that reaches a cacheable endpoint and carries an injected `Host` header. If the cache keys on the URL alone, the poisoned response goes to everyone who requests it.

### WebSocket Handshake Hijacking

Where the proxy handles WebSocket upgrades, a smuggled `Upgrade` request can seize an existing WebSocket owned by a later user.

## Detection Techniques

### Timing-Based Detection

**CL.TE:** Send a request whose `Content-Length` is satisfied but whose `Transfer-Encoding` body never supplies the `0\r\n\r\n` terminator. A vulnerable back-end keeps waiting for it and the connection times out.

```http
POST / HTTP/1.1
Host: target.com
Transfer-Encoding: chunked
Content-Length: 6

3
abc
X
```
A stall of 10–30 seconds points to CL.TE desync.

**TE.CL:** Send a request with a complete chunked body (terminator `0\r\n\r\n` included, so the front-end is satisfied) but a `Content-Length` that claims **more** bytes than the body supplies. The back-end believes Content-Length and waits for bytes that never arrive, producing a 10–30 second timeout. Set Content-Length *below* the body size instead and you get socket poisoning (differential-response detection), not a timeout.

### Differential Response Detection

Send two requests back to back. If the second returns something unexpected (an error, a redirect, the wrong content), the first may have poisoned the socket. Include a unique string in the smuggled prefix so you can confirm the cause.

### Content-Length + Transfer-Encoding Combination

```http
Transfer-Encoding: xchunked        # non-standard value, some FE ignore, BE accept
Transfer-Encoding: chunked         # leading space before value (0x20 byte after colon+space)
Transfer-Encoding:	chunked        # tab character before value
Transfer-Encoding: x
Transfer-Encoding: chunked         # duplicate TE headers, BE uses last
```

## Transfer-Encoding Obfuscation

Variants that split the two sides on TE:
```
Transfer-Encoding: xchunked
Transfer-Encoding : chunked       # space before colon
X: X<CRLF>Transfer-Encoding: chunked # header injection — inject actual CRLF bytes at <CRLF>, not the literal string \r\n
Transfer-Encoding: chunked<CRLF>Transfer-Encoding: x  # TE twice — inject actual CRLF bytes at <CRLF>
```

## HTTP/2-Specific Detection

- Send HTTP/2 requests carrying an injected `content-length` regular header that disagrees with the real body length
- Inject `transfer-encoding: chunked` into HTTP/2 headers (forbidden by the spec, though sometimes relayed anyway)
- Exploit HTTP/2 header injection: newlines inside header values survive when the front-end hands them to an HTTP/1.1 back-end unescaped
- Check whether an HTTP/2 connection ID maps onto a persistent HTTP/1.1 connection to the back-end (reuse multiplies the impact)

## Testing Methodology

1. **Chart the proxy chain**: find the front-end (CDN, load balancer, WAF) and the back-end (app server)
2. **Probe CL.TE**: send a timing probe with no chunked terminator and watch for a delay
3. **Probe TE.CL**: send a timing probe with a complete chunked body but a Content-Length larger than the real body, and watch for a back-end timeout
4. **Obfuscate TE**: try the variants (tab, extra space, duplicate, non-standard value)
5. **Confirm by differential response**: send two identical requests quickly; an unexpected answer to the second means the socket is poisoned
6. **Attempt a bypass**: smuggle `GET /admin` or another restricted endpoint and see if the back-end accepts it
7. **Attempt capture**: poison with a partial POST to a reflective endpoint, then wait for a follow-up request to fill the buffer
8. **Test H2.CL/H2.TE**: repeat the probes over HTTP/2 when the target supports it

## Validation

1. Produce a 10+ second timing difference on the CL.TE or TE.CL probe and explain the mechanism
2. Show a bypass: smuggle `/admin` and get 200 where a direct request gets 403
3. For capture: show another user's `Cookie` or `Authorization` header appearing in a response from an endpoint you control
4. Put a unique marker in the smuggled prefix so timing noise cannot explain the result
5. Reproduce the exact raw bytes of the smuggled request

## False Positives

- Normal network latency, or server-side delays unrelated to smuggling
- A server that closes the connection after each request (no reuse, no shared socket)
- HTTP/2 end to end (no HTTP/1.1 downgrade, so no desync surface)
- A WAF or proxy that normalizes TE/CL before forwarding, removing the ambiguity

## Impact

- Front-end access controls bypassed by routing requests around them
- Another user's session hijacked by capturing requests that carry session tokens
- Cache poisoning that reaches every requester of the resource
- Internal services reached despite IP restrictions at the front-end
- XSS delivered through response queue poisoning on shared connections

## Pro Tips

1. Burp Suite's HTTP Request Smuggler extension makes a fast first scan, but verify everything by hand; false positives are common
2. TE obfuscation is often the most reliable path. `Transfer-Encoding: xchunked` works against many Apache/IIS back-ends
3. Keep smuggled prefixes short while detecting. Prove the desync with a minimal body before attempting capture
4. Among modern variants, H2.CL has the highest impact. Many CDNs translate HTTP/2 to HTTP/1.1 and read `Content-Length` from the `content-length` regular header in the HTTP/2 request (it is not a pseudo-header, so send it as an ordinary field)
5. For capture, set the smuggled prefix's `Content-Length` 50–100 bytes above the partial body so a full auth header from the next user falls inside it
6. Work during quiet periods to avoid disturbing real users, and get explicit authorization before any capture attempt
7. If timing probes disagree, pipeline two requests over one connection and watch for responses arriving in the wrong order

## Summary

Smuggling stops only when every hop reads TE and CL identically, HTTP/2 runs end to end, and back-ends reject or normalize ambiguity. At the proxy, never forward a TE header the request did not carry, and treat CL plus TE together as a hard error.
