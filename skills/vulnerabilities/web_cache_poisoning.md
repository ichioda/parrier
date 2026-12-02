---
name: web_cache_poisoning
description: Web cache poisoning and cache deception testing — unkeyed header injection, cache-key manipulation, fat GET, and path-confusion deception, proven with the two-request pattern and a confirmed cache HIT
---

# Web Cache Poisoning and Deception

A cache stores one response and hands it to everyone who asks, so that response is
keyed on only part of the request. Poisoning means finding an input that changes
the stored response while sitting outside the key. Deception means getting the
cache to store a response it should never have kept. Both reduce to the same work:
enumerate what the cache overlooks, then take control of what it serves to
everyone.

## Where a Cache Sits

Four layers are worth checking. At the edge, a CDN (Cloudflare, Akamai, Fastly,
CloudFront) usually keys host + path plus a normalized query, and its response
headers betray it: `CF-Cache-Status`, `X-Cache`, `Age`, `Via`, `X-Served-By`.
Behind that sits the reverse proxy layer (nginx `proxy_cache`, Varnish, HAProxy,
Envoy). Then application and framework caches (Rails/Django page caches,
`Cache-Control: public` responses). Finally service workers and browser caches,
which pair with `browser_security`.

Prove a cache exists before theorising about it: request twice, watch `Age` grow
and `X-Cache`/`CF-Cache-Status` move from `MISS` to `HIT`, and note
`Cache-Control`/`Vary`.

## Core Flaws

### Unkeyed Header Injection

The cache ignores certain headers; the app mirrors them into its response. The set
to try: `X-Forwarded-Host`, `X-Forwarded-Proto`/`-Scheme`/`-Port`, `X-Host`, `Host`
itself (absolute URLs, redirects), `X-Original-URL` / `X-Rewrite-URL`,
`X-Forwarded-Ssl`, `Forwarded`. Reflect one of those into a cacheable response and
you have stored XSS for every later visitor, redirect poisoning, or script-source
hijacking.

### Cache-Key Manipulation

Three normalization gaps cover most of it. First, the whole query string may be
dropped from the key, so `/home` and `/home?x=<payload>` share one entry. Second,
parameter normalization may disagree with the app: casing (`?UserID=` vs
`?userid=`), ordering, encoding (`%2f`, `%20` vs `+`), trailing junk (`?x=1&`),
empty params. Third, path normalization can collapse many spellings into one key
while reaching different routes: `/foo`, `/Foo`, `/foo/`, `/foo/.`, `/foo/../foo`,
`/;/`, `//foo`, `/foo%2fbar`.

### Fat GET

A `GET` carrying a body (`GET /home HTTP/1.1` plus `x=<script>`). The cache keys on
method and path. An app that honours the body makes the response
attacker-controlled.

### Vary Pitfalls

`Vary: User-Agent` shrinks reuse, but the cache may still select a bot or default UA
for the shared entry. The opposite mistake is worse: a `Vary` that omits an input
which does change the response (cookie-derived content with no `Vary: Cookie`)
leaves the door open.

### Web Cache Deception

Path confusion against extension-based cache rules. A private, auth-required
`/account` requested as `/account/style.css` gets served by a router that ignores
the suffix, and the cache rule (`cache all .css`) stores it. Anyone unauthenticated
then reads the page cached for the victim.

Variants: trailing suffixes (`/account/.css`, `/account/x.js`), encoded forms
(`%2e%2ecss`), path parameters (`/account;.css`). Three ingredients are required:
extension-rule caching, a router that ignores the suffix, and a cacheable status.

## Workflow

Confirm the cache with two identical requests. Record the key-revealing headers and
which paths are cached (`Cache-Control: public`, `s-maxage`).

Then enumerate the key: strip the query, change casing, reorder params, append junk.
If the *second* plain request returns a different response, the variant shared the
entry.

Header buster next, in the param-miner style but scripted:

```bash
for h in x-forwarded-host x-forwarded-scheme x-original-url x-rewrite-url \
         x-forwarded-port x-forwarded-ssl x-host forwarded; do
  marker="POISON-$RANDOM"
  curl -s -o /dev/null -D /tmp/h1 "https://t.example/" -H "$h: $marker"
  sleep 1
  curl -s -D /tmp/h2 "https://t.example/" | grep -q "$marker" \
    && echo "UNKEYED: $h ($(grep -i 'x-cache\|cf-cache' /tmp/h2 | tr -d '\r'))"
done
```

Fat GET comes after that: attach a body to a cached GET, then request it plainly.

For deception, use *your own* authenticated test account. Request `/account/<ext>`
for common static extensions, then fetch the same URL unauthenticated (separate
session or incognito) and diff.

Chain it last: poison a page that other users' browsers will execute (stored XSS at
CDN scale), or a redirect or JS-import URL.

## Proving It

The proof is two requests deep. Request 1 carries the unkeyed input (marker or
payload visible in the response). Request 2 goes out *without* it and the poisoned
response comes back, with `X-Cache: HIT`/`CF-Cache-Status: HIT`/`Age` > 0 shown.

For key manipulation, present both request URLs and the shared cached response.

For deception, show the authenticated response that got stored (200, victim data,
cacheable status) and the unauthenticated fetch returning the same body, with your
own test account as the only victim.

Note the TTL (`s-maxage`, the `Age` ceiling). It bounds the impact and proves the
window.

## Not a Finding

No `Age`/`X-Cache` and a `Cache-Control: private`/`no-store` in front means nothing
was stored. A reflection alone is XSS or redirect material, so report it under
`xss`/`open_redirect` instead.

A poisoned response that never reaches anyone else is also not a finding, provided
an enforced `Vary: Cookie` keys it per user. Neither is an endpoint that only ever
returns `MISS` and never `HIT`. A CDN that explicitly keys the tested input closes
the door too, which you see when the second plain request comes back clean.

Deception dead-ends look like a router that 404s the suffix, or a cache that refuses
the status (403/302 not cached). Try other extensions and encodings before giving
up.

## Consequences

The stored payload reaches every visitor from the CDN on nothing more than a page
view, and it keeps working until the TTL expires. Deception exposes session or PII
data out of someone else's cached private page.

Longer-lived damage looks like persistent defacement or a hijacked script source on
shared pages. Cache flooding and DoS are possible secondary effects; report them
only if demonstrated.

## Tooling

In-sandbox: `curl` (loop above), Python `requests` for multi-step probes, and the
proxy for inspecting real headers. Burp Param Miner is the human-world equivalent;
the buster loop covers the usual header set. Test on a staging or low-traffic path
first, because poisoning production caches hits real users immediately.

## Closing

Derive the cache key by experiment rather than assumption. Find the inputs the cache
ignores (`X-Forwarded-*`, query variants, fat GET bodies, path suffixes), make a
cacheable response your own, and prove it by showing `HIT` on the second request.
For deception your own test account is the victim, never someone else's session.
