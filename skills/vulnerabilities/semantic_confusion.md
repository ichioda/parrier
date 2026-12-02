---
name: semantic-confusion
description: Confusion between components that disagree about a value's meaning — parser differentials, normalization mismatches, overloaded fields, lifecycle state drift, internal redirects, protocol translation, and validator-to-sink inconsistencies
---

# Semantic Confusion

The trigger for this skill is simple: two or more components consume the same value that an attacker can influence. Do not ask whether validation happened. Ask what each consumer believes the value means when it decides something security-relevant.

Chains like this pass through validators, routers, proxies, frameworks, parsers, filesystems, interpreters, caches, and browsers. Representation is what changes: bytes that are inert in one form become dangerous after a decode, a normalization step, a fallback, or a mutation of the field itself.

## Authorization and Safety Boundary

Active differential testing belongs only on targets you are authorized to assess. Keep a destination allowlist and cap requests, rates, body size, response size, timeouts, and retries.

Anything that can exhaust the target (malformed framing, delayed bodies, oversized inputs, crash cases) waits for a restartable isolated lab with health monitoring.

Use synthetic canaries, reversible actions, non-secret protected resources, or a single constant callback identifier per test. A target-derived secret must never end up in an OAST label or body.

Change one representation axis at a time. That keeps a security-relevant disagreement attributable to one boundary.

Add `browser_security` when the final consumer is a browser context, a worker, a cache, or a navigation state machine.

Do not use this skill for pure ownership drift, where every component resolves and interprets a name identically. Reach for `infrastructure_lifecycle` instead, unless a representation, alias, identity, or resolution-result mismatch actually exists.

## Core Model

Sketch the transformation graph before sending payloads:

```text
raw bytes
  -> transport parser
  -> proxy / middleware representation
  -> authorization or validation decision
  -> rewrite / decode / normalization
  -> internal redirect or dispatch
  -> final sink interpretation
```

For every edge, note:

- the representation on the wire: bytes, string, URL, path, header list, object, structured field
- the owning component and its implementation or version
- the transformation applied, error and fallback paths included
- where the security decision sits relative to that transformation
- whether the original and transformed values both remain available
- whether the field changes semantic type, for example a filename becoming a URL or a MIME type becoming a handler

The strongest signal is `security_check(value_A)` followed by `sink(transform(value_A))`: the representation that was checked and the one that gets consumed differ.

## High-Value Confusion Classes

### Parser Differentials

Send identical bytes to a browser, a framework, a proxy, a library, and the backend, then compare. Duplicate fields, comma-joined fields, first-match versus last-match handling, invalid-token recovery, comments, quoting, and empty members all create divergence. Formats to cover include URL, MIME, JSON, multipart, XML, cookies, forwarded headers, and serialized objects. Leniency only helps security when every downstream consumer is lenient in the same way.

### Normalization and Canonicalization Drift

Map percent-decoding depth, Unicode conversion, slash and backslash handling, dot-segment removal, case folding, IDNA, numeric IP conversion, and filesystem cleanup. Prefix-of-string checks need segment-aware or origin-aware comparisons. Malformed Unicode and replacement behavior matter because a code point rejected now may become a delimiter or wildcard later. Path, query, and fragment are separate problems, since browsers and routers transform each one differently.

### Field and Type Overloading

Look for a field serving two concepts: path and URL, content type and handler, display name and executable name, route and filesystem location. Trace every writer and reader across the lifecycle. Implicit fallback is common: empty the intended field and some other field becomes authoritative. Retest fields after errors, rewrites, subrequests, retries, internal redirects, and protocol upgrades or downgrades.

### Lifecycle and State Drift

Error paths that should end processing are worth triggering; check whether later phases really stopped. Stale metadata can ride into a new request, subrequest, background job, cache entry, or retry. Compare direct external access with internal dispatch: an edge control may inspect the public URL while an internal resolver opens a different file or selects another handler. Order matters too, whether validation runs before rewrite, auth before route normalization, or content classification before processing.

### Boundary Translation

Map the translation points: HTTP/2 to HTTP/1, proxy to application, URL to filesystem, upload detector to content consumer, client router to API request. Where evidence supports it, and only in a restartable lab, vary framing, bounded delays and body sizes, content type, pseudo-headers, and method conversion. Check target health after anything resource-sensitive. Never assume a WAF or an authorization sidecar sees the full body or the final normalized request.

### Namespace and Resolution Fallback

Names get resolved across a local path, environment `PATH`, a cache, a private registry, the public registry, a plugin directory, a template search path, and an autoloader. Record the lookup order and the behavior when the intended entry is missing. Compare protected package or module names with the exposed command, binary, handler, or alias: on npm a scoped package can expose an unscoped `bin` name, so the protected name and the executed file need not match. Automatic remote fallback and search-path fallback are execution boundaries. Load `npx_confusion` when `npx` or `npm exec` might reinterpret a missing executable as a public package spec.

## Reconnaissance

### Black-Box Mapping

Baseline with raw bytes preserved for request and response. Each attempt moves one axis: encoding depth, delimiter, duplicate, separator, method, protocol, body framing, or Unicode form. Diff status, headers, body digest and length, timing, redirects, cache state, and out-of-band callbacks. Replay the same input along other paths: direct origin vs CDN, HTTP/1.1 vs HTTP/2, public route vs alternate host, synchronous vs background processing. Cluster the responses before escalating, because even small differentials expose component boundaries.

## Differential Test Matrix

Assemble a bounded matrix from the axes that matter instead of combining everything blindly:

| Axis | Representative variants |
|---|---|
| Encoding | raw, once encoded, twice encoded, mixed case, malformed Unicode |
| Structure | duplicate, comma-joined, empty member, quoted, comment-like suffix |
| Path | `/`, `\\`, `//`, dot segments, absolute, sibling-prefix collision |
| URL | userinfo, numeric IP, alternate IP radix, trailing dot, fragment/query split |
| Transport | HTTP/1.1, HTTP/2, chunked/fixed body, delayed DATA, oversized body |
| Lifecycle | normal, error, retry, internal redirect, cache hit, background worker |
| Consumer | edge, application, library, filesystem, interpreter, browser |

Keep only the axes the target's own behaviour supports, and note which component saw which representation.

### Repeatable Harnesses

Two local parsers, canonicalizers, or a validator/consumer pair make a property test possible: load `hypothesis`, state the expected relationship, bound sizes and example counts, and keep the minimized disagreement as a regression test. For an ordered HTTP flow with cookies, redirects, captured values, and assertions, load `hurl` and encode the vulnerable, fixed, and negative-control environments onto one request chain. Raw-byte or protocol-specific harnesses are preferable wherever a high-level HTTP client would normalize the ambiguity away. Keep generation separate from transport: a generator that is harmless against a local function becomes an active fuzzer as soon as it points at a live target.

## Chaining Strategy

A differential is a primitive. What matters next is the authority of the consumer that reads the transformed value.

- ACL or auth bypass gives a protected route or file
- path or URL confusion gives source disclosure, SSRF, a local socket, or an unintended handler
- a detector and consumer that disagree give live upload processing or inline browser execution
- state surviving an internal redirect gives handler selection or policy bypass
- fallback through a search path or namespace gives code resolution an attacker controls
- browser or router decoding gives client-side path traversal, a CSRF-like action, SSRF, or an XSS sink

Enumerate local gadgets only after proving the primitive. Prefer generic classes (interpreters, template engines, debug tools, package scripts, local sockets, autoload paths) to a vendor-specific file list.

## Workflow

1. **State the invariant** - Name the fact every component should agree on: origin, path, type, handler, identity, length, or package name.
2. **Draw the graph** - List consumers and transformations in actual execution order.
3. **Mark early decisions** - Validation, auth, WAF, cache, and routing.
4. **Mark late meaning changes** - Decodes, rewrites, fallback, internal dispatch, and sink parsing.
5. **Build a focused matrix** - Exercise only transformations this stack performs.
6. **Isolate the disagreement** - Pair inputs that differ at one boundary and explain both readings.
7. **Prove the primitive safely** - A synthetic protected canary, a reversible marker, a constant callback identifier, or a no-op handler whose effects you understand.
8. **Escalate by capability** - Read -> influence -> write -> dispatch -> execute, with evidence and prerequisites for each edge.
9. **Cross-check versions and configs** - Reproduce on a fixed version or hardened configuration where possible.

## Proving It

A sound finding includes seven things: the exact bytes or structured input; the representation the security control observed; the different representation the final consumer observed; the transformation or lifecycle event responsible; paired control and exploit results repeated across runs; the version, protocol, configuration, and interaction prerequisites; and a minimal impact proof that does not depend on unrelated undefined behavior.

## Not a Finding

Not every difference is a finding. Error messages can differ while authorization and sink behavior stay identical. A parser may accept odd syntax while every downstream consumer keeps the same safe meaning. A normalization difference visible only in logs has no security decision between the representations. A WAF bypass means nothing if the application rejects the request anyway. Version-specific behavior does not generalize without testing the deployment. A search-path candidate the attacker can name but never create, claim, load, or execute is not reachable.

## Field Notes

1. Shared state and relationships matter more than endpoint payload lists.
2. Keep raw traffic; high-level clients normalize exploits away before sending them.
3. Error paths are lifecycles too. Check surviving fields and phases that still run.
4. Compare direct and internal access separately; ingress policy rarely governs how a framework reads files or dispatches to a handler.
5. A prefix allowlist needs a sibling test that shares the prefix, plus a segment-aware comparison.
6. Separate presence, reachability, and impact. Each needs its own evidence.
7. Name the disagreement class rather than copying its final payload.

## Closing

Wherever a security decision and a privileged consumer disagree about what attacker-influenced data means, this class applies. Model the full transformation lifecycle, isolate one disagreement, and prove both readings. The boundary and its invariant generalize; a CVE-specific string does not.
