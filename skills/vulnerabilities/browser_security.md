---
name: browser-security
description: Security testing that hinges on browser internals — window and frame relationships, postMessage plumbing, traversal performed inside client routers, XS-Leaks oracles, service workers, Web Workers, navigation and history, CSP enforcement, caches, and cross-origin state machinery
---

# Browser Security

Browser mechanics decide exploitability whenever HTML injection alone cannot answer the question. Origins, browsing contexts, history entries, workers, caches, router decoding, request metadata, and user activation belong to one state machine, so model them together.

When the headline bug is really `xss`, `oauth`, `open_redirect`, `csrf`, or `semantic_confusion`, read this alongside that skill. For an Electron renderer that exposes a preload script or IPC bridge, add `electron_desktop_apps` to judge whether a navigation or origin change reaches native capability.

## Safety Boundary

Use a dedicated browser profile kept separate from personal browsing, throwaway accounts and data, and an explicit target allowlist. When interception is needed, create a proxy and CA fresh for this assessment. Strip tokens, cookies, message bodies, storage contents, and personal data from console output, captures, recordings, and the report.

Treat oversized URLs or headers, cookie bloat, redirect cycles, cache flooding, and high-frequency timing loops as denial-of-service shaped: keep them in a lab you can restart and behind hard ceilings. `event.origin` belongs to the browser; never assign or forge it from script. Move the sender's URL instead and record the origin the browser serialized. Captures and recordings follow the same rule: redact before sharing and delete them when the assessment ends. When validation ends, restore every monkey-patched API and deregister the workers and caches your test created.

## Browser State Model

For each page or worker, record origin and site and how navigation changes them. Note the top window, opener, parent, child frames, named contexts, and retained references. Capture sandbox flags, X-Frame-Options, COOP, COEP, CORP, and `frame-ancestors` from CSP. Identify the controlling service worker and its scope, then the reachable storage: IndexedDB, the Cache API, cookies, local and session storage. Record navigation and history entries with the redirect mechanism used (form submission, HTTP, meta refresh, or JavaScript), the user activation required, and the browser family and version plus experimental features in use.

Then sketch the context graph. Ownership and lifetime decide whether an `event.origin`, `event.source`, or popup-handle check means anything.

## High-Value Surfaces

### postMessage and Window Relationships

Inventory listeners and senders, noting the schema, origin check, source check, and every reachable sink or action. Judge origins after parsing and canonicalization, never with raw regexes. Probe numeric and alternate IP spellings, userinfo, a path posing as a host suffix, and redirects. Schema, origin check, source check, and each sink are separate control points; a failure at any one changes what the attacker can reach.

`window.open()` target names and iframe names are namespace entries an attacker may share. Confirm reuse inside the browsing-context group, opener chain, COOP state, and navigation/message timing. A blocked intermediate frame may still leave a usable browsing-context relationship. If the opener buys nothing, choose random per-flow names, or `_blank` with `noopener`.

### Client-Side Path Traversal

Follow the source-to-request pipeline end to end:

```text
browser URL -> router parser -> route/query/hash accessor -> app interpolation -> fetch/XHR -> final normalized URL
```

Trace path parameters, query parameters, and hashes separately. Locate decoding and re-encoding of `%2F`, `%5C`, `%2E`, and double-encoded variants. Wrap `fetch`, XHR, Axios, router navigation, and server-side fetch helpers so the final URL is visible.

Escalation depends on the sink: a state-changing API gives CSRF-like impact, HTML or an attachment in an unsafe sink gives XSS, and a server-side fetch gives SSRF. Framework APIs also behave differently in client components, server components, and route handlers.

### XS-Leaks and Cross-Origin Oracles

Observable signals without reading the cross-origin response include error and load events on script, image, stylesheet, frame, media, and module elements; navigation success, timing, connection reuse, cache state, and redirect count; resource dimensions, focus, history length, and window or frame counts; browser-generated error pages and status-gated behavior; request headers such as `Sec-Fetch-Dest`, `Sec-Fetch-Mode`, and `Origin`.

Exercise ORB, CORP, COEP, and MIME enforcement. A service worker or an alternate fetch path can rewrite request destination metadata, changing whether a blocked response surfaces as a network error or an empty response. Test authenticated and unauthenticated controls. Without a stable control, timing and cache noise look like findings, so repeat trials before calling a difference an oracle.

### Service Workers and Caches

Chart registration scope, the update lifecycle, control acquisition, and the fetch handlers. Read Cache API keys and stored responses; check whether HTML or JavaScript is served straight from a writable cache. A constrained script context may poison app-managed entries that a normal page or service worker consumes later.

Persistence through a service worker is high impact, but prove registration, control scope, and update survivability. Compare a direct subresource request with the same request through `fetch(event.request)`; destination and mode may diverge. A writable cache that serves HTML or JavaScript is a persistence primitive, not only a data leak. Registration and update behavior decide whether it survives.

### Workers Running Script Under Constraint

Catalog capabilities once script runs in a worker: same-origin `fetch` with credentials (read and state change), `postMessage` gadgets reaching the main page, IndexedDB and the Cache API shared with sibling same-origin contexts, object URLs from Blobs, and browser-specific APIs plus WebSocket and import mechanisms.

Establish the strongest reliable capability first. A worker holding credentials and `fetch` can do most of what an in-page script can. If escalation needs a gesture, name it with timing, browser, and visibility; do not call it zero-click XSS.

### Navigation and Redirect Control

Treat HTTP 30x, script-driven navigation, form submission, meta refresh, and popup navigation as distinct mechanisms. Test invalid or blocked schemes and WAF error pages only when they back a real flow. Oversized URLs or headers, cookie-path-specific header inflation, redirect limits, and navigation throttling belong in a restartable lab with size and iteration limits plus health checks.

Enumerate the sandbox flags a new top-level context inherits, since they may block scripts, forms, popups, or navigation selectively. If a built-in error page replaces the document, inspect history; the errored URL may survive. History and error pages stay part of the surface because they preserve state after a failed navigation.

### CSP and Browser Parsing

Evaluate the policy on the exact response, including redirects, error, API, and static paths. Map nonces, hashes, `strict-dynamic`, permitted schemes, trusted script gadgets, `base-uri`, `frame-ancestors`, and Trusted Types. Test parser namespaces and repairs across HTML, SVG, and MathML, because rules that hold in the HTML namespace can shift once namespaces change.

Nonce or trusted-URL disclosure is a primitive only with a second sink you control; a nonce visible in markup without a controllable sink is information, not a bypass. For response splitting, look for a same-origin endpoint that can become a script resource with controllable framing.

### JavaScript Gadget Discovery

With direct calls unavailable, examine implicit coercions (`toString`, `valueOf`, iterators, getters, proxies) and callbacks invoked by reachable library functions. Look for functions whose `this` and arguments can be shaped. A bounded harness that enumerates globals and records reads and calls helps, but one gadget rarely generalizes. Validate the full chain into HTML insertion, navigation, `eval`, `Function`, or a privileged API. Reachability matters more than the raw gadget count.

## Reconnaissance

### Runtime Instrumentation

Instrument from inside a browser session you control:

```javascript
const realFetch = window.fetch;
window.fetch = (...args) => {
  const input = args[0];
  const rawUrl = typeof input === 'string' ? input : input.url;
  const url = new URL(rawUrl, location.href);
  const method = args[1]?.method || input?.method || 'GET';
  console.log('fetch', {method, origin: url.origin, path: url.pathname});
  return realFetch(...args);
};

window.addEventListener('message', e => {
  const keys = e.data && typeof e.data === 'object' ? Object.keys(e.data) : [];
  console.log('message', {origin: e.origin, sourceMatches: e.source === window.opener, keys});
}, true);
```

Keep the wrapper in the controlled profile and restore `window.fetch = realFetch` when done. Never log bodies, message values, credentials, or query strings.

DevTools supplies network initiators, service workers, storage, CSP violations, the frame tree, and navigation history. Validate with a real browser; CLI HTTP clients cannot reproduce origin, window, or worker semantics.

### Source Review

Grep for message listeners and `postMessage`, `window.open`, named targets, opener and parent access, frame creation, and sandbox attributes. Grep router parameter APIs that reach `fetch`, Axios, navigation, or HTML rendering. Grep worker constructors, Blob URLs, dynamic imports, Cache API writes, and service-worker registration. Grep raw HTML sinks and trust escape hatches in each framework. Diff CSP and framing headers across static, API, document, callback, error, and redirect routes.

## Testing Methodology

Define the browser state: origins and sites, the context graph, policies, workers, storage, and activation. Find a source with an observable sink: a message, URL component, cache entry, navigation, load or error event, or implicit call. Follow the transformations, including URL parsing, framework decoding, browser normalization, request destination, and document replacement.

Pair controls: same-origin against cross-origin, success against error, worker against direct, unique against predictable window name, encoded against raw path. Prove the primitive, whether that is a path change, cache modification, context capture, data transfer, or state oracle. Escalate deliberately into a privileged action, disclosure, SSRF, or executable DOM sink. Record Chromium/Firefox/Safari applicability for browser-specific primitives, and state the interaction requirements: popup permission, click or drag, login state, timing, and visual deception. Keep each run attributable to one transformation so a failure points at a single boundary.

## Validation

Record the context graph and policies at exploit time. Show the origin the browser parsed or the final request URL, not the attacker's string. For postMessage, show the message origin and source-context ownership. For XS-Leaks, run randomized success and failure trials, then quantify separation and noise. For workers and caches, name the later context that consumes the modified data. For client-side traversal, capture the final request plus the response or action. For interaction-dependent chains, provide a recording or a deterministic event trace.

## False Positives

A message that dies in schema, origin, source, or state validation. A router that decodes traversal characters but never reaches a URL or path sink. Load or error differences caused by an unstable network. Worker execution with no sensitive API, shared state, or main-thread gadget. A CSP nonce disclosed without a controllable executable sink. A named-window collision already blocked by origin scoping, randomized names, COOP, or `noopener`. Browser-specific behavior reported without version, flag, or interaction.

## Pro Tips

Browsing-context names are contestable identifiers unless randomized. Query parameters are usually decoded for you; path parameters differ by router and execution context. Compare request metadata, not just URLs, because service workers can bend destination and mode. A strict origin check does not cover attacker control of a window reference. Redirects, error pages, and blocked frames still mutate history and context relationships. Keep version claims narrow and retest them; browser behavior moves faster than most server-side primitives. A compact state-machine story beats a long payload catalog.

## Summary

Browser exploitation is state-machine exploitation. Treat decoding, storage, workers, policies, context references, origins, and navigation as one system. Back each transition with browser evidence, and chain only primitives that survive the target browser and interaction constraints.
