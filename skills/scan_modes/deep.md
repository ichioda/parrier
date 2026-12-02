---
name: deep
description: Maximum-coverage assessment mode: exhaustive reach, genuine investigation depth, and findings linked into compounding impact chains
---

# Deep Scan Mode

The thorough setting. Reach wider than the default and investigate beneath the
surface, inside the same stop discipline. The prize is the bug everyone else
walked past, not a catalogue of every test imaginable.

## Approach

Understand the target completely before exploiting anything. Touch every
endpoint, parameter, and edge case. Then join separate findings so the combined
effect dwarfs what any single one proves. Depth does not license noise: stay
inside the exposure ladder and the three-question gate
(`analysis/opsec_noise_discipline.md`), pace the scan to what the target's
defenses reveal, respect the target's business hours, and let passive sources
answer everything they can before anything active lands.

## Phase 1: Exhaustive Reconnaissance

Run subdomain enumeration to exhaustion with several sources and tools. Scan
ports across every service present. Drive full content discovery from multiple
wordlists. Work out which technology serves each asset. Hunt APIs through docs,
JavaScript analysis, and fuzzing. Surface every parameter, hidden and
rarely-used ones included. Walk every role available under each account type.
Note rate limits, WAF behaviour, and the other controls standing guard. Draft
the application architecture as far as outside observation allows. For a fast
CVE lookup on a named product/version, `vulnx search <query>` (ProjectDiscovery's
CVE database) comes first; turn to web_search only when it returns nothing.

## Phase 2: Business Logic From the Inside

A complete storyboard of the application:

- **User flows** - every step of every workflow, recorded
- **State machines** - transitions charted end to end (Created → Paid → Shipped → Delivered)
- **Trust boundaries** - the seams where privilege changes hands
- **Invariants** - constraints the application must always hold
- **Implicit assumptions** - what the code trusts, and where that trust breaks
- **Multi-step attack surfaces** - everyday features that can be aimed back at the app
- **Third-party integrations** - each outside dependency and its part

Exercise the application hard while acting as each user type, so the whole data
lifecycle comes into view.

## Phase 3: Surface-by-Surface Testing

Every technique that fits, against every input vector you have.

**Input Handling**

Run the injection families: SQL, NoSQL, LDAP, XPath, command, template. Try
encodings that slip past filters: double encoding, unicode, null bytes. Cross
boundary conditions with type confusion. Push payloads past size limits, and
watch the buffer problems they wake up.

**Authentication & Session**

Push brute force protection to its limits. Attack session prediction, fixation,
and hijacking. Manipulate JWT/tokens. Abuse the OAuth flow. Look for reset flow
weaknesses: reuse, leakage, timing side channels. Bypass MFA. Enumerate users
over every channel available.

**Access Control**

Check each endpoint horizontally and vertically. Tamper with the parameters
driving object references. Force-browse to every resource discovery turned up.
Swap HTTP verbs on the same route (GET vs POST vs PUT vs DELETE). Re-run the
checks after session state changes (logout, role change).

**File Operations**

Take upload bypass exhaustively: magic bytes, content-type, extension. Attempt
traversal on each file parameter. Use file inclusion as a route into SSRF. Test
XXE at every point where XML gets parsed.

**Business Logic**

Race conditions wherever state changes. Skip workflow steps in multi-step
processes. Manipulate prices and quantities inside transactions. Race requests
against each other on purpose. Hunt TOCTOU (time-of-check vs time-of-use)
weaknesses.

**Advanced Techniques**

HTTP request smuggling across chained proxies/servers. Cache deception and cache
poisoning. Subdomain takeover. Prototype pollution in JavaScript applications.
CORS misconfiguration exploitation. WebSocket-specific testing. GraphQL:
introspection, batching, deeply nested queries. LLM/RAG/agent features: load
`llm_applications` for OWASP 2026 LLM01-LLM10 coverage and
`llm_prompt_injection` for injection depth.

## Phase 4: Compounding Vulnerabilities

A single bug is a starting point. Combine findings until impact multiplies:

- Take an info leak and an access control bypass together
- Send SSRF inward toward internal-only services
- Treat a low-severity finding as the key that opens a high-impact attack
- Construct multi-step paths beyond what any scanner emits
- Cross boundaries between components: user → admin, external → internal, read → write, single-tenant → cross-tenant

**Chaining Principles**

Each finding is a pivot; ask what it unlocks next. Chain while every added step
pays off, and stop once a further pivot would only re-show the same impact. Whole
paths beat isolated bugs: initial foothold → pivot → privilege gain → sensitive
action/data.

Prove a chain by executing every step in order (proxy + browser for workflows,
python for automation). On hitting a pivot, spawn agents focused on carrying the
chain into the next component.

## Phase 5: Working Past Failure

When the first attempt falls short:

- Study the bypasses native to that technology
- Swap to a different exploitation technique
- Work the edge cases and odd corners of the feature
- Return from another client context
- Circle back to earlier areas once later findings open new ground
- Consider blind and timing-based exploitation
- Hunt the logic flaws that only deep application knowledge exposes

## Phase 6: Complete Reporting

- Every confirmed vulnerability documented in full
- All severity bands covered, since a low finding can be the link in a chain
- Reproduction steps that run end to end, with a working PoC
- Areas outside current scope that need review, called out explicitly

## Splitting Work Across Agents

With reconnaissance complete, decompose the application hierarchically:

1. **Component level** - Payment Gateway, Auth System, Admin Panel, User Profile
2. **Feature level** - Password Reset, Login Form, Registration API
3. **Vulnerability level** - Auth Bypass Agent, SQLi Agent, XSS Agent

After one recon pass, spawn a small number of focused agents sized to what that
recon actually turned up:
- Do NOT hand several vulnerability classes to a single agent
- Each agent gets one area or one vulnerability type
- A handful of focused agents beats a full cross-product of type × component; group related or low-signal areas into one agent instead of launching a swarm

## Working Temperament

Relentless. Creative. Patient. Thorough. Persistent.

The game is catching what others walked past. Reach into every parameter,
endpoint, and edge case. Fail once, try ten more approaches. Grasp how
components talk to each other, and systemic problems surface on their own.
