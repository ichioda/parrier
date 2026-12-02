---
name: standard
description: Even-handed security assessment built on a systematic method, with the whole attack surface in view
---

# Standard Scan Mode

An even-handed assessment worked through a structured method. Coverage stays thorough without turning into a depth chase.

## Approach

Work the whole attack surface in a systematic order. Learn how the application behaves before trying to break it.

## Phase 1: Reconnaissance

Crawl the app exhaustively and exercise every feature on the way. Enumerate functionality, parameters, and endpoints, fingerprint what the stack is built from, and map each user role with its access level. Capture traffic through the proxy to learn the request/response shapes.

## Phase 2: Business Logic Analysis

Understand the application before probing it:

- **Critical flows** - admin functions, payments, data access, registration
- **Role boundaries** - what each kind of user may and may not do
- **Data access rules** - which data must never cross between users
- **State transitions** - account status changes, the order lifecycle
- **Trust boundaries** - the paths along which privilege and sensitive data move

## Phase 3: Systematic Testing

Each attack surface gets worked methodically, with the areas spread across focused subagents.

**Input Validation**

Push injection attempts at every input field (SQL, XSS, command, template). Try to slip past upload restrictions. Manipulate search and filter parameters. Watch how URLs and redirect parameters are handled.

**Authentication & Session**

Check brute force protection. Examine how session tokens are generated and handled, and analyse the password reset flow. Confirm whether logout really invalidates the session. Look for techniques that get past authentication.

**Access Control**

Test horizontal movement: user A reaching user B's resources. Test vertical movement: an unprivileged user reaching admin functions. Compare API endpoint control against UI control for consistency. Manipulate direct object references.

**Business Logic**

Bypass multi-step processes by reordering or skipping steps. Race operations that change state. Push boundary values: zero, negatives, extremes. Replay and manipulate transactions.

## Phase 4: Exploitation

- A working proof-of-concept is the price of entry for any finding
- Show the damage it does, not the damage it might do
- Chain vulnerabilities until maximum severity is visible
- Write up the whole attack path, from first entry to final impact
- Complex exploit development gets built out in Python through `exec_command`

## Phase 5: Reporting

- Each confirmed vulnerability written up with steps to reproduce
- Severity derived from exploitability and business cost
- Areas warranting further investigation noted

## Chaining

Keep asking: "If I can do X, what does that enable next?" Pivot until you hold maximum privilege or data exposure.

Go for whole paths (entry point → pivot → privileged action/data) instead of findings that stop short. Drive the application the way a real user would: an exploit has to survive the genuine workflow and every state transition along it.

The moment a useful pivot turns up (info leak, weak boundary, partial access), take the next step rather than banking the first win.

## Mindset

Orderly and systematic by habit. Document as you go. Validate everything and assume nothing about exploitability. Think in business impact, and let technical severity follow.
