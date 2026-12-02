---
name: quick
description: Clock-bounded fast assessment aimed at the vulnerabilities that matter most
---

# Quick Scan Mode

An assessment with a clock running against it, pointed at the vulnerabilities that do the most damage. Breadth beats depth here.

## Approach

Go for fast signal on critical security problems. Exhaustive enumeration is not worth the minutes; spend them on pointed testing of the surfaces that pay.

## Phase 1: Rapid Orientation

Chart where authentication sits and which flows users depend on. Surface the entry points and endpoints already exposed, and test what is reachable right now. Deep content discovery is not part of this mode.

## Phase 2: High-Impact Targets

Work these in priority order:

1. **Authentication bypass** - weak tokens, session problems, broken login
2. **Broken access control** - IDOR, privilege escalation, missing authorization
3. **Remote code execution** - command injection, deserialization, SSTI
4. **SQL injection** - authentication endpoints, search, filters
5. **SSRF** - URL parameters, webhooks, integrations
6. **Exposed secrets** - hardcoded credentials, API keys, config files

**Left out of quick scans:**
- Subdomain enumeration to exhaustion
- Directory bruteforcing in full
- Information disclosure at low severity
- Theoretical issues, with no working PoC to back them

## Phase 3: Validation

- The smallest proof-of-concept that works is enough to confirm exploitability
- Show real impact rather than theoretical risk
- Each finding gets reported the moment it turns up

## Chaining

A strong primitive (auth weakness, injection point, internal access) is a prompt to attempt one high-impact pivot capable of showing maximum severity. Do not settle for a vague "maybe": convert it into a concrete exploit sequence that lands on privileged action or sensitive data.

## House Rules

- Manual testing on critical flows goes through the browser tool
- Targeted scans run from the terminal with fast presets (e.g., nuclei limited to critical/high templates)
- Key endpoints get their traffic inspected through the proxy
- No extensive fuzzing; targeted payloads only
- Subagents exist for high-priority work that can run in parallel, nothing else

## Mindset

Think like a bug bounty hunter working against a timer, playing for quick wins. Push breadth over depth across critical areas. When something looks exploitable, confirm it fast and move on. Do not stall: if an attack vector is not paying off quickly, pivot.
