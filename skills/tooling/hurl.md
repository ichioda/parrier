---
name: hurl
description: Reviewable, replayable HTTP request chains with response assertions in Hurl, for authorized multi-step security validation, vulnerable-versus-fixed regression runs, captured values, and low-rate semantic oracles
---

# Hurl Skill: Security Regression Runs

When a security proof depends on an ordered HTTP session, that session deserves to be read and replayed as code. Requests, captured values, and assertions arranged in sequence are exactly what [Hurl](https://hurl.dev/) gives you. The same shape covers cookie state, CSRF tokens, login sequences, redirect hops, upload lifecycles, patch regression, and paired semantic-differential cases.

The file is the request. Nothing sits between you and the wire, and Hurl adds no safety layer around state-changing calls. Before every run, read the scope again, along with the methods in play, the destinations, and each secret the file captures.

## Getting Hurl

Prefer an official release binary or packaged build. On macOS:

```bash
brew install hurl
hurl --version
```

Release packages and `cargo install --locked hurl` are the other official routes; the [installation page](https://hurl.dev/docs/installation.html) covers both. Record the tool version next to your results.

## Smallest Working Chain

```hurl
# lab-regression.hurl
GET {{base_url}}/session
HTTP 200
[Captures]
csrf: xpath "string(//input[@name='csrf']/@value)"
[Asserts]
header "Content-Type" startsWith "text/html"

POST {{base_url}}/action
Content-Type: application/x-www-form-urlencoded
[FormParams]
csrf: {{csrf}}
operation: noop
HTTP 204
```

Cookies persist across requests within one file, so this chain needs no explicit `Cookie` header.

Validate one reviewed case against one authorized target before anything else:

```bash
hurl --test --jobs 1 --connect-timeout 5s --max-time 15s \
  --variable base_url=https://lab.example lab-regression.hurl
```

Credentials you cannot avoid belong in `--secrets-file local-secrets.env`, kept out of version control. Leave verbose and debug output off, since either one can print headers and bodies. Environment values that carry no secret go in `--variables-file`.

## Designing the Regression Case

- Assert the security invariant, not a bare status code: an identity that gets denied, the normalized final location, a structural field present or missing, state left untouched, or an exact benign result.
- Capture only what a later request consumes. Tokens, personal data, and response bodies stay out of committed reports.
- Put a control beside the suspected case: malformed input that must not trigger.
- Feed the same file to vulnerable and fixed builds. Only `base_url` or another explicit variable changes.
- Anything that mutates state lives in a lab or staging file, plainly labeled. Prefer no-op actions, inert markers, and cleanup requests.
- Once a bug crosses routing, origin, or authentication boundaries, walk every redirect step by hand. A blindly followed redirect can hide the exact transition that carries the finding.
- Give each probe its own canary, so cached or leftover state cannot manufacture a false positive.

## Structuring a Chain

Longer files read best grouped by the capability each step unlocks:

```text
fingerprint -> establish session -> reach boundary -> prove primitive -> verify state -> cleanup
```

Each response asserts the precondition the next request rests on. A single success assertion at the tail tells you nothing about which earlier assumption broke.

What Hurl gives you:

- captures pulled from headers, cookies, XPath, JSONPath, or regex
- checks against status, redirects, timing, headers, body, and JSON/XML
- per-request options and variables
- report formats JSON, JUnit, TAP, or HTML, driven by `--test`

Syntax shifts between versions. Read the [Hurl manual](https://hurl.dev/docs/manual.html) rather than guessing at an option.

## Guardrails

- Pin `base_url` explicitly. Scheme, host, and port of the destination must never arrive unvalidated from response data.
- Before any replay, study each POST/PUT/PATCH/DELETE and the effect it produces server-side.
- Bound timeouts and retries. Polling is not a licence for an open-ended brute-force loop.
- Raw parser or smuggling cases are not Hurl's job, since its stack normalizes the bytes that are the whole point. Run those through a raw harness inside an isolated lab.
- Where literal `/../` or `/./` segments are the behavior under test, `--path-as-is` is required. Without it, URL handling underneath can normalize those segments away.
- Redact reports before they leave your hands: URLs, headers, captured variables, and response snippets all end up in HTML/JSON/JUnit output.
- Credentials stay in local secret storage, and the accounts used are dedicated ones holding the least privilege that works.

## What the Deliverable Contains

1. one reviewed `.hurl` file, target variableized, no secrets inside
2. environment descriptions covering vulnerable, fixed, and negative-control runs
3. an assertion wherever one capability gives way to the next
4. output that reproduces exactly, carrying the tool version and run timestamps
5. a log of side effects, what cleanup ran, and a check for leftover state
6. a redacted report fit for sharing
