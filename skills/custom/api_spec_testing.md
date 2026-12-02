---
name: api_spec_testing
description: Contract-driven API pentesting — walk every operation of an ingested OpenAPI/Swagger/Postman inventory hunting authorization, injection, and business-logic breaks
---

# API Spec Testing

When the target arrives as a contract (OpenAPI 3.x, Swagger 2.0, or a Postman
collection), the root task lists it under **API Specifications** along with the
spec's workspace path and the base URL(s) you may hit. Read the spec before
anything else and build the endpoint inventory from it: for each operation, the
method, path, parameters, request-body schema with `$ref`/`allOf` resolved, and
the auth scheme. Crawling to rediscover a surface you already own the description
of spends the pass for nothing. Then work the inventory one operation at a time,
and prove every claim against the live base URL(s) the scope authorizes.

## Approach

**1. Pin the contract baseline.** Send a single well-formed request per endpoint
that honours the declared schema, and record the healthy answer: status, shape,
auth expectation. That recording is the reference every abuse case gets judged
against.

**2. Account for coverage.** Keep a row per `METHOD path` and tick each one off
after you exercise it. Probe shapes the spec implies but never documents: where
`GET /users/{id}` exists, send `PUT`/`PATCH`/`DELETE` at the same path even though
the contract omits them. Write operations are exactly what specs leave
under-documented.

**3. Start where the damage is largest.** Object-scoped reads and writes, exports,
admin and staff operations, and anything touching billing, authentication, or PII.

## Per-operation test menu

Walk each operation through the weakness space its contract exposes. The list
below is a launch point, not a fence. On APIs, **authorization** is the richest
vein, because the spec hands you object identifiers and privilege edges already
shaped for abuse: BOLA/IDOR (swap `{id}`/`accountId`/`tenantId` between two
accounts), BFLA (privileged operations reached with a lower-privilege token), and
absent or broken authentication (replay with the token stripped or expired on
endpoints whose declared auth says one is required). Beyond authorization, let the
declared parameters and body schemas seed excessive data exposure and mass
assignment, type confusion and injection against each parameter, and rate-limit
abuse plus multi-step business logic. Chase whatever else the contract hints at.

## Proving it

A reproduction against the live base URL is the only thing that counts, and it
counts as a full request/response pair. Put the exact HTTP request (method, path,
headers, body) beside the response that shows damage: another account's data, a
privileged action completing, an injected payload running. Authorization bugs land
hardest as a two-account diff, meaning one request, two tokens, and unauthorized
success on the second.

## Practical notes

- Base URL(s) named in the spec are in scope. Send live traffic.
- Path templates carry `{param}`; fill them with real values harvested during
  baseline.
- Postman collections often ship sample values and environment variables, which
  make good valid-input hints. Lean on them to clear validation quickly.
- Maintain the coverage table as you go so no operation in the inventory gets
  skipped.
