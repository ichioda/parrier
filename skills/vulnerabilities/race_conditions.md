---
name: race-conditions
description: Race condition testing that targets TOCTOU gaps, double-spend, and state bent by simultaneous requests
---

# Race Conditions

Two requests touching the same state at the same moment break invariants. State
gets written twice, quotas leak, money moves with no matching debit, and
privilege decisions come out wrong. Plan for an adversary who fires every step of
a workflow concurrently, including steps the design treats as sequential.

## Where It Applies

**Read then write**
- Sequences with no atomic step and no lock between them

**Multi-phase flows**
- Check, then reserve, then commit, with gaps a request can slip through

**Workflows spanning services**
- Sagas and asynchronous jobs that only become consistent later

**Throttles and quotas**
- Limits enforced at the edge alone

## High-Value Targets

Money first: authorize/capture/refund/void on payments, account credits and
loyalty points, gift card redemption. Then the discount machinery, where
single-use codes, stacking rules, and per-user caps all live. Quotas follow: API
call budgets, inventory holds, seat counts, one-vote-per-user rules.

Auth belongs on the same list, because password reset and OTP redemption, session
creation, and device trust enrolment are all burn-once operations. So does
storage: multi-part finalize, version writes, share-link minting. Async job
endpoints (export/import create and finalize, job cancel and approve) are a third
cluster, and GraphQL mutations, batched calls, and WebSocket actions a fourth.

## Reconnaissance

### Spot the Window

Read the spec and the code for language that implies a sequence: "verify the
balance, then deduct", "check the coupon, then apply", "confirm stock, then
purchase". Note any optimistic-concurrency machinery in play: ETag/If-Match,
version columns, `updatedAt` comparisons.

Idempotency-key handling deserves its own pass: what scope it has (per path or
per principal), what TTL, and whether it lives in a cache or in the DB. Then trace
the cross-service steps and find out which moment writes state, which publishes
it, and what retry or compensation logic exists.

### Tells

- A request that fails alone but succeeds when doubled up
- Duplicate records, counters below zero, excess issuance, aggregates that no longer add up
- Response shape or timing that differs between simultaneous and spaced-out requests
- Audit entries out of sequence; several 2xx for one intent; correlation IDs missing or repeated

## Core Flaws

### Synchronizing Requests

Timing is the attack, so tighten it. Multiplex over HTTP/2 and reuse warm
connections rather than paying for a handshake inside the window. Last-byte sync
holds the entire request back and releases the final byte on all of them at once.
Warm the connection first (sessions, cookies, TLS) so jitter does not smear the
burst.

### Beating Idempotency and Dedup

Idempotency is only as strong as its scope. When the scope is too loose, replay one
key across different principals or paths. When the record is written after the fact,
land your request inside the window before it exists.

Dedup can eat the reply and nothing else: side effects (mail, credits) still fire.

### Missing Atomicity

A lost update is the classic shape: read-modify-write increments that never become
one atomic statement. Two-phase work fails when success is persisted before
validation has finished. Uniqueness suffers the same way when it is checked in
application code instead of through a unique index or upsert, because load
creates the duplicates the check was supposed to stop.

### Races Across Services

Compensation logic is easy to mistime, so fire the compensating action in a way
that does not stop the original from completing. Act in Service B during the
consistency window, before Service A's write becomes visible. And remember that
at-least-once delivery against a non-idempotent consumer produces duplicate
effects on its own.

### Throttles and Quotas

Per-IP or per-connection limits fall to a handful of IPs and sessions. Non-atomic
counter updates and uneven sharding fall to a burst sent before the counter
propagates.

### Sliding Past Optimistic Concurrency

Omit If-Match/ETag where the server treats them as optional, and send stale
versions where they go unvalidated. Then look for version fields honoured on one
code path but not another: GraphQL versus REST is the usual pair.

### Isolation Levels

READ COMMITTED and REPEATABLE READ both leave room: phantom rows, sequences that
never serialize. Upserts are safe only with unique indexes and proper
ON CONFLICT/UPSERT, so test whether the existence check is really a check. Lock
scope matters too, row versus table, and application locks that exist only inside
one process protect nothing.

### Distributed Locks

A Redis lock without NX/EX or fencing tokens produces several winners. A lock
held in one node's memory is bypassed by talking to any other node or region.

## Workarounds

Duck per-entity throttles by spreading the load across IPs, sessions, and accounts.
Reach the same state change through a different method, content type, or endpoint
when one path is guarded.

Timeouts are a tool: provoke them on purpose and let retries duplicate the side
effect. So is load, since large payloads and sluggish endpoints widen the window for
you.

## Special Contexts

### GraphQL

Parallel and batched mutations slip past guards written per mutation. Aliases and
persisted queries hide several state changes inside one document. The consequence
is that idempotency and atomicity have to hold at the resolver, not at the
request.

### WebSocket

Concurrent emits create duplicates when only the handshake was checked, so each
message needs its own authorization and idempotency check.

### Files and Storage

Parallel finalize/complete on a multipart upload yields duplicate or corrupt
objects, and pre-signed URLs replay concurrently just as happily.

### Auth Flows

Redeem a one-time token (reset code, magic link) concurrently to mint several
sessions. Then confirm the redemption step is atomic; if it is not, the race is
the finding.

## Chains

- With business logic: break invariants outright (double refund, a limit sliced into pieces)
- With IDOR: touch another user's resource inside the window before ownership is verified
- With CSRF: drive parallel actions from a victim's browser to amplify the effect
- With caching: a stale cache keeps serving a privileged state after concurrent changes

## Workflow

Write the invariants down before touching a request: what must be conserved, what
must stay unique, where the ceilings sit. That list is what you will measure
everything against.

Then map reads and writes to their service, DB, and cache, and baseline single
requests so you know the intended behaviour. Only after that do you go parallel:
same inputs, issued together, deltas measured.

Scale and align as needed. More parallelism, HTTP/2, last-byte sync when the window
is tight. Cross the channels (web, API, GraphQL, WebSocket) because the protections
differ between them, and confirm the state change sticks.

## Proving It

The core evidence is a comparison: one request denied, N together succeeding where
only one ought to. Show the state change as durable (ledger rows, inventory counts,
role or flag updates) and reproduce it under controlled synchronization (HTTP/2,
last-byte sync) over several runs.

Where both channels exist, pull evidence from more than one (REST and GraphQL).
Include the before and after state, plus the exact request set you used.

## Not a Finding

The operation is genuinely idempotent, held by enforced ETag/version checks or a
unique constraint. Serializable transactions, advisory locks, and queues used
correctly fall in the same bucket. So do cosmetic glitches that leave no durable
state change, and throttles that reject the excess through atomic counters.

## Consequences

- Financial loss: double spend, credits or refunds issued beyond the policy
- Policy and limit bypass: quotas, one-time tokens, seat counts
- Corrupted data and an audit trail that contradicts itself
- Wrong roles or privileges after concurrent updates

## Field Notes

1. Warm the connections, prefer HTTP/2, and add last-byte sync where precision decides the outcome
2. Start at a small burst (N=5–20) and scale up; excess noise buries the window
3. Aim first at read-modify-write paths and anything that speaks idempotency keys
4. REST, GraphQL, and WebSocket rarely share the same protections, so compare all three
5. Watch the seams between services (queues, jobs, webhooks) and how retries behave
6. Check the unique constraints and upsert usage directly instead of trusting a pre-insert check
7. Demonstrate the interleaving with correlation IDs and logs
8. Widen the window by loading the server or leaning on a slow backend dependency
9. Validate against production-like latency, since some races only open under real load
10. Keep the smallest repeatable request set that still shows durable impact

## Closing

Every path that mutates state has to be concurrency-safe. Miss atomicity,
isolation, or idempotency on any single one of them and parallel requests will
find it eventually.
