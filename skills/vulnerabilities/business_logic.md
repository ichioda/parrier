---
name: business-logic
description: Probing business logic — skipping workflow steps, bending application state, and violating the invariants a product depends on
---

# Business Logic Flaws

Logic bugs rarely announce themselves. The product does what it was designed to do, but in a combination nobody sanctioned: money moves without payment, ceilings stop applying, privileges outlive their justification, or a review step quietly disappears. To find them, model the business instead of spraying payloads.

## Attack Surface

Model the domain first. Start with money handling: prices, discounts, payments, refunds, credits, chargebacks.

Account lifecycle comes next: registration, plan changes in either direction, trials, suspension, erasure.

Then authorization expressed as logic (feature gates, role changes, approval chains), quotas and ceilings (usage or rate caps, stock, entitlements, seats), tenant separation, and asynchronous pipelines (jobs, webhooks, sagas, compensations, idempotency).

## High-Value Targets

Money-side targets start with the cart and pricing: locked prices, quote-to-order handoff, tax and shipping math. Discount stacks add layering, mutual exclusivity, cart-level versus item-level scope, and once-per-user enforcement. Payment flows cover auth, capture, void, and refund ordering, including partials, split tenders, chargebacks, and idempotency keys. Store credit, gift cards, and vouchers need issue, redeem, reverse, expire, and transfer tested separately.

Subscription logic adds proration, both upgrade and downgrade, trial extension, seat counts, and meter reporting. Returns and refunds bring multi-item partials, restocking fees, and the edges of the return window. Staff tooling is its own surface: impersonation, manual adjustments, issuing credit or refunds, account flags. Quota families cover daily or monthly usage, reservation of stock, and per-feature counters.

## Reconnaissance

### Workflow Mapping

Recover endpoints from the interface and from proxy or network logs. Calls the UI never advertises deserve special attention, particularly finalize and confirm endpoints. Track the tokens and flags that carry state (`stepToken`, `paymentIntentId`, `orderStatus`, `reviewState`, `approvalId`) and try reusing each one across users and sessions. Write the invariants down: value is conserved (the ledger balances), side effects are unique (idempotency), counters never decrease (monotonicity), and only one entitlement is live at a time (exclusivity).

### Input Surface

Hidden fields and totals computed on the client are the first place to look; the server has to recompute from sources it trusts. Then try alternative shapes and encodings: arrays where a scalar is expected, objects with keys nobody anticipated, null/empty/0/negative, exponent notation. Selectors that change business rules matter just as much: currency, locale, timezone, tax region. Vary each and watch rounding and ruleset shifts.

### State and Time Axes

Replays mean sending stale finalize or confirm requests again. Wrong order covers finalize ahead of verify, refund ahead of capture, or cancel after the goods ship. Window edges include day or month boundaries, daylight saving, grace periods, and the instant a trial lapses.

## Key Vulnerabilities

### State Machine Abuse

Call the API directly to jump or reorder steps. The server must enforce preconditions on every transition, so test each one. Replaying an earlier step with altered values often works, for example swapping the price after approval but before capture. Watch for limit slicing: one constrained action split into many pieces that each stay under the threshold.

### Concurrency and Idempotency

Identical operations fired in parallel bypass atomic checks (create, apply, redeem, transfer). Idempotency bends when keys are scoped to a path rather than a principal, which lets you reuse someone else's key, and when keys live only in cache. Queue workers that re-run a task on retry without idempotent guards produce duplicate fulfillment or refunds.

### Numeric and Currency

Floating point meets decimal rounding at boundaries, and the rounding or truncation can fall the attacker's way. Currency arbitrage works the same: buy in currency A and refund in B at a stale rate, or exploit tax rounded per item versus per order. Amounts below zero, zero-price items, free-shipping thresholds, and minimum or maximum guardrails are the usual probes.

### Quotas, Limits, and Inventory

Off-by-one plus timezone-dependent resets (UTC versus local) is a reliable pair: warm up at T-1s, fire again at T+1s. Holds leak when several are reserved, one is completed, and nothing forces release; contradictory backorder rules help. Distributed counters without strong consistency let one unit be consumed twice.

### Refunds and Chargebacks

Run the same refund twice, once in the UI and once through a support tool, or make partials sum past the captured amount. Refunding after the benefit is gone (digital goods downloaded, items shipped) works when nothing re-checks consumption.

### Feature Gates and Roles

Flags enforced in the client or at the edge but not in core services are reachable, especially with guessable names or enabled-by-default values. Role transitions leave stale capabilities behind: premium survives a downgrade, admin endpoints survive demotion.

## Advanced Techniques

### Event-Driven Sagas

Compensation gaps are the target: run compensation with no successful original, or run the success twice with no compensation. Outbox and Inbox patterns without idempotency duplicate downstream side effects. Cron and backfill jobs act outside request-time authorization and rewrite state at scale.

### Microservices Boundaries

One service validates the total, the next trusts the line items, and values change between calls. Internal services believe `X-Role` or `X-User-Id` passed by an untrusted edge. Two-phase actions leave partial-failure windows where phase 1 commits and phase 2 never runs, and the state in between can be exploited.

### Multi-Tenant Isolation

A tenant counter or credit updated without the tenant key in the where-clause bleeds into other organizations. Aggregate admin views permit cross-tenant actions when per-tenant enforcement is absent.

### Spec-vs-Enforcement Differentials

Where the app publishes a contract (an OpenAPI schema, docs, UI copy, or
error text naming a limit), probe every stated constraint. A "maximum 5 items"
rule that accepts 50, validation the UI documents but the API never applies, and
documented roles the backend never consults all count.

The differential is the finding. The stated rule establishes intent, the
accepted request establishes the gap, and the report should quote both. Stated
limits also supply boundary values: test the documented number, one below, and
one above, plus negative, zero, and float relatives.

## Bypass Techniques

Switching content types (JSON, form, multipart) lands the request on a different code path. Alternate methods help too: a GET that changes state, or overrides smuggled through `X-HTTP-Method-Override`. Client-side recomputation is a finding in itself when totals, taxes, or discounts are calculated in the browser and trusted by the server. A CDN or API management layer may also answer from stale, identity-free state.

## Special Contexts

### E-commerce

Apply discounts that should conflict in parallel. Drop the qualifying item after the discount lands, keep free shipping after the cart shrinks, change the shipping tier after the quote, and abuse returns so the buyer keeps the product and gets the money back.

### Banking/Fintech

Split a transfer under the per-transaction threshold and compare scheduled against instant paths. Work grace periods on holds and authorizations so funds can be withdrawn again before settlement.

### SaaS/B2B

Race seat assignment past the purchased count, and look for license checks that go stale in background tasks. Report usage late or twice to dodge billing or exceed the plan.

## Chaining Attacks

Race a logic flaw to collect a benefit repeatedly before state catches up. Pair it with IDOR once a workflow leak exposes identifiers. Pair it with CSRF to walk a victim through a sensitive sequence.

## Testing Methodology

For each critical workflow, record states, transitions, pre and post-conditions, and the invariants. Build an Actor × Action × Resource matrix covering unauth, basic, premium, and staff/admin, and note which actions each role can attempt. Then test transitions by skipping, repeating, reordering, and mutating late. Add variance in time, concurrency, channel (mobile, web, API, GraphQL), and content type. Finally, check persistence boundaries: every service, queue, and job must re-check the invariants.

## Validation

Break an invariant and show it: two refunds against one charge, inventory below zero, a quota passed. Put the intended flow and the abused flow side by side, both run by the same principal. Durability matters, so show the state persisting in authoritative places (ledger, email, admin views). Quantify loss per action and at scale using unit loss × repetitions you can realistically perform.

## False Positives

Policy may explicitly permit some promotional behavior (documented trials, goodwill credits). An inconsistency you can only observe, with no durable or exploitable state change, is not a finding. Admin-only operations backed by real audit trails and approvals are legitimate.

## Impact

Money can be lost outright: fraud, arbitrage, over-refunding, goods consumed unpaid. Regulatory or contractual exposure follows (billing accuracy, consumer protection). Legitimate users may be denied inventory or service through resource exhaustion. Privileges can be retained, or premium features reached without authorization.

## Pro Tips

Start from invariants and the ledger, not the UI, and show value is not conserved. Add time and concurrency; many bugs appear only under pressure. Totals belong on the server, and client-computed math accepted by the server is worth flagging immediately. Treat idempotency and retries as first-class: check key scope and persistence. Probe background workers and webhooks separately, since they often skip auth and rule checks. Check role and feature gates in the service that mutates state, not only at the edge. Walk period edges (month-end, trial expiry, DST) for rounding and window problems. Keep PoCs minimal and auditable, with durable state change and the exact loss. Pair authorization tests (IDOR, function-level access) with logic tests to magnify impact. When unsure, redraw the state machine: gaps appear where transitions lack server-side guards.

## Summary

Business logic stays secure only while domain invariants hold under adversarial ordering, timing, and input. Any step that trusts the client, or trusts what an earlier step claimed, is waiting to be abused.
