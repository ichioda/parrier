---
name: counterevidence
description: How a candidate gets closed — which proofs genuinely establish safety and which merely look like it, plus the procedure for carrying a candidate you could not settle instead of dropping it without a trace
---

# Counterevidence and Closure Discipline

Half of this job is showing a bug is real. The other half is showing a candidate is not, and that second half is where false positives and false negatives are born.

The rules below govern how a candidate gets closed. They bind every source of candidates: scanner output, a source read, a crawl, or a hunch you have not yet put into words.

## Every Candidate Lands in One of Three States

There are three. Nothing else qualifies, and "I lost interest" is not among them.

**1. `confirmed`.** You hold a working PoC. Use `record_finding` (or `confirm_finding` to promote a lead).

**2. `ruled_out`.** A **specific control** makes the code safe; you can name it, locate it, and demonstrate that it intercepts the attacker's path. "Specific" means this sentence completes with real detail: *"`<control>` at `<file:line or observed behavior>` `<does what>` ahead of `<sink>`, on every path an attacker can reach — that is why this is safe."* Until that sentence completes, the state is not `ruled_out`.

**3. `open_proof_gap`.** Plausible candidate, confirmation failed, no excluding control identified. Expect to use this state often; it is legitimate. Call `record_coverage(outcome="needs_follow_up")`, put it in `agent_finish(open_items=[...])`, and mention it in `counterevidence` / `confidence_rationale` if a related report gets filed. What you must not do is rename it `ruled_out` so the worklist looks tidy.

Here is the failure this state exists to prevent: an agent reads the code, is unsure, and quietly closes the candidate. A `ruled_out` label on an `open_proof_gap` explains a large portion of the vulnerabilities that never get discovered. The label keeps the report tidy; the gap underneath it is the part an attacker will find instead.

## Grounds That Do Not Close a Candidate

Every one of these sounds like a reason to move on. None survives alone.

**"The library handles it" / "the framework escapes it" / "the ORM deals with it".** Generic trust is not counterevidence. You are making a claim about *that* call, *those* arguments, *that* context. An escaping helper is valid only in the context it targets: HTML escaping does nothing in a JS or attribute context, a SQL identifier quoter does not quote values, and a path join is not containment.

**The control you found guards a different path.** Middleware, a decorator, or a route guard that wraps the common path leaves the sibling route, the internal caller, the batch/async job, and the admin alias untouched. The path in front of you is the one that matters.

**The check runs at the wrong point.** A redirect that happens after validation, a path materialized before canonicalization, extraction before the containment check, an object fetched and returned before ownership is examined. Ordering like that is a defect, not a control. The control has to execute ahead of the effect.

**The check can be made to fail open.** A hardening flag inside `try`/`except` that swallows the error, an overridable parser setting, a validator supplied by the caller, a default-empty allow list. The suspect stays.

**A neighboring call site is safe.** Correct handling at one site says nothing about the rest. A guarded copy does not exonerate an unguarded one, and calls sharing a root cause do not merge into a single item: each stands or falls on its own reachability.

**You could not confirm the environment.** No caller found. Cannot tell whether it is deployed. Unclear whether the route is exposed. The service would not start. Each one is an `open_proof_gap`. Absence of evidence stays absence; nothing turns it into proof of safety.

**It was hard to test.** The build broke, the credentials belonged to someone else, the service mesh was down. Write the proof gap down and move to the next item. Do not call the surface clean, and do not let one environment fight consume the time the remaining candidates need.

**A setting could be enabled.** Operators can turn on a filter. It is documented. It ships off. None of that is a control. What ships, and what is reachable, is the whole question.

**It is internal.** Internal-only, admin-only, authenticated-only changes severity, not existence. Lower the severity and record the constraint, because a downgraded finding still tells the client something worth knowing.

## Recording the Outcome

A closing judgment has value only when written down, for every surface you touch. Each surface takes a `record_coverage` entry:

- `confirmed` gets outcome `reported`, once the write-up exists.
- `ruled_out` gets outcome `ruled_out`, with the control named in `evidence`. No nameable control means this outcome does not apply.
- `open_proof_gap` gets outcome `needs_follow_up`, with the specific hole named in `evidence`.
- A thorough look that surfaced nothing gets `no_issue_found`.
- A surface the risk cannot attach to gets `not_applicable`, with the reason.

Record findings and nothing else, and nobody reading the run can separate reviewed-and-cleared ground from ground nobody opened.

The ledger is shared and mutable, so closure is not permanent. If you hold the credentials, the running service, or the reachability proof that another agent's `needs_follow_up` was missing, settle it through `record_coverage` with the updated outcome and evidence. Spawning an agent to chase an individual open item wastes effort too: a proof gap that makes it into the final report is a valid end state, not unfinished work. Reversal works as well. Find a path that a `ruled_out` control fails to cover and that entry goes back to `reported` or `needs_follow_up`, with the reason in `evidence`. History is kept, so a correction costs nothing while an uncorrected record costs a finding.

## Grounds That Do Close a Candidate

- The attack ran, failed outright, and the reason is understood. A 403 by itself proves nothing.
- The control is nameable and locatable, and you have shown it executes on every attacker-reachable route, before the effect, with no path that fails open.
- The sink is genuinely inert here, and you can say why.
- The value was traced to a trusted origin instead of being assumed.

A negative control makes any `ruled_out` considerably stronger. Send the payload that would work if the bug were real, confirm that it is blocked, then show a benign variant succeeding. That is how you tell a functioning control apart from an endpoint that is broken or unreachable for unrelated reasons.

## Four Checks Before a Report

Run these over every finding before `record_finding` / `confirm_finding`:

1. **Argue the other side.** Build the best case that it is not exploitable, or is milder than you think. Look for a guard you missed, a deployment fact that narrows it, a precondition you glossed over.
2. **Write the result into `counterevidence`.** If a real constraint exists, name it and say why it does not neutralize the issue. If nothing turned up, list the search: "checked for input validation, WAF, and authorization checks on this path, authenticated and unauthenticated" rather than "none".
3. **Set `confidence` honestly.** Live target plus working PoC is `high`. A static trace nobody executed is `medium` at best, and `confidence_rationale` has to state the gap. Never inflate it for appearance; an accurate `medium` beats a `high` that falls apart in triage.
4. **State the turning point** in `severity_change_conditions`: the one piece of evidence that moves the rating up or down (for example, "confirmation that this route is exposed to unauthenticated internet traffic would raise this to critical").

## When Runtime Proof Is Out of Reach

Dynamic proof is still the standard. But a complete trace from source through control and sink to impact, with runtime reproduction genuinely blocked (no credentials, internal services down, a build the sandbox will not run), leaves a static-only finding that is still reportable. File it at `confidence: medium` or `low`, record the missing runtime proof in `confidence_rationale`, and close the surface with `record_coverage`. Document the gap; do not spawn another agent to keep hunting for it.

Not acceptable: a scanner hit with no trace, "this pattern is usually dangerous", or a finding with no identified attacker input. Those are not proof gaps and not findings.

Before calling a candidate settled, name the input, the path, the absent or broken control, and the effect. If any of the four is a guess, the candidate has not cleared the bar.
