---
name: opsec_noise_discipline
description: Working discipline for authorized testing — a noise tier for every action, quiet-before-loud sequencing, rate budgets, and stop rules that keep the target healthy and the footprint in proportion to the proof
---

# Noise Discipline for OPSEC

Nothing lands on a target for free. Each action spends request volume, writes log
entries, and carries some risk of degrading the service or tripping a protection
that ends the engagement early. What follows is not stealth for its own sake. It
is what keeps an authorized test inside its scope, within its effort budget, and
under the target's rate limits. Assign a tier, escalate only on real signal, and
stop when the same thing fails repeatedly.

## Before Each Outward Step (Three-Question Gate)

Filter every scan, request, upload, payload, and invented account through three questions before it runs:

1. **Detection.** Which log line, WAF rule, or EDR sensor records it? If a quieter proof exists, run that instead.
2. **Cleanup.** What target state does it touch (accounts, files, rows, tickets, config)? Stage the revert first and record the mutation in `mutations.md` (`evidence_artifacts`). An action with no cleanup answer does not run.
3. **Redaction.** Mask captured secrets (`Authorization`, `Cookie`, `Set-Cookie`, JWTs, API keys, session tokens) at the boundary (`Bearer …4f2a`) before quoting them in model context or reports; keep raw captures only in workspace artifacts.

## Noise Tiers

Give a batch of actions its tier before running it. An action you cannot tier is
an action you have not thought about.

**QUIET** covers passive reads and one-off requests: browsing, inspecting
parameters, probing headers and versions, a single authenticated call to an
endpoint, reading source and configuration. It is the starting point, not a
ceiling. When a safe, authorized, testable hypothesis exists, escalate to
MODERATE instead of stopping at observation. Skipping an active variant never
justifies recording `ruled_out`.

**MODERATE** is active testing with bounds, aimed at a hypothesis you can state:
a short wordlist against one directory, a handful of crafted payloads at a single
parameter, a few login attempts, one exploitation attempt against a lead you
already confirmed. It requires that the QUIET form of the question was asked
first.

**LOUD** means volume or blast radius: full wordlist sweeps, aggressive fuzzing,
blind SQLi over time or through OAST channels, spraying across many endpoints or
parameters, and anything that risks account lockout or raised response times. It
requires a confirmed signal worth chasing, headroom in the engagement, and no
quieter route to the same proof.

## The Defender-View Check

Before an action changes state or leaves a lasting trace, ask how it will read
from the defender's chair. Authorization does not keep the artifact out of
somebody's alert queue, ticket, or user inbox, and a test that announces itself
gets escalated, blamed on the wrong actor, or rolled back mid-scan.

Run the gate ahead of the action:

- **Names and personas.** Keep `pentest`, `test`, `poc`, `sqli`, `admin-test` and
  `qa_` out of usernames, display names, email local parts, and org names
  anywhere the target can see them (the forging rules sit under *Never Announce
  the Test in the Data* below). Use the approved engagement persona. With none
  provided and a visible identity needed, pick a plausible one and record it in
  the run notes.
- **Artifacts other people see.** Uploaded filenames, ticket subjects, comment
  bodies, and file contents are read by users and monitoring alike. Name them the
  way the application names its own data, and keep mechanical canary strings off
  target-visible surfaces (see `analysis/evidence_artifacts`).
- **Workflow anomalies.** A test order in the production fulfilment queue, an
  impossible amount, a record created at 03:00 inside a business-hours workflow,
  a burst of identical submissions, a comment on a real customer's record: each
  is a business incident, authorized request or not. Ask who consumes the object
  downstream before creating it.
- **Smallest state change.** Start read-only. Where a write is unavoidable, make
  it the smallest reversible write that still proves the effect: one record, not
  ten. Undo it in the same session when that is safe.
- **Stop conditions.** When the only way forward means impersonating a real
  person, editing a real customer's data, genuinely notifying third parties,
  degrading a shared service, or destructive cleanup, halt and record instead. A
  documented gap in proof beats an incident.

Scope and rate rules still take precedence. This gate shapes *how* an authorized
action is performed, never whether it falls inside scope. None of it is
anti-forensics: do not wipe logs, edit audit trails, switch off monitoring, mask
source addresses, or tune payloads to dodge detection. The footprint shrinks by
doing less, not by hiding what was done.

## Never Announce the Test in the Data

A record carrying "pentest" in any field is an incident report filed against
yourself. SOC keyword alerts (`pentest`, `test_`, `poc`, `exploit`,
`<company>-test`, `sqlmap`) fire on INSERT, not on exploit success. **Never
create or inject data that identifies the activity as a test or attack.** Every
value written through the target's API has to be indistinguishable from real user
data, so forge realistic data:

- Email addresses. `john.titor12@example.com` or `m.silva88@…` pass.
  `pentest_02012@example.com`, `test1@`, `qa@`, `hacker@` do not.
- Usernames and display names. `jtitor`, `Mariana Silva`. Never `pentest_user`,
  `sqli_probe`, `bot_test`.
- Phones, CPF/IDs, addresses. Valid-shaped and plausible. Repeated zeros,
  `12345678901`, and `TEST TEST` are all out.
- Filenames and uploads. `nota_fiscal_maio.pdf`, `selfie.jpg`. Never
  `payload.txt`, `shell.php`, `poc_final.txt`.
- Free-text fields (notes, comments, bios). A natural sentence a user would
  write. Never `<script>alert(1)</script>` where a plain proof works, and never
  `testing if this is vulnerable`.
- Payloads that MUST carry marker strings (blind XSS, OAST canaries). Keep the
  marker minimal, inside a value a user could plausibly type, and never label it.
  The canary reads as noise, not as a signature.

Rule of thumb: a support agent or SOC analyst glancing at the record should guess
"user" first, not "security test". When a callback needs a recognizable marker,
prefer randomness that reads as a typo (`x9fk2` appended to an otherwise-real
value) over words.

**Nothing about the operator or host crosses to the target.** Keep hostnames,
local paths (`/home/...`, `C:\Users\...`), default scanner User-Agents, and
file metadata (EXIF GPS/camera tags, Office authors, PDF producer strings) out
of payloads and uploads.

## Ordering Rules

- Passive before active. Documentation, headers, JS bundles, and earlier findings
  often answer the question at zero requests.
- Enumerate before exploiting; know the surface before touching it.
- One confirmation is enough. Prove it once, cleanly, capture evidence, stop.
  A working exploit re-run adds noise rather than proof. That is one clean proof
  per claim, not one request per surface: impact variants and privilege
  boundaries stay separate claims.
- Never enter a LOUD phase while a MODERATE hypothesis is untested.

## Rate Discipline

- Start low: small `-rate`, few threads, short wordlists. Scale only after the
  target has demonstrably tolerated it.
- Treat 429/503 and climbing latency as the target's answer. Back off, widen the
  spacing, or conclude from what you already hold.
- Where the app permits it, fold related probes into a single request (a range
  field or multi-field form) instead of firing N requests.
- The spawn contract's effort budget is a ceiling, not a quota to spend.

## Stopping Rules

- Three identical failures on one vector ends that vector. Record what differed,
  then move on or report. "Identical" means the same payload family, request
  shape, and expected outcome, not three different techniques or payload classes.
- When a protection (WAF, lockout, captcha) blocks the quiet path, do not reach
  for evasion first. Ask whether another route proves the finding, or whether it
  can be reported as config-level evidence. A legitimate alternative transport,
  proxy, header shape or HTTP method is not automatically evasion; try it before
  calling the vector unproven, within scope and stop conditions.
- Leave the target as you found it: no persistence, no destructive writes, and
  cleanup for everything the engagement created. Log it in the mutation ledger of
  `analysis/evidence_artifacts`, rows that could not be safely reverted included.

## Recording What You Left Behind

Note the tier of each significant action in the run's notes or evidence files
(`discovery: QUIET`, `validation: MODERATE — 6 requests`). A report that states
what was and was not touched reads as more credible, and the tier trail is the
raw material for that statement.
