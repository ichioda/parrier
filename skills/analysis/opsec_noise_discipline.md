---
name: opsec_discipline
description: Decide detection footprint before acting — every outward action passes the three questions (telemetry, cleanup, redaction), recon climbs the exposure ladder passive-first, engagement secrets never reach the model context or the report unredacted, and nothing of the operator or their machine crosses to the target
---

# OPSEC Discipline

Getting inside a target is one problem. Keeping the work invisible while you are there is another. Engagements rarely fail on a bug nobody found; they fail on traffic that told the defender a test was running while the defender still had time to shut it down. Noise costs you at detection and again at report time, and nothing in this pack defers either payment. The discipline attaches to individual actions, not to a calendar phase. Settle these questions early and the report gains a defensive half too: you can tell the client which rule should have caught you.

## Before Each Outward Step

Filter every scan, request, upload, payload, and invented account through the three questions below before it runs. Afterwards is too late.

1. **Detection.** Which telemetry does the action produce, and which log line, WAF rule, or EDR signature records it? When a quieter version of the same proof exists, that version runs. Knowledge from `detection_pairing.md`, applied in advance, predicts the sensor before the packet leaves.
2. **Cleanup.** Enumerate what the action touches: accounts, files, rows, tickets, config. Decide how each item gets reverted. Stage the revert before the artifact exists, and write the ledger row for the mutation while you act instead of reconstructing it later.
3. **Redaction.** Identify every secret travelling in the request or the response. Mask it at the boundary, before the exchange is summarized into context or quoted in a report.

An action with no answer to the second question does not run.

## The Quieter Version of the Same Proof

Settings are almost always the whole difference:

- A bounded port list at a limited rate, not every port at full speed. One careless sweep can burn the engagement's standing.
- `nuclei -rl <n>` restricted by severity instead of every template at unlimited concurrency; `ffuf` with fewer threads and `-p` for delay.
- The riskiest steps run rarely, on a jittered schedule, during the target's own business hours. Traffic shaped like the site's normal load draws the least attention.
- Where the ROE allows it, measure the defenses first. Rate-limit headers, WAF responses, and the security pages tell you how much noise the engagement can absorb.
- Favor proofs you read over proofs you write, as `evidence_artifacts.md` argues. Reading leaves nothing to clean up and carries a smaller footprint by construction.

## Climbing the Exposure Ladder

Take the rungs in order, because each one produces the evidence that justifies or kills the next.

1. **Passive.** Certificate transparency, passive DNS, public indexes, code search, archived documentation. Any question public intelligence can answer never justifies a packet.
2. **Light, unauthenticated.** Front pages, robots, response headers, error pages.
3. **Authenticated exploration.** The product as an ordinary user meets it.
4. **Active scanning and fuzzing.** Bounded rate, filtered by severity.
5. **Exploitation.** Last, and no larger than the step needed to demonstrate the issue.

At every rung ask whether what you already hold earns the exposure of the next one. Answering no is a legitimate end state.

## Mask at the Boundary

Captured traffic carries the engagement's own secrets: `Authorization` and `Cookie` request headers, `Set-Cookie` responses, JWTs, API keys, session tokens, and credentials lifted from repositories (the secrets inventory gathers them deliberately). Mask those values before an exchange enters working context or appears in a report. The raw capture lives in the workspace artifact under the standard naming scheme; everywhere else use the masked form (`Bearer …4f2a`). Once a secret reaches model context or a client document it has been disclosed to a third party, and neither model-provider logs nor a client's inbox is yours to control.

## Nothing About You Reaches the Target

The engagement leaks from its own side, and the target never sees the leak happen:

- **Your machine.** Hostnames, usernames, local IPs, MAC addresses, drive letters, local paths (`C:\\Users\\...`, `/home/...`) stay out of payloads, PoCs, uploaded files, tickets, and every other surface the target can read.
- **Your files.** Strip or regenerate EXIF camera and GPS tags, Office author fields, and PDF producer strings before anything is uploaded. Document metadata functions as a signature on a confession.
- **Your tools.** Default User-Agent strings, scanner banners, and self-identifying Referer headers give way to values consistent with the target's business traffic.
- **Your identity.** Names, emails, phone numbers, and firm names follow the persona rules in `evidence_artifacts.md`: invented, credible, never real, never the engagement's own.

This is the first gate question viewed from the other end. There you ask which defender sensor the action feeds; here you ask what the action reveals about whoever is holding the tool.

## When to Stop and Unwind

Halt the action and record it plainly under four conditions: impact escapes authorized scope, a write lands that you did not intend and cannot reverse, authentication state changes in a way you cannot restore, or the evidence says a defender is reacting in real time. Write the event to `mutations.md` and put it in the report. Noise you declared is a finding about the defender's coverage; noise you hid is a liability.

Log tampering and footprint erasure are out of scope for this pack by design. What the engagement sells is the ledger plus evidence anyone can rerun. Editing or deleting either is falsification, not operational security.
