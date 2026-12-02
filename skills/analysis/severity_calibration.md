---
name: severity-calibration
description: A qualitative rubric for which findings truly earn high or critical, paired with a checklist to run before any rating is assigned
---

# Severity Calibration

Once the metrics are picked, CVSS hands you a number. The honest part is picking them: deciding which class of issue belongs at each severity before a single vector is filled in.

Wait until reachability is settled and the counterevidence pass has run. Severity is the final step of the analysis. Begin there and you fix the answer before the work is finished.

## One Question Settles the Rating

Ask this before any high or critical label goes on a finding:

> In a serious audit or bug-bounty triage, would a firm that risks its name accept this as high or critical?

If the honest answer needs a chain of assumptions to hold, it is not high. Rate what you proved, not the worst case you can imagine past it.

## Critical

Critical is for the finding where an ordinary attacker leaves with decisive control or bulk data, and you hold evidence for it:

- Command or code execution that requires no login at all, or that any account reaches on an internet-facing surface.
- Authentication bypassed whole, or mintable by an attacker: unsigned assertions accepted, `alg: none` honored, signatures never verified.
- Bulk extraction of sensitive records belonging to other accounts or other organizations.
- Signing key material, control-plane secrets, or a credential that unlocks wide infrastructure access.
- Tenant isolation in a shared system that separates nothing.

Any one of these lifts a high to critical: no login needed, internet reachable, no user interaction required, self-propagating, or consequences that span every tenant rather than one.

## High

- Execution inside the app behind a login, or reachable by any ordinary unprivileged account.
- A climb across a real trust boundary: user to admin, tenant to tenant, read to write on protected objects.
- Authorization holes on individual objects that let someone read or alter many other users' sensitive records.
- SQL injection, or an equivalent injection, landing on data the business actually cares about.
- Server-side request forgery proven to reach internal services, cloud metadata, or live credentials.
- Credentials or personal data exposed at a place the attacker demonstrably reaches.

## Medium

- Stored cross-site scripting confined to a narrow context, or a reflected variant that fires only when the victim interacts.
- Cross-site request forgery against an action that really does change state.
- Authorization missing around objects of modest value.
- Leakage that measurably assists a follow-on attack.
- Anything whose severe form a verified constraint fences off: reachable only from inside, gated behind a privileged role, dependent on one narrow precondition.

## Low / Informational

- Security headers absent, cookie flags set badly, stack traces displayed to users.
- Scripting the victim can only aim at themselves, or a payload they have to paste.
- An open redirect anyone can point elsewhere, leaking no credentials and no tokens.
- Enumeration or absent throttling with no impact demonstrated.
- Hardening layers absent while no route to exploit them exists.

## Rarely High or Critical

Over-rating accumulates here. Climbing past medium takes circumstances that are unusual and actually shown:

- Clickjacking of actions that harm nobody, plus self-XSS.
- Missing headers, missing cookie attributes, TLS configuration quibbles.
- An open redirect on its own.
- Memory-safety speculation with no attacker-reachable input behind it.
- "Would matter given several assumptions nobody proved."
- Anything that presumes admin rights, a shell, or hands on the hardware. An attacker already holding those gains little from learning it.
- Session-handling flaws that take a victim secret as given (a stolen cookie, an intercepted link). Obtaining that secret costs something, and unless the *same* finding shows how, expect low/medium.
- Discovery that establishes nothing beyond an account, a domain, or a version existing.

## Downgrade Instead of Deleting

A constrained finding earns a lower severity. Deletion is not the response. Reachable only from inside, gated behind a privileged role, dependent on a narrow precondition: any of those justifies reducing severity and saying so in the report. None justifies withholding the finding.

The mirror rule holds too. Thin evidence about deployment or exposure drags **confidence** down, and never the severity floor. "Could not confirm this faces the internet" is not the claim "this is internal-only".

## Checklist Before High or Critical

Every line must hold. One failure drops the rating a level:

- [ ] The path is realistic and in scope: nothing lab-only, no reliance on an earlier compromise that nobody proved.
- [ ] The position an attacker needs is one they can obtain, and CVSS `privileges_required` / `attack_complexity` record that without flattery.
- [ ] Impact is material and demonstrated, not asserted: `C:H` / `I:H` describe proven broad or systemic read/write rather than a single record.
- [ ] The counterevidence pass turned up no constraint that meaningfully caps exploitation, or you explained why that constraint fails to bind.
- [ ] Reachability rests on concrete evidence rather than a belief about how the app is deployed.
- [ ] You would still defend the rating in a client debrief.

## Output

The CVSS vector produces the severity; this rubric settles which vector deserves to be called honest. Where instinct and the computed severity part ways, revisit the metrics. An optimistic `privileges_required`, `attack_complexity`, or impact triad usually accounts for the gap. Correct the metric rather than voting down the result.
