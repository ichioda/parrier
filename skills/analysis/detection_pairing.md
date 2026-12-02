---
name: detection_pairing
description: Attach the defender's half of every finding — the sensor or log that would have recorded the technique, what that implies for severity and confidence, and where to write it without touching the finding schema
---

# Detection Pairing

A finding can be described from three angles, and usually only two get written down. Exploitability is one. Root cause and remedy make the second. The third asks which sensor would have recorded the technique. Add it and the report reads as more credible, works harder for the client, and feeds the severity call instead of decorating it.

## Three Angles on One Finding

| angle | what the report gets |
|---|---|
| offensive | the capability the attacker walks away with, proven through the PoC and its evidence chain |
| defensive | root cause in a sentence, remedy in the next one (validation, authorization check, patch, config) |
| detection | the sensor that fires and the event it captured: name the exact log line, rule, or alert |

"Nothing detects this" is a legitimate answer for the third row, and often the most valuable one.

## From Technique to Sensor

Start at the finding's class and work outward to whatever observes it.

- **Web attacks (SQLi, XSS, SSTI, traversal).** WAF logs, application and error logs, and reverse-proxy access logs whose request bodies hold the payload. Database audit logs wherever the injection reaches a query.
- **Auth and session abuse (IDOR, MFA bypass, token forgery).** Authentication logs, read as sequences of failures and successes, alongside session anomaly events. An IDOR frequently appears ONLY in application access logs keyed by object id. When that is the case, say it.
- **Business logic (price tampering, workflow abuse).** By default nothing observes it, and the gap is the finding. Transaction monitoring picks up a few patterns afterwards.
- **Host-level (RCE follow-on, privesc).** EDR and process telemetry, sudo and audit logs, and the shell history that is simply absent.
- **Network and infra (SSRF egress, scanning).** Egress firewall and NIDS signatures, plus detection aimed at internal scanning.

When the engagement saw the event happen, name the log itself (``the app's error log records the SQL parser exception with the payload``). When it did not, infer from the class and label the result as inferred.

## What Detection Does to Severity

- Undetectable and attacker-reachable is the worst pairing, because dwell time has no ceiling. Say so in the impact wording and reflect it in CVSS confidence. Do not let it inflate the technical score.
- Loud and caught immediately is a real but short window. Describe it that way; do not imply persistence.
- A rule that alerts on the QUIET probe while staying silent on the exploitation path is a finding of its own: a detection gap.

## Recording It Without Touching the Schema

The detection angle takes one line inside the finding's description or impact (``Detection: <sensor> records <event>; no current rule alerts on it``), and the defensive angle opens the remediation field. No schema change is needed, and the pairing still reaches every reader of the report.

Both lines stay short, so the proof keeps its room. A finding whose sensor cannot be named states that plainly, and that sentence still counts as the deliverable.
