---
name: evidence-discipline
description: Anchor every finding to proof a stranger can rerun, hold observation apart from inference, and log dead ends honestly
---

# Evidence Discipline

Every finding you file is a claim, and a claim only counts when a stranger can reproduce it. Assume each one is false until the material described below exists.

## What each claim carries

For every candidate issue, capture:

- **Input**: exactly what you sent, byte for byte. The method, path, headers, and body; or the command together with its arguments.
- **Result**: the status code, the headers that matter, a body excerpt, an exit code, or file content.
- **Replay**: the shortest sequence that lands the same outcome a second time.
- **Boundary**: the host and path you were authorized for. Never a neighbouring service.

Until that material exists, what you are holding is a hypothesis. A hypothesis is not a finding.

## Seen versus concluded

Your notes keep the two visibly apart:

- `observed:` what the target literally answered.
- `inferred:` your interpretation, plus the assumption it rests on.
- `not tested:` the test that would raise confidence.

Guarded wording matters here: deduced impact must not slide into the seen column from one turn to the next.

## Dead ends are data too

Record the surfaces you exercised and dismissed, together with the evidence that dismissed them. A bare "no issue here" backed by no test describes a surface nobody examined, not a clean one. Say explicitly which of the two you mean.

## Leaving a surface

Walk away on any of these:

- the hypothesis holds up and the replay repeats;
- the hypothesis breaks under a control you can name; or
- the remaining test would cross the authorized boundary or spend budget you do not have.

Scope never stretches to make a finding read as more severe.
