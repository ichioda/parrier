---
name: capability_primitives
description: Turn each verified fact into a capability record paired with its constraints, join those records across domains through typed relations and preconditions, and refuse any impact statement the saved evidence cannot carry
---

# Capability Primitives

"Vulnerable" is a conclusion, not something you verified. The verified form reads: I did X to Y, conditions C held, artifact E proves it. Capability, object, constraint, evidence: those four parts are the atom, and every conclusion you reach later is assembled out of atoms. Leave them out and the write-up jumps to an impact no reader can check independently.

## The Record

One record per verified fact:

```
capability: <action verb + object>     e.g. read arbitrary file on app host
domain:     web | dns | cloud | identity | network | host | ci | data | client
constraints:
  - <what must be true for the action to work>
evidence:
  - <artifact filename + proxy request id / file:line>
observed:   <exactly what happened, quoted from the artifact>
not_granted: <what this does NOT give you, stated explicitly>
status:     hypothesis | confirmed | deprecated
```

Write `capability` as a verb plus the object it acts on, never a class name. "SSRF" names a mechanism. What you actually hold is the power to make the app server issue a GET toward a host and port of the attacker's choosing and hand the body back. Then comes `not_granted`, the line that keeps the next agent honest: a metadata token does not buy an account, one readable file is not code execution, and an admin panel behind an IP allowlist grants no administrative access.

## Constraints Belong Inside the Capability

Preconditions live in the record, not in a paragraph three sections further down. A capability that works only when unauthenticated, only from inside the VPC, only against the second request, or only on a file the app already reads is a narrower capability, and the narrower version is what you file.

Run these classes over every record:

- **Identity**: anonymous, any logged-in user, one role, one tenant, one named account.
- **Reachability**: public internet, VPC interior, same host only, a live session required, or the victim must act first.
- **Encoding and parsing**: a required content type, charset, or parameter slot, or a parser that genuinely consumes the value.
- **State and timing**: an empty cart, a pending order, a warm cache, an open race window.
- **Rate and volume**: once only, on every request, or dead after N attempts.
- **Blast radius**: a single object, a family of them, or all of them.

Where a constraint is unknown, write the literal string `unknown` and read the record at its narrowest. Unknown is a status, not permission to assume the best case.

## Joining Domains

A chain is a graph, not a narrative. Capabilities are nodes, relations are edges, and each edge brings a precondition of its own.

| relation | meaning |
|---|---|
| `enables` | A supplies an input or position B needs, and B still requires its own test |
| `leads_to` | A was observed producing B in one session, with evidence captured at both ends |
| `depends_on` | B holds only while A does; retire A and B's route disappears |
| `analogous_to` | the same primitive against another surface: a lead, never a proven hop |

Rules:

- **A hop you can claim is a hop you proved.** A graph running file read to credential theft to cloud admin needs three artifacts. One artifact plus two conditionals does not pass. Untested hops stay at `hypothesis` and out of the impact text.
- **Only the environment you observed counts.** "Perhaps the instance role was overprivileged" is speculation. Read the policy or record that you did not.
- **No silent domain jumps.** Moving from web to cloud, or host to identity, changes who inherits the consequence. Name the domain the artifact came from, and name the domain you extrapolated into.
- **The chain ends where the evidence ends.** That may be a confirmed first hop and a single named lead. Say exactly that and stop.

Shape of an example, one artifact per line:

```
cap: fetch attacker URL from app server          [confirmed: req 105]
  enables -> read cloud metadata from app host   [hypothesis: IMDS reachable?]
    enables -> assume instance role              [hypothesis]
      enables -> read bucket listing             [hypothesis]
```

Only the confirmed line bears on the finding. Everything below it is a ranked list of things to try. Calling that list impact would be fiction.

## Promotion Requires Evidence and Stated Preconditions

Four gates stand between a record and `confirmed`:

1. **The effect was observed**: file contents, a response body, a changed row, a new principal. Not a symptom of the effect.
2. **An artifact exists on disk and the record points at it** (see `analysis/evidence_artifacts`). Cite your recollection and the capability stays `hypothesis`.
3. **The negative control is written down.** The same request with the payload removed produces no effect.
4. **Every constraint appears**, the shrinking ones included.

A proof that changes nothing outranks one that changes state, without exception. Where only a write can show the effect, use the smallest reversible write that demonstrates it, and put the mutation in the ledger.

## Impact Claims Need Demonstrated Scale

Impact is what you demonstrated, sized the way you demonstrated it.

- Reading one file does not become "filesystem read". Name the file and state whether the attacker chose its path.
- One tenant's row is not cross-tenant exposure. That claim needs a second tenant's row, actually read and cited.
- Credentials are not accounts. A token you never used is a capability you never exercised.
- Behaviour on staging or a lab host says nothing about production, and an internal-only test says nothing about internet exposure.
- Any leap beyond the evidence goes into `severity_change_conditions` as the evidence that would license the larger claim. It never appears in the impact paragraph as though it were settled.

## Writing Records Other Agents Can Consume

- **Shared notes.** One capability per note, or one table row per capability inside a chain note, tagged with domain and object, so `list_notes(search="metadata")` surfaces the fact rather than a wall of prose.
- **Coverage.** The surface that produced a capability records the outcome there, with the artifact reference in `evidence`.
- **Reports.** The impact paragraph restates confirmed capabilities alongside their constraints and lists unconfirmed hops separately.

Retire records; never erase them. When later work refutes a capability, flip it to `deprecated` and name what refuted it, so the next agent does not spend budget proving the same dead end a second time.
