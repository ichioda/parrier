---
name: evidence_artifacts
description: Rules for evidence handling — capture raw output to disk before parsing, name artifacts with a timestamp, mark non-destructive PoCs with canaries, and tie findings to request ids and files rather than retyping anything from memory
---

# Evidence Artifacts

How strong a finding can be is capped by the trail behind it. A report cites a file and a request id. Prose with no artifact under it is a lead, nothing more. The standard that trail has to meet is below.

## Save Before You Parse

- Output lands in a file before anything reads it. Parsing and summarizing come after. Scrollback the next command will erase is not a place to work.
- One clean capture beats five noisy ones. Make the condition happen once, save it, and work from the saved copy.
- When a tool offers structured output (`-of json -o <file>`, `--json`, YAML exports), use it. Later steps can then parse deterministically.

## Naming Artifacts

```
{tool}_{target-slug}_{YYYYMMDD-HHMMSS}.{ext}
```

So you get names such as ``nmap_blog-acme-com_20261020-143210.xml`` and ``curl_api-orders_id-enum_20261020-143540.txt``. The slug ties the file to one host or path; the timestamp orders the trail. Files stay in the run workspace, and both findings and reports name the file they used. Pasting a blob and calling it a reference does not shift the work of finding its source onto the reader.

## Canary Markers for Non-Destructive PoCs

Certain proofs cannot show execution or injection without first creating or changing something:

- On any surface the target or its users can see, choose a value that is **unique yet unremarkable**: a name, amount, or string shaped exactly like the app's own data, with an unguessable fragment recorded off-target.
- Keep the mechanical, self-identifying form (``poc_<timestamp>``) for artifacts only the engagement sees: workspace filenames, ledger rows, notes, header values the target neither stores nor displays.
- Target-visible identity and content never carry an obvious security-test name. Keep ``pentest``, ``test``, ``poc``, ``sqli`` and ``admin-test`` out of usernames, display names, email local parts, uploaded filenames, ticket subjects, comment bodies, org or project names: anything, in short, that reaches another user's inbox or a defender's alert queue. A defender who reads ``poc_1712.jpg`` learns a test happened. A believable invoice name teaches them nothing, and the off-target mapping still credits the object to this run.
- ``pentest_01@gmail.com`` in a registration form is the canonical violation: the app, its mail pipeline, and every system downstream all learn about the test at once. Where a surface demands identity data, invent a complete fictional persona that reads as a real user of *this* app: locale-appropriate name, plausible email, coherent profile fields. Only the ledger gets the canary fragment. The fiction may look real; it must trace to nobody on the engagement side. Nothing of the operator or the machine rides along: real names, emails, phones, usernames, hostnames, local IPs, local paths, or metadata the operator's machine stamps on uploads (document author fields, EXIF). Any one of those turns a plausible persona into a signed confession.
- The engagement's own identity stays out of target-visible channels as well. No operator, agent, or firm names. No pentester contact email or phone. No tool-default User-Agent strings that name the tooling. Not in form fields, signatures, uploaded file metadata, ticket replies, or support chats. The target hears that a test is running through the engagement's official channels only, never through a leaked identity.
- That mapping (canary value to run, agent, surface, timestamp) goes in the run's notes or ledger, and none of those leave the workspace. Attribution lives there, not in the visible string.
- When the engagement hands you an approved persona or test identity, or its rules require identifiable traffic (some ROEs and bug-bounty programs do), use it rather than inventing one, and name created objects inside its convention.
- Prefer proofs that read over proofs that write. Demonstrate access without altering state: read a file you should not reach, or echo the canary into a response you can read back.
- Where a write cannot be avoided (file upload tests, SSTI writes), write the canary, log it in the mutation ledger, read it back in-band, and delete it only when deletion is safe and non-destructive.

## Mutation Ledger

Every action that creates, changes, or deletes target state gets a ledger row **when you act**, never at report time. Accounts, files, config, credentials, DNS records, network rules, database rows, queued jobs, shares, and integrations all fall inside that. Rebuild the list from memory and the report misstates what the engagement left behind.

Rows collect in one file per run (``mutations.md``, beside the artifacts), and each row carries a stable id:

```
| id | time | surface | object | action | pre-state | backup | rollback owner | rollback status | notes |
```

- **surface / object**: host plus path, account, record id, DNS name. Specific enough for another agent to locate it unaided.
- **action**: created / modified / deleted / grant / revoke, plus the substance of the change (``role: viewer → admin``).
- **pre-state**: the value before the change, or a hash or artifact standing in for it. Without it, restoration is guesswork.
- **backup**: the artifact path or export taken *before* the write, such as a row dump, a config copy, or an ACL listing. Take it up front: "I can retype it" is not a backup.
- **rollback owner / status**: the person accountable for restoration, plus one of ``restored``, ``not_needed``, ``left_in_place``, ``blocked``. A row without an owner never gets restored.
- **notes**: the off-target canary mapping, and anything the next agent needs before touching that object.

Even small items take rows: accounts and identities, uploaded and downloaded files, configuration and feature flags, credentials and tokens created or rotated, DNS and network rules, data rows and records, queued and background jobs, shares and permissions, OAuth grants and API keys.

## Rollback Is Best-Effort; Honesty Is Not

Restoration is best-effort by design, which rules out cleanup that is unsafe in itself. Never delete a record you no longer own, remove a row another agent's finding rests on, revert a config its owner has changed since, or run destructive commands to tidy a test artifact away. A blocked rollback is an outcome you may accept. An unmentioned one is not.

## What Remains Modified

The report closes with what the engagement left behind:

- One line for every ledger row not marked ``restored``: object, action, and why it stays (``left_in_place`` / ``blocked`` / ``not_needed``, with the reason).
- Each credit, token, or role grant created for testing, and whether it was revoked.
- Each canary value still sitting on a target-visible surface, and exactly where.
- "No remaining modifications" is a claim the ledger has to support. Write it only when every row reads ``restored`` or ``not_needed``.

## The Chain of Evidence

Every filed finding links three things:

1. **The request(s)**: proxy request ids from `proxy_list_requests` / `proxy_view_request`, cited by id and never paraphrased.
2. **The artifact(s)**: saved raw output plus any decode or reproduction script, named by filename. A reproduction script is evidence in its own right, because the reader can rerun it.
3. **The interpretation**: what the artifacts establish together, stated once, with the negative control that rules out coincidence (the same request shape without the payload does NOT produce the effect).

## Copy Values, Never Recite Them

- Flags, tokens, and response snippets come from saved artifacts, not memory. Recall is where keys and flags quietly go wrong.
- An exact string in a report (a recovered secret, a flag) arrives with its byte length and any trailing whitespace. The value came from a file, so quote that file.
