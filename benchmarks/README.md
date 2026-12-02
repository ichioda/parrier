# Scripted benchmark fixtures

These fixtures are **synthetic regression inputs**, not real-world
vulnerabilities or evidence of solve-rate. Each `Replies` entry is served by an
in-process fake OpenAI-compatible provider; no LLM or target is contacted.

Run the checked baseline:

```bash
go run ./cmd/parrier-bench \
  --fixtures benchmarks/fixtures/scripted.json \
  --modes lite,standard,high --compaction on,off \
  --baseline benchmarks/scoreboard.json
```

`benchmarks/scoreboard.json` records resolved objectives, fixture-truth
precision/recall, tokens, cost, wall time, terminal completeness, and artifact
validity. Wall time is informational; baseline checks use deterministic
metrics and a 2% cost tolerance.

To add a fixture, include a unique `name`, `target`, `objective`, scripted
`replies`, and optional `truth` entries (`title`, `endpoint`, `cwe`, `cve`,
`class`). Regenerate the baseline deliberately after reviewing scoreboard
changes.

Every confirmed finding at severity medium+ must reach a `record_impact`
(`proven` or `not_exploitable`) before `finish_scan` will succeed — this is
the engine's recall-v1 impact gate, not a benchmark rule. A scripted fixture
whose `record_finding` severity is `medium`/`high`/`critical` needs a
`record_impact` reply in its script, or the run ends `text_only_stop` once the
script is exhausted trying to recover from the blocked `finish_scan`.

## Class, lead, and impact metrics (additive)

Every scoreboard (`scripted.json`'s runs, the live scoreboard, and any
scoreboard written by a future variant) now additionally reports, per entry
and aggregated at `summary`:

- **`lead_count`** — the run's `leads.json` length (open, unconfirmed
  findings). Leads **never** count toward `true_positives`, `false_positives`,
  `precision`, or `recall` — those are read from `vulnerabilities.json`, which
  by construction only ever holds confirmed findings (see
  `report.WriteLeads` / the lifecycle's confirmed-vs-lead split). A lead that
  is later promoted via `confirm_finding` moves into the confirmed count on
  the run where it was confirmed, not before.
- **`impact_eligible_count` / `impact_proven_count` / `impact_proven_rate`** —
  of the confirmed findings at severity medium+, how many have
  `impact_status: proven`. Impact status is purely informational here: it is
  reported alongside recall/precision but never changes them (a finding with
  `impact_status: not_exploitable` or `unproven` still counts as a normal TP
  if it matches truth).
- **`cost_per_confirmed_usd`** — run cost ÷ confirmed-finding count.
- **`class_hits` / `cost_per_class_hit_usd`** — the number of distinct
  vulnerability classes (see below) with at least one matched finding, and
  cost divided by that count.
- **`by_class`** — one row per vulnerability class seen in either the
  fixture's truth or the run's confirmed findings: `truth_count`, `matched`,
  `findings_in_class`, `recall` (`matched / truth_count`), `precision`
  (`matched / findings_in_class`). These use the same finding-count
  convention as the pre-existing overall `recall`/`precision` (a count of
  confirmed findings that hit truth, not a count of truth entries), so, like
  the overall figures, class recall can exceed 1.0 if more than one finding
  matches the same truth entry.

**Class derivation and the match rule.** A truth entry's class is its
explicit `"class"` field if set, otherwise it's derived from `cwe` via a
small built-in CWE→class map (e.g. CWE-89 → `sqli`, CWE-79 → `xss`), otherwise
`"dependency"` when only a `cve` is set, otherwise unresolved (`""`, excluded
from the class table). A confirmed finding's class is derived the same way
from its own `cwe`/`cve` fields — there is no separate "class" field on
`Finding`; the benchmark derives it purely for scoring. A confirmed finding
counts as a truth hit (TP) when **either**: the pre-existing rule matches
(every truth field that's set — `title`/`endpoint`/`cwe`/`cve` — matches the
finding), **or** the finding's derived class equals the truth's class **and**
the endpoint matches. The second branch exists so a fixture can credit class
recall without forcing exact title wording; it never fires for a truth entry
with no resolvable class or no endpoint. Note that a truth entry can set an
explicit `class` that intentionally does *not* follow from its `cwe`/`cve`
(e.g. `scripted-dependency`'s truth is `class: "dependency"` but the
resulting finding is tagged `CWE-20`, which derives to `input-validation`) —
the overall TP still matches via title/cve, but the class table will
correctly show 0 matched for `dependency` and a `findings_in_class` entry
under `input-validation` instead. That's the class table doing its job:
surfacing a classification mismatch, not a bug.

These metrics render as an always-on additive Markdown table (no CLI flag
needed) and are present in the JSON scoreboard (`--json`) under
`summary.*` and each entry. They are purely additive: a scoreboard file
written before this feature existed has no `lead_count`/`by_class`/etc.
fields and loads fine, reading them as zero values.

## Live scoreboard (separate)

The live benchmark is a different scoreboard (`benchmarks/live_scoreboard.json`,
schema `parrier/live-benchmark/v1`) and requires explicit authorization:

```bash
# Local controlled fixture only (a real local HTTP server with an injection flaw,
# exercised through the engine's real http_request tool).
go run ./cmd/parrier-bench --authorize-live-targets --modes lite \
  --live-scoreboard benchmarks/live_scoreboard.json \
  --live-baseline benchmarks/live_scoreboard.json

# Operator-supplied target you are actually authorized to test. Loopback/private
# only by default; external hosts need --allow-external-live-targets.
go run ./cmd/parrier-bench --authorize-live-targets \
  --live-target http://127.0.0.1:8080/ --modes lite

# Use the configured real model rather than the deterministic scripted model.
go run ./cmd/parrier-bench --authorize-live-targets --live-model \
  --live-target http://127.0.0.1:8080/
```

`--live-target` without `--authorize-live-targets` is refused. Each entry
records the target kind (`local_controlled`/`operator_supplied`), resolved
objective, fixture-truth precision/recall, real `http_request` dispatches, and
fixture request hits. The local fixture proves the engine's tool/model/report
boundary works; it does not claim general solve parity. The checked-in baseline
was generated with the scripted model against the local fixture only.

## Harness ablations (run quality, not wiring)

The scripted bench proves plumbing. To measure how much each harness feature
changes run quality, run the grid against a real model on the two local
controlled fixtures (`local-controlled` SQLi, and `local-multistep`: a
surface-level debug leak plus an admin API reachable only with the token that
leak exposes, with a clean decoy). Both are loopback `httptest` servers; the
`--authorize-live-targets` guard is unchanged.

```bash
go run ./cmd/parrier-bench --authorize-live-targets --live-model \
  --modes standard \
  --harness baseline,full,-state,-loop,-review,+sessions,+toolmask,+lessons \
  --trials 5 --live-scoreboard /tmp/ablation.json
```

- `--harness` variants: `baseline` (StateBlock, LoopDetect, RequireReview,
  Sessions, ToolMask, Lessons all off), `full` (shipped defaults), and
  single-flag ablations of `full`: `-state`, `-loop`, `-review`, `+sessions`,
  `+toolmask`, `+lessons`. Compaction is a separate axis (`--compaction`).
- `--trials N` repeats every cell. Output reports per-cell mean milestone score
  and cost, `pass@k` (any trial resolved) and `pass^k` (every trial resolved).
  One trial of an LLM run is an anecdote; use at least 5.
- The side-by-side table gives, per variant: resolved rate, precision, recall,
  milestone score, open `needs_follow_up` rows at the end, finish-reason mix
  (`completed`, `max_turns`, `budget_cap`, `text_only_stop`), and mean cost.
- Per entry, depth metrics are read from run artifacts: follow-ups created,
  resolved (later closed on different evidence), still open, re-closes,
  `review_scan` count, and reviewed/unreviewed findings (only if the finding
  carries a `reviewed` field (read-only reviewer pass, not reproduction)).
- Fixtures may declare optional `milestones`: `[{"name","match"}]`, regexps
  matched against the run's `vulnerabilities.json`, `coverage.json` and
  `events.ndjson` (raw JSON text; so match finding text, not just attempted
  payloads). Score = hit/total, recorded as `milestones_hit`.

Baseline keys are `fixture/mode/compaction[/variant]`. A missing `variant` (old
scoreboard files) is read as `full`, and `full` adds no key suffix, so existing
`scoreboard.json` and `live_scoreboard.json` stay valid; other variants are
keyed with a `/<variant>` suffix.

**Always disclose the harness variant (and trial count, model, compaction) with
any score.** The same model scores very differently with and without the state
block, loop detection and review gate, so a number without its variant is not
comparable. Scripted-model results are regression signals only; they say
nothing about real-model quality.
