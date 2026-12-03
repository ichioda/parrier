# Transcript v2 — chat-first render spec

The transcript is a CONVERSATION, not a log. Three lanes only: operator,
assistant, findings. Everything else is machinery and gets out of the chat.

## 1. System noise policy (the explicit complaint)

Control notices, engine noise, sandbox swap notices, pause/resume/seize acks,
"applied N instructions", usage updates — NONE of these get chat lines.

- A **status ticker** line sits directly under the header: latest system
  notice only, dim, single line (`⌁ sandbox: android image active`), fades
  after ~10s to just `⌁` (click / `!` reopens).
- `!` (or ticker click) opens the **system drawer**: chronological log with
  seq numbers, esc closes. The chat stream never contains them.
- Instruction delivery state: the operator's message carries a status dot —
  `○ queued` until the engine reports `instruction_delivered` for its target
  (a model call read it), then `● delivered`. No extra system line.

## 2. Messages (the look)

- Hanging-indent **rail**: a thin vertical guide `▎` in the agent's color runs
  from the header through the body — a visual thread per turn. Blank line
  BETWEEN turns only, never inside.
- Header: `lead` bold accent + `· orchestrator` dim, same line. No timestamps,
  no model names in chat (rail has them).
- Body: soft-wrap at content width minus rail; paragraphs separated by a
  single blank; monospace for code/identifiers the agent emits (heuristic:
  backticks/paths/URLs).
- Operator: `you` header on the accent rail, with the delivery dot after it
  (`○ queued` / `● delivered`). A message aimed at an agent names it: `you → recon`.
- Severity colours belong to findings only, and they are the verdict colours:
  `critical` uses the error colour, `medium` the warning colour, `high`, `low`
  and `info` their own tones.

## 3. Tool calls — three tiers + grouping

Each row reads as an action: a verb and the one argument it acted on
(`run nmap -sV host`, `GET https://…`, `frida spawn hook`). The raw tool name
appears only in the expanded header. Verb and argument are separated by one space.

- **Collapsed (default)**: `▸ run nmap -sV host · 4.2s ✓` — verb and argument,
  duration, status glyph. Nothing else inline.
- **Active**: `⠋ run nmap -sV host … 7s` — braille spinner (10 frames, one every
  100ms), elapsed clock. Compact density drops the clock and keeps the `…`.
- **Expanded (click/Enter)**: header `run (exec_command) · lead · ✓ 4.2s`;
  argument rows as `key → value` (script → `JS · 42 lines · #a3f1c2`, command →
  monospace `$ …`); an `── output ──` block with the first ~3 non-empty lines of
  the result; full JSON only in a nested `raw ⌄` fold at the bottom.
- **Sequences**: 3 to 99 consecutive settled calls of the same tool collapse into
  `▸ run ×12 · last ✓ 4.2s · ⌄`; expand shows the per-call rows, each
  individually expandable. Runs of one or two calls keep their own rows.
- Orphan results (no call) render as `✓ <verb> (orphan result)`.

## 4. Thinking / activity

One **activity row** shows while an agent is thinking: `◷ recon thinking 12s`,
the agent's name and a clock (`34s`, `2m05s`). The glyph follows the agent's
kind: `◉` lead, `⚖` reviewer, `◷` workers. It disappears the moment the message
lands. Never a message, never fake content. In an agent chat it shows only that
agent's thinking. When idle: row absent.

**Decision banner.** A waiting request shows in the status row above the box:
`⚠ <agent>/<tool> (<risk>): <question>  · y approve · n deny`, or the numbered
options with `1–9 answer`. The tool and the risk appear once: when the question
already names them, the banner leaves them out. `· +N more` counts the other
requests waiting.

## 5. Findings — the only interrupt-grade element

One row per finding: `▌ ▲ HIGH · title  agent`. The bar and the badge take the
severity colour; the title stays plain. The whole row flashes in its severity
colour for 600ms on arrival, then sits static. Enter or a click on the row opens
the full record (evidence, PoC, remediation).

## 6. Density toggle

`ctrl+t` compact ⇄ comfortable. Compact: no durations, no role in header,
grouped tools one glyph. Comfortable (default): as specced.

## Wireframe

```
│ ▎lead · orchestrator
│ ▎React Native com Hermes detectado. Vou capturar o OkHttp
│ ▎primeiro e depois puxar o APK pro estático.
│
   ▸ frida spawn hook ×12               ✓ 4.2s  ⌄
   ▸ run exec_command                  ✓ 1.1s
│
│ ▎lead · orchestrator
│ ▎Hosts de API capturados: api-dc-rchlo-prd…
│
  ▌ ▲ HIGH · Verificação client-side-only do segredo
  ◉ lead thinking 34s
──────────────────────────────────────────────────────────
❯ clone o fluxo de login                        ● delivered
```

## Implementation notes

- render.go: line model gains kind=lane (operator/assistant/finding/tool/
  activity) — the transcript viewport renders lanes only; system events feed
  the ticker state, not lines.
- render.go: sequence grouping (`minGroup` 3, `maxGroup` 99) runs over settled
  calls in the render, not in eventstate.
- Delivery dot: the echo is added after the send succeeds and flips when the
  engine's `instruction_delivered` event covers it (oldest first per target).
- Keep: follow/pill logic, expand model, mouse rects (retarget rows), replay
  view reuses all of it.

## 7. Foreground-only law (binding, overrides anything above)

NO background colors anywhere in the transcript (or the TUI at large):
- Zero cell fills, zero reverse-video (SGR 7) styling, zero bg gradients.
- Color lives ONLY in: text foreground, border characters, and glyphs
  (rail ▎, badges ▲, dots ●, spinners ⠋, box-drawing).
- Finding card = colored left border + colored badge TEXT, transparent body.
- Severity = colored text/border only. Expand blocks = dim border, no fill.
- Terminal's own caret (blink) is exempt — that's the OS cursor, not ours.
- Existing reverse-video usage in tests/components gets migrated to
  foreground styles in this remake.
