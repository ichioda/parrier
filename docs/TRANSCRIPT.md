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
- Instruction delivery state: the operator's message carries a tiny status
  dot — `○ queued` → `● delivered` (when the model call drains it). No extra
  system line.

## 2. Messages (the look)

- Hanging-indent **rail**: a thin vertical guide `▎` in the agent's color runs
  from the header through the body — a visual thread per turn. Blank line
  BETWEEN turns only, never inside.
- Header: `lead` bold accent + `· orchestrator` dim, same line. No timestamps,
  no model names in chat (rail has them).
- Body: soft-wrap at content width minus rail; paragraphs separated by a
  single blank; monospace for code/identifiers the agent emits (heuristic:
  backticks/paths/URLs).
- Operator: accent left border + slight right offset + `●` delivery dot.
- Severity colors reserved for findings exclusively.

## 3. Tool calls — three tiers + grouping

- **Collapsed (default)**: `▸ frida_spawn_hook · 4.2s ✓` — name, duration,
  status glyph. NOTHING else inline (arg summaries were the clutter).
- **Active**: `◐ frida_spawn_hook … 7s` spinner, elapsed ticking.
- **Expanded (click/Enter)**: pretty block —
  header `frida_spawn_hook · lead · ✓ 4.2s`
  args as KV rows (script → `JS · 42 lines · #a3f1c2`, command → monospace
  `$ …`, package → id), then result panel: first ~3 lines of summary
  (trimmed), full JSON only in a nested `raw ⌄` fold at the bottom.
- **Sequences**: N consecutive calls of the same tool collapse into
  `▸ frida_spawn_hook ×12 · last ✓ 4.2s · ⌄`; expand shows the per-call list
  (each individually expandable). This kills iteration walls.
- Orphan results (no call) render as `✓ <tool> (orphan result)`.

## 4. Thinking / activity

One **activity row** pinned at the bottom of the transcript while anything is
in flight: `⠋ thinking · 34s · frida_spawn_hook` — braille 100ms, slow
opacity breathing, disappears the moment the message lands. Never a message,
never fake content. When idle: row absent.

## 5. Findings — the only interrupt-grade element

Full-width card: colored left border by severity, `▲ HIGH` badge + bold
title + one-line evidence excerpt; expand for the full record (evidence, PoC,
remediation). One-shot flash on arrival (existing), then static.

## 6. Density toggle

`ctrl+t` compact ⇄ comfortable. Compact: no durations, no role in header,
grouped tools one glyph. Comfortable (default): as specced.

## Wireframe

```
│ ▎lead · orchestrator
│ ▎React Native com Hermes detectado. Vou capturar o OkHttp
│ ▎primeiro e depois puxar o APK pro estático.
│
   ▸ frida_spawn_hook ×12              ✓ 4.2s  ⌄
   ▸ exec_command                      ✓ 1.1s
│
│ ▎lead · orchestrator
│ ▎Hosts de API capturados: api-dc-rchlo-prd…
│
┌ ▲ HIGH ─────────────────────────────────────────┐
│ Verificação client-side-only do segredo         │
└─────────────────────────────────────────────────┘
  ⠋ thinking · 34s
──────────────────────────────────────────────────────────
❯ clone o fluxo de login                        ● delivered
```

## Implementation notes

- render.go: line model gains kind=lane (operator/assistant/finding/tool/
  activity) — the transcript viewport renders lanes only; system events feed
  the ticker state, not lines.
- eventstate: group consecutive same-tool rows (bounded groups of 20).
- Delivery dot: instruction queued (operator line) → drained (QueueInstruction
  take) — the take is observable in controller state.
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
