# Chat control and chat page consistency

**Status:** in-progress
**Date:** 2026-12-03
**Owner:** george
**Plan:** docs/superpowers/plans/2026-12-03-chat-control.md

## Why

The chat page study (published 2026-12-03) found that the operator cannot
reliably talk to a running scan. Lead messages are queued where the lead never
reads them, a stale decision freezes the control channel or approves a request
nobody saw, the delivery dot shows "delivered" for messages that were not, and
ordinary typing can trigger approvals, pauses or deletion. The page also drifts
from its own render spec (`docs/TRANSCRIPT.md`) and from itself in wording,
glyphs and number formats. Operators steer pentests through this page: it
must never lose a message, never act on a key they meant as text, and never
claim something happened that did not.

## Goals

1. Every operator message reaches the targeted agent's next model call, and the
   chat says "delivered" only after the engine reports that it was read.
2. A decision answer acts only on the request whose id it names; stale or
   duplicate answers are dropped with a notice and never block other controls.
3. Pause, resume and interrupt scoped to one agent affect only that agent.
4. Typing text never triggers an action: unknown `/words` are sent as text,
   and single-key shortcuts (y, n, 1–9, x) only arm an action that Enter confirms.
5. A finished run, a replay and an agent chat each show only the keys and
   wording that work there.
6. One format per quantity (cost, tokens, durations, turns), one glyph per state,
   one word per action, and a keymap that lists every key.
7. `docs/TRANSCRIPT.md`, `docs/EVENTS.md`, the README and the console guide
   describe what the code does.

## Non-goals

- Changing the agent architecture (lead loop, workers as tools, TurnLoop).
- New console features beyond those needed to fix the findings.
- Redesigning the look: colours, layout and the rail stay as they are.

## Anti-goals

- A fix that makes approvals slower than two keys (y, enter).
- Any change that lets an action fire without the operator's intent.
- Delivery state that claims more than the engine reported.

## Constraints

- Event contract v2 changes stay additive (`docs/EVENTS.md`): one new event,
  `instruction_delivered`; one tightened rule (decision ids must match).
- Tests stay hermetic; `make check` stays green.
- No new dependencies.

## Approaches

| Approach | Trade-off |
| --- | --- |
| A. Fix lead delivery by pushing every lead message with preempt into the TurnLoop | Smallest diff, but preempt restarts the lead's turn on every message and depends on TurnLoop internals |
| B. Queue lead messages in the controller, drained by the lead's model gate like worker steers, and emit `instruction_delivered` from the gate | One delivery path for every agent, gives the TUI a real delivery signal; one new event |
| C. Keep the TUI-side proxy and only relabel the dot "sent" | No engine change, but messages are still lost |

**Chosen:** B. It fixes the loss and gives the delivery dot a truthful source.

For typing safety, **armed keys** (a shortcut selects, Enter confirms, any other
key turns it into text) beat both modifier chords (slower approvals) and
focus-only shortcuts (invisible mode).

## Design

### Engine (`internal/agent`, `internal/events`)

- **Decisions.** `decisionCh` gets a buffer of 16 and `serveLeadControl` sends
  without blocking (full buffer: drop with notice). The run loop accepts an item
  only if `LeadLoop.HasPending(id)`; otherwise it emits a notice and keeps
  waiting. `resolveDecision` no longer falls back to "the only pending request":
  the id must match.
- **Lead messages.** A lead-addressed steer (`instruction` without agent, or
  `steer` to `lead`) is queued with `ctrl.QueueInstructionFor("lead", text)`.
  With `interrupt:true`, the lead's in-flight model call is also cancelled
  (`Controller.InterruptFor(agent) int`) so the next call carries the message.
- **Worker messages.** `interrupt:true` also cancels that worker's in-flight call.
  A steer to a worker that is not running is refused with the existing
  "not delivered" notice.
- **Scoped pause and resume.** `pause`/`resume` with `agent` call
  `PauseAgent`/`ResumeAgent(agent)`; without `agent` they act on the run.
- **Delivery event.** When a model gate drains operator text (controller queue
  and inbox) into a request it emits
  `{"type":"instruction_delivered","agent":"<name>","count":N}`. The drain happens
  after the turn and budget checks, so a refused call does not swallow a steer,
  and the drained text stays in the agent's history for later calls.

### Console (`internal/tui`)

- Echoes are added only after the send succeeds. The dot flips on
  `instruction_delivered`, oldest first per agent (no agent = lead). The
  turn-count proxy is removed. The echo reads `○ queued` and `● delivered`.
- Unknown `/word` drafts are sent as an instruction. `/btw` requires `@agent`;
  `/steer`, `/stop-agent` and `/extend-worker` check names against the roster.
  Multi-line text after the agent name is kept verbatim. A tab after the
  command name works like a space.
- y, n, 1–9 (decisions) and x (pause the selected agent) on an empty box
  arm the action and show "enter confirms"; Enter fires it, any other key
  disarms it and is typed as text. Free-form answers only come from the chat of
  the agent that asked (or the lead's chat for the lead).
- Esc in an agent chat only returns to the lead's chat.
- Finished run: footer `e extend · n new run · v artifacts · q quit · ? keys`,
  placeholder `run finished · e extends it with a next step`, esc and ctrl+s inert.
  Agent chat: placeholder `message <agent>…`, footer
  `enter sends to <agent> · x pause agent · esc back to lead · ? keys`.
  Replay: card keys in the live order, no hints for keys replay swallows.
- Formats: one cost helper (`$%.2f`, `$%.4f` below $0.01), one token helper,
  `formatDuration` for every clock, "1 turn"/"N turns". Header and card
  turns count the lead's model turns. The card takes input, cached and cache-hit
  values from `run_finished` totals when present. The rail's `(1)` becomes `1 finding`.
- Transcript: tool rows lose the double space and doubled ellipsis; a thought and
  its answer share one header; one activity-row format; a finding row opens its
  detail on Enter or click; the decision banner states tool and risk once.
- Words and glyphs: "pause agent" (x), "cancel call" (`/stop-agent`), "stop run"
  (ctrl+s, `/seize`); paused is `❚❚` everywhere; the keymap lists x, space,
  Enter on a rail row and `/btw`; command descriptions say what the command does.

### Docs

`docs/TRANSCRIPT.md` is updated where the code is the better design: verb-first
tool rows with arguments, the braille spinner, one-line finding rows, grouping
in render (3 to 99), severity colours shared with error and warning verdicts.

## Left to the builder

Exact notice wording beyond the strings fixed above, helper names inside the
TUI, and test fixtures.

## Verification

Each change lands with a test that fails before it: engine tests for decisions,
delivery, scoped pause and the delivery event; TUI tests for echo timing, armed
keys, slash parsing, footers and formats. `make check` passes.

## Compatibility

An orchestrator that sent decisions without an id relied on the single-pending
fallback; it must now send the id (the TUI always does). `instruction_delivered`
is additive. Run artifacts are unchanged.
