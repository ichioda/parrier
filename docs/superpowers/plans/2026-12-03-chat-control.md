# Chat control and chat page consistency: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Operator messages, decisions and controls on the chat page always do exactly what the operator meant, and the page reads consistently.

**Architecture:** The engine gets one delivery path: every operator message is queued in `events.Controller` and drained by the target agent's model gate, which emits `instruction_delivered`. Decisions are matched strictly by id through a buffered, non-blocking channel. The console flips delivery dots on the new event, arms single-key shortcuts instead of firing them, and unifies wording and formats.

**Tech Stack:** Go 1.27, Bubble Tea v2, lipgloss v2, Eino ADK.

**Spec:** `docs/superpowers/specs/2026-12-03-chat-control-design.md`

## Global Constraints

- Event contract v2 stays additive: the only new event is `instruction_delivered` with fields `agent` (string) and `count` (int).
- Decision ids must match a pending request; no single-pending fallback.
- Tests are hermetic (no `$HOME`, network, host tools, `$TMPDIR` length). Use existing helpers: `runningFixture`, `appendEvent`, `pipeSupervisor`, `readVerb`, `noVerb`, `teaKey` (in `internal/tui/running_test.go`).
- Typed key presses in TUI tests must carry text: `tea.KeyPressMsg{Code: c, Text: string(c)}`.
- Never edit `skills/`. No new dependencies.
- Exact strings fixed by the spec:
  - finished footer `e extend · n new run · v artifacts · q quit · ? keys`
  - finished placeholder `run finished · e extends it with a next step`
  - agent-chat placeholder `message <agent>…`, footer `enter sends to <agent> · x pause agent · esc back to lead · ? keys`
  - echo states `○ queued`, `● delivered`
- Each task ends with `go test ./internal/<pkg>/` green for the packages it touched, then a commit with a conventional message (`fix:`, `feat:`, `docs:`, `refactor:`) and the trailer `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus

1. A decision answered in the instant between `decision_requested` and the run loop's wait must still apply (buffered channel, not drop-if-not-waiting). Task 1 test `TestDecisionBeforeWaitStillApplies`.
2. Pressing y then Enter on an approval must still approve in two keys. Task 5 test `TestArmedApproveTwoKeys`.
3. A pasted multi-line `/steer recon …` payload keeps every newline and tab. Task 5 test `TestSteerKeepsMultilineVerbatim`.
4. A message to the lead sent while the run is paused is delivered after resume, and only once. Task 2 test `TestLeadMessageWhilePausedDeliveredOnce`.
5. An echo to an agent that never runs again stays `○ queued`; no other agent's activity flips it. Task 4 test `TestEchoIgnoresOtherAgentsDelivery`.

---

### Task 1: Strict, non-blocking decisions (engine)

**Files:**
- Modify: `internal/agent/lead_loop.go` (`resolveDecision` ~343; add `HasPending`)
- Modify: `internal/agent/run.go` (~1190 `decisionCh`, ~1210 wait loop)
- Modify: `internal/agent/interactive.go` (~149-162 `KindDecision`)
- Modify: `docs/EVENTS.md` (decision section: id must match a pending request)
- Test: `internal/agent/lead_loop_test.go`, `internal/agent/interactive_test.go`

**Interfaces:**
- Produces: `func (l *LeadLoop) HasPending(id string) bool`; `const decisionBuffer = 16` in `run.go`.

- [ ] **Step 1: Write failing tests**
  - `TestResolveDecisionRejectsUnmatchedID`: pending `{op-new}`; `resolveDecision(OperatorItem{ID:"op-old", Kind:KindDecision, Decision:"approve"})` returns `ok == false` and `op-new` is still pending.
  - `TestStaleDecisionDoesNotBlockControls`: run `serveLeadControl` with a `decisionCh` of capacity 16 that nobody reads; write `{"type":"decision","id":"op-stale","decision":"approve"}` then `{"type":"seize"}`; within 1s `ctrl.Seized()` is true.
  - `TestDecisionQueueFullIsDropped`: capacity-1 channel pre-filled; one more decision line produces a notice containing `decision ignored` and the serve loop still handles a following `pause` (`ctrl.Paused()` true).
  - `TestDecisionBeforeWaitStillApplies`: an item with a pending id placed in the buffered channel before the run loop's wait is consumed and applied (exercise the loop body you extract in Step 3).
- [ ] **Step 2: Run** `go test ./internal/agent/ -run 'Decision|StaleDecision' -count=1`. Expected: FAIL.
- [ ] **Step 3: Implement**
  - `resolveDecision`: return `ok=false` when `it.ID` is not in `l.pending`; delete the fallback branch and update its comment.
  - `HasPending(id)`: lock, check `l.pending[id]`.
  - `run.go`: `decisionCh := make(chan OperatorItem, decisionBuffer)`. In the wait loop, extract the per-item handling into `func awaitDecision(...)` or similar so it is testable. An item whose id is not pending emits notice `decision <id> ignored · no pending request with that id` (via the existing control notice path) and the loop keeps waiting without `Resume`.
  - `interactive.go`: `select { case decisionCh <- item: default: notice("decision " + item.ID + " ignored · too many queued answers") }`, removing the `ctx.Done()` branch.
  - `docs/EVENTS.md`: the decision command's `id` is required and must name a pending `decision_requested`; unmatched ids are ignored with a notice.
- [ ] **Step 4: Run** the same command. Expected: PASS. Then `go test ./internal/agent/ -count=1`. Expected: PASS.
- [ ] **Step 5: Commit** `fix(agent): match decisions by id and never block the control channel`.

### Task 2: One delivery path for lead and worker messages; scoped pause (engine)

**Files:**
- Modify: `internal/events/controller.go` (add `ResumeAgent`, `InterruptFor`)
- Modify: `internal/agent/interactive.go` (`KindPause`, `KindResume`, `KindSteer` branches; `controlLine.Interrupt` comment)
- Modify: `internal/agent/worker_registry.go` (`Steer` ~361)
- Modify: `docs/EVENTS.md` (steer/instruction delivery and scoped pause wording)
- Test: `internal/events/events_test.go`, `internal/agent/interactive_test.go`, `internal/agent/worker_registry_test.go`

**Interfaces:**
- Produces: `func (c *Controller) ResumeAgent(agent string)` (clears only `agentPaused[agent]`; emits no run status change); `func (c *Controller) InterruptFor(agent string) int` (exported wrapper over `cancelInFlightFor`, notice via `cancelledNotice("interrupt ["+agent+"]", n)` when n > 0).
- `WorkerRegistry.Steer(name, text string) bool` returns false when the worker is not running.

- [ ] **Step 1: Write failing tests**
  - `TestLeadSteerQueuedForLeadGate`: line `{"type":"instruction","text":"check reset flow"}` → `ctrl.TakeInstructionsFor("lead")` returns `["check reset flow"]`; `ctrl.TakeInstructionsFor("recon")` returned nothing beforehand.
  - `TestLeadSteerInterruptCancelsLeadCall`: register an in-flight lead call with `ctrl.RegisterFor(ctx, "lead")`; line `{"type":"steer","agent":"lead","text":"x","interrupt":true}` → that ctx is cancelled and the text is queued for lead.
  - `TestWorkerSteerInterruptCancelsWorkerCall`: same for a worker name, via the inbox.
  - `TestScopedPauseLeavesRunLive`: `{"type":"pause","agent":"recon"}` → `ctrl.Paused()` false, `GateFor(ctx,"recon")` blocks, `GateFor(ctx,"lead")` returns nil; `{"type":"resume","agent":"recon"}` → `GateFor(ctx,"recon")` returns nil.
  - `TestSteerToFinishedWorkerRefused`: a worker that has finished → `Steer` returns false, and the notice says `not delivered`.
  - `TestLeadMessageWhilePausedDeliveredOnce`: pause, send a lead instruction, resume; `TakeInstructionsFor("lead")` returns it exactly once and a second call returns nothing.
- [ ] **Step 2: Run** `go test ./internal/events/ ./internal/agent/ -run 'Steer|ScopedPause|LeadMessage' -count=1`. Expected: FAIL.
- [ ] **Step 3: Implement**
  - `KindSteer`: lead-targeted → `ctrl.QueueInstructionFor("lead", item.Text)`, plus `ctrl.InterruptFor("lead")` when `wantsPreempt(line)`; emit notice `steer queued for lead`. Worker → existing `Steer`, plus `ctrl.InterruptFor(item.Agent)` when interrupt. `lead.Push`/`PushWithPreempt` are no longer called for steers (leave the methods; resume still uses `Push` for decisions).
  - `KindPause`/`KindResume`: `item.Agent != ""` → `PauseAgent`/`ResumeAgent`; else the run-level call.
  - `Steer`: use the registry's existing liveness (in-flight invocation or background-running status) to refuse finished workers.
  - Rewrite the `Interrupt` field comment to describe the new behavior.
- [ ] **Step 4: Run** same command, then `go test ./internal/events/ ./internal/agent/ -count=1`. Expected: PASS.
- [ ] **Step 5: Commit** `fix(agent): deliver lead messages through the lead gate and scope pause to one agent`.

### Task 3: `instruction_delivered` event and safe draining (engine)

**Files:**
- Modify: `internal/events/event.go` (constructor + `Count` field if absent)
- Modify: `internal/agent/middleware.go` (`prepare` ~330; `Generate` ~191 ordering)
- Modify: `internal/agent/run.go`, `internal/agent/worker_factory.go`, `internal/agent/reviewer_eino.go` only if the gate's `emit` is not already set for every agent
- Modify: `docs/EVENTS.md` (event table row)
- Test: `internal/agent/middleware_test.go`, `internal/events/events_test.go`

**Interfaces:**
- Produces: `func NewInstructionDelivered(agent string, count int) *Event` with `Type: "instruction_delivered"`; JSON `{"type":"instruction_delivered","agent":"lead","count":1}`.

- [ ] **Step 1: Write failing tests**
  - `TestInstructionDeliveredMarshal`: marshals to exactly the JSON above inside the v2 envelope.
  - `TestGateEmitsDeliveredOnDrain`: gate with `agentID:"recon"`, one queued controller instruction and one inbox steer; one `Generate` emits one `instruction_delivered` with `agent:"recon"`, `count:2`; a second `Generate` with nothing queued emits none.
  - `TestRefusedCallKeepsSteer`: gate at its turn limit (or budget cap); `Generate` returns the limit error, and the inbox steer is still undrained; no `instruction_delivered` is emitted.
  - `TestDeliveredSteerStaysInHistory`: after a steer is drained in call 1, the request of call 2 still contains its text.
- [ ] **Step 2: Run** `go test ./internal/events/ ./internal/agent/ -run 'InstructionDelivered|GateEmits|RefusedCall|DeliveredSteer' -count=1`. Expected: FAIL.
- [ ] **Step 3: Implement**
  - In `Generate`/`Stream`, run the turn-limit and budget checks before `prepare`.
  - In `prepare`, count controller instructions plus inbox steers drained and call `g.emit(events.NewInstructionDelivered(g.agentID, n))` when n > 0 and `g.emit != nil`. Keep the existing `onApplied` call.
  - Persist the injected `[USER INSTRUCTION]` message so later calls keep it (builder's call: the gate's `history` or the agent's message state; the test decides).
  - Add the event row to `docs/EVENTS.md`: `instruction_delivered` | `agent`, `count` | emitted when a model call reads queued operator text.
- [ ] **Step 4: Run** same command, then `go test ./internal/agent/ ./internal/events/ -count=1`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(events): instruction_delivered from the model gate`.

### Task 4: Honest delivery dots and safe control writes (console)

**Files:**
- Modify: `internal/tui/eventstate.go` (handle `instruction_delivered`; snapshot field)
- Modify: `internal/tui/running.go` (`track` ~474, echo appends ~1523, ~1605, ~1696, ~1720)
- Modify: `internal/tui/render.go` (`echoBlock` ~791; `Echo` comment ~70)
- Modify: `internal/tui/supervisor.go` (`writeVerb` ~551)
- Test: `internal/tui/running_test.go`, `internal/tui/render_test.go`

**Interfaces:**
- Consumes: Task 3 event JSON.
- Produces: `Snapshot.Delivered map[string]int` (cumulative count per agent); `Echo.Turn` removed.

- [ ] **Step 1: Write failing tests**
  - `TestEchoDeliveredOnEvent`: send "a" and "b" to the lead; append `instruction_delivered{agent:"lead",count:1}` → "a" renders `● delivered`, "b" renders `○ queued`.
  - `TestEchoIgnoresOtherAgentsDelivery`: echo to `recon`; append `budget_updated` and `instruction_delivered{agent:"lead",count:5}` → still `○ queued`.
  - `TestFailedSendAddsNoEcho`: supervisor whose child is not running → no `you` row; the notice `child not running · instruction not sent` shows.
  - `TestWriteVerbTimesOut`: a supervisor whose stdin pipe nobody reads, filled until a write blocks → `writeVerb` returns an error within 3s.
- [ ] **Step 2: Run** `go test ./internal/tui/ -run 'Echo|FailedSend|WriteVerb' -count=1`. Expected: FAIL.
- [ ] **Step 3: Implement**
  - Echoes: append only after `SendInstructionFor`/steer send returns nil. Mark delivery by walking echoes oldest first per target (`""` counts as `lead`) up to `Snapshot.Delivered[agent]`. Delete the turn proxy and its comment.
  - `echoBlock`: `○ queued` / `● delivered`.
  - `writeVerb`: set a 2s write deadline on the stdin pipe (`SetWriteDeadline`) and return `engine is not reading controls` on timeout; do not hold `s.mu` across the write.
- [ ] **Step 4: Run** same command, then `go test ./internal/tui/ -count=1`. Expected: PASS.
- [ ] **Step 5: Commit** `fix(tui): delivery dots follow instruction_delivered`.

### Task 5: Typing never triggers an action (console)

**Files:**
- Modify: `internal/tui/running.go` (`onKey` ~693-1020, `submit` ~1556, `runSlash` ~1634, `parseSteer` ~2332, `parseBtw` ~2305, unknown-command hint ~1562)
- Modify: `internal/tui/slash.go` (`parseSlash`)
- Test: `internal/tui/running_test.go`

**Interfaces:**
- Produces: `runScreen.armed` (the pending armed action: kind, target, label); `isRunCommand(name string) bool` over `runCommands` plus aliases.

- [ ] **Step 1: Write failing tests**
  - `TestUnknownSlashSentAsText`: type `/admin returns 500 without auth`, enter → one verb `{"type":"instruction","text":"/admin returns 500 without auth"}`.
  - `TestSlashTabSeparator`: `parseSlash("/steer\trecon hi")` → name `steer`, args `recon hi`.
  - `TestSteerKeepsMultilineVerbatim`: `parseSteer("recon line one\n    indented\tTAB")` → agent `recon`, text `line one\n    indented\tTAB`.
  - `TestBtwRequiresAt`: `/btw reocn check X` → notice containing `/btw @agent`; no verb.
  - `TestSteerUnknownAgentRefused`: `/steer ghost hi` with roster `lead, recon` → notice names the roster; no verb.
  - `TestArmedApproveTwoKeys`: pending approval; `y` then Enter → verb `{"type":"decision",…,"decision":"approve"}`.
  - `TestArmedKeyBecomesText`: pending approval; type `no, try X` → no decision verb; the box holds `no, try X`.
  - `TestArmedStopAgentBecomesText`: rail selection on `recon`, empty box; type `xss in search` → no pause verb; box holds `xss in search`.
  - `TestFreeformAnswerOnlyFromAskingChat`: pending lead `request_decision` with no options; open the `recon` chat; send `slow down` → steer to recon, not a decision.
  - `TestUnknownCommandHintListsAll`: the notice for an empty `/` lists every `runCommands` name.
- [ ] **Step 2: Run** `go test ./internal/tui/ -run 'Slash|Steer|Btw|Armed|Freeform|UnknownCommand' -count=1`. Expected: FAIL.
- [ ] **Step 3: Implement**
  - `submit`: a `/` draft runs only when `isRunCommand(name)`; otherwise it continues down the instruction path with the raw text.
  - `parseSlash`: split the name on the first space or tab.
  - `parseSteer`/`parseBtw`: take the agent token, keep the rest of the string exactly (trim only the separator between the token and the text).
  - Armed keys: on an empty box, y/n/1–9 (decision pending) or x (rail selection) set `r.armed` and show `<label> · enter confirms` in the footer slot; Enter fires; any other printable key clears `r.armed`, inserts the armed key and then the new key into the box. Esc clears `r.armed`.
  - Free-form answers: only when `r.agentFilter` is `""` and the decision's agent is the lead, or `r.agentFilter` equals the decision's agent.
- [ ] **Step 4: Run** same command, then `go test ./internal/tui/ -count=1`. Expected: PASS.
- [ ] **Step 5: Commit** `fix(tui): typed text never fires a shortcut or vanishes`.

### Task 6: Each view shows the keys that work there (console)

**Files:**
- Modify: `internal/tui/running.go` (`hint` ~2204, placeholder ~236, esc in agent chat ~955-966, ctrl+s ~930, opening a chat sets `railSel`)
- Modify: `internal/tui/replay.go` (card keys, rail hint)
- Modify: `internal/tui/render.go` (finished card key row)
- Test: `internal/tui/running_test.go`, `internal/tui/replay_test.go`

- [ ] **Step 1: Write failing tests**
  - `TestFinishedFooterAndPlaceholder`: after `run_finished` the footer equals the spec string and the placeholder equals `run finished · e extends it with a next step`; ctrl+s writes no verb and arms nothing.
  - `TestAgentChatFooterAndPlaceholder`: open `recon` chat → placeholder `message recon…`, footer `enter sends to recon · x pause agent · esc back to lead · ? keys`.
  - `TestEscInAgentChatOnlyReturns`: in `recon` chat, esc → `agentFilter == ""` and no verb written.
  - `TestReplayCardKeyOrder`: replay card key row lists e/n/v/q in the live order (replay shows only the keys it honors, in that order) and the rail hint has no `o open`.
- [ ] **Step 2: Run** `go test ./internal/tui/ -run 'Footer|Placeholder|EscInAgent|ReplayCard' -count=1`. Expected: FAIL.
- [ ] **Step 3: Implement** per the spec strings. Update existing tests that pinned the old strings (`TestRunningFooterStrings`, replay tests) to the new ones.
- [ ] **Step 4: Run** same command, then `go test ./internal/tui/ -count=1`. Expected: PASS.
- [ ] **Step 5: Commit** `fix(tui): footers and placeholders match what each view accepts`.

### Task 7: One format per quantity (console)

**Files:**
- Modify: `internal/tui/render.go` (header ~1087, card ~1455-1490, thinking clocks ~491/~1208/~1554, rail suffix ~1401)
- Modify: `internal/tui/eventstate.go` (turns from the lead's `usage_updated`; keep `run_finished` totals)
- Modify: `internal/tui/tui.go` (runs list cost ~3089), `internal/tui/running.go` (`/extend-worker` notice ~1785)
- Test: `internal/tui/render_test.go`, `internal/tui/eventstate_test.go` (or the existing file that covers `EventState`)

**Interfaces:**
- Produces: `formatUSD(v float64) string` (`$%.2f`; `$%.4f` when `0 < v < 0.01`); one token formatter (keep `humanTokens`, delete or alias `formatTokens`); `pluralTurns(n int) string` → `1 turn` / `N turns`.

- [ ] **Step 1: Write failing tests**
  - `TestFormatUSD`: `0.42→$0.42`, `0.0031→$0.0031`, `0→$0.00`, `12.5→$12.50`.
  - `TestHeaderAndCardShareFormats`: the same snapshot renders the same cost string in header and card, and the same token string style (`44.2k`).
  - `TestTurnsCountLeadOnly`: two `budget_updated` and one lead `usage_updated` plus one recon `usage_updated` → header `1/150 turns`.
  - `TestCardUsesRunFinishedTotals`: `run_finished` totals `InputTokens 80000, CachedInputTokens 30000, CacheHitPct 37.5` → card tokens show `80.0k in` and `30.0k cached (38%)`.
  - `TestReplayTurnsPlural`: replay header with one turn reads `1 turn`.
  - `TestThinkingClockUsesFormatDuration`: 125s of thinking renders `2m05s`.
  - `TestRailFindingSuffix`: an agent with one finding shows `1 finding`; two show `2 findings`.
- [ ] **Step 2: Run** `go test ./internal/tui/ -run 'FormatUSD|ShareFormats|TurnsCount|RunFinishedTotals|TurnsPlural|ThinkingClock|RailFinding' -count=1`. Expected: FAIL.
- [ ] **Step 3: Implement** with the helpers above; route every listed site through them.
- [ ] **Step 4: Run** same command, then `go test ./internal/tui/ -count=1`. Expected: PASS (update tests that pinned `$0.4200`, `44K tok` or `(1)`).
- [ ] **Step 5: Commit** `refactor(tui): one format per quantity`.

### Task 8: Transcript rows (console)

**Files:**
- Modify: `internal/tui/render.go` (`toolTitle` row ~870, `buildBlocks` ~405, activity rows ~491/~1208/~1554, `findingCard` ~1038, `decisionBannerLine` in `running.go` ~2175)
- Modify: `internal/tui/running.go` (Enter/click on a finding row opens the existing detail modal)
- Test: `internal/tui/render_test.go`, `internal/tui/running_test.go`

- [ ] **Step 1: Write failing tests**
  - `TestToolRowSpacing`: a collapsed running tool row with a long command contains no double space between verb and argument and ends in a single `…` before the clock.
  - `TestThoughtAndAnswerOneHeader`: thought then message from lead → `lead · orchestrator` appears once.
  - `TestActivityRowSingleFormat`: worker chat thinking renders exactly one activity row, `◷ recon thinking 12s` style.
  - `TestFindingRowOpensDetail`: Enter on a selected finding row (and a click on it) opens the detail modal for that finding.
  - `TestDecisionBannerNoRepeat`: approval `exec_command` risk `high` question `approval required: exec_command (high)` → the banner contains `exec_command` once and `high` once.
- [ ] **Step 2: Run** `go test ./internal/tui/ -run 'ToolRow|OneHeader|ActivityRow|FindingRow|DecisionBanner' -count=1`. Expected: FAIL.
- [ ] **Step 3: Implement**: give finding lines a `Key` and route them to the detail modal the findings tab already opens; strip the tool/risk prefix the question repeats.
- [ ] **Step 4: Run** same command, then `go test ./internal/tui/ -count=1`. Expected: PASS.
- [ ] **Step 5: Commit** `fix(tui): transcript rows follow one grammar`.

### Task 9: Words, glyphs and the keymap (console copy)

**Files:**
- Modify: `internal/tui/keymap.go`, `internal/tui/running.go` (`runCommands` ~587, notices for x/`/stop-agent`/ctrl+p), `internal/tui/tui.go` (paused glyph ~2946, welcome budget warning, unused `firstRunHint`/`footerLine`), `internal/tui/detail.go`, `internal/tui/render.go` (empty states, `1–9`), stale comments named in the study (`render.go:25`, `running.go:27`, `toolRun`)
- Test: `internal/tui/keymap_test.go` (or the existing keymap test), `internal/tui/tui_test.go`

- [ ] **Step 1: Write failing tests**
  - `TestKeymapListsEveryKey`: keymap rows include `x`, `space`, `enter` on a rail row and `/btw`.
  - `TestStopVocabulary`: x confirm says `pause <agent>`; `/stop-agent` notice says `cancel`; ctrl+s confirm says `stop the run`; no hint uses `stop agent`.
  - `TestCommandDescriptionsTruthful`: `report` → `show the artifacts path`, `findings` → `count recorded findings`, `btw` → `message one agent · /btw @agent text`.
  - `TestPausedGlyphEverywhere`: runs list and rail both use `❚❚`.
  - `TestWelcomeBudgetWarningNeedsModel`: no model → no `budget not enforced` line.
  - `TestCtrlPNotice`: ctrl+p notice says the in-flight call is cancelled (matching esc).
- [ ] **Step 2: Run** `go test ./internal/tui/ -run 'Keymap|StopVocabulary|CommandDescriptions|PausedGlyph|WelcomeBudget|CtrlP' -count=1`. Expected: FAIL.
- [ ] **Step 3: Implement**; delete `firstRunHint` and any unused copy; `1-9` → `1–9`; `↑↓ choose` → `↑↓ select`; empty states `no plan yet` → `nothing to do yet`, `no findings recorded yet` → `no findings yet`.
- [ ] **Step 4: Run** same command, then `go test ./internal/tui/ -count=1`. Expected: PASS.
- [ ] **Step 5: Commit** `fix(tui): one word per action, one glyph per state`.

### Task 10: Docs match the code

**Files:**
- Modify: `docs/TRANSCRIPT.md` (§2 severity colours, §3 tool rows and spinner, §4 activity row, §5 finding rows, grouping bounds, delivery wording)
- Modify: `README.md` (Console table), `docs/site/src/content/docs/guides/console.mdx` (ctrl+p, x, `/quit`, `/btw @agent`, `/steer`)
- Modify: `docs/STATE.md` (spec status line in *In flight*, Decisions entry, remove fixed Known issues if any)
- Modify: `docs/superpowers/specs/2026-12-03-chat-control-design.md` (`**Status:** done`)

- [ ] **Step 1:** Edit each file to describe the behavior Tasks 1–9 shipped. No new claims.
- [ ] **Step 2: Run** `go test ./internal/repostate/ -count=1` and `make check`. Expected: PASS.
- [ ] **Step 3: Commit** `docs: transcript spec, console guide and state match the chat fixes`.
