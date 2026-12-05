package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"regexp"
	"strings"
	"sync"

	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/compose"
	"github.com/cloudwego/eino/schema"

	"parrier/internal/llm"
	"parrier/internal/privacy"

	"parrier/internal/events"
)

// contextMaxChars bounds the model input before deterministic compaction.
// About 240KB, roughly 60k tokens for English/code; deliberately conservative
// until a real tokenizer lands.
const contextMaxChars = 240 * 1024

const compactMarker = "[context compaction]"

// ErrTextOnlyStop is returned after four consecutive text-only model replies.
var ErrTextOnlyStop = errors.New("agent kept replying with text without terminating")

// ErrBudgetCap is returned when the shared run budget cap is reached.
var ErrBudgetCap = errors.New("budget cap reached")

// ErrAgentTurnLimit is returned when the operator-set per-worker turn limit is
// reached. It is distinct from Eino's MaxIterations so extend can raise it at
// runtime without rebuilding the agent.
var ErrAgentTurnLimit = errors.New("agent turn limit reached")

var textOnlyFeedback = []string{
	"Your previous reply used no tools. Keep working with tools; terminate via finish_scan when the report is ready.",
	"Continue with tool calls. File confirmed findings with record_finding and record each assessed surface with record_coverage.",
	"Terminate now — call finish_scan with the three report sections.",
}

// workersBusyFeedback is the nudge a text-only reply gets while background
// workers are still running or have results waiting. maxBusyHolds bounds how
// many such nudges a run of text-only replies may take before the normal text-only count
// applies, so a model that never calls wait_for_workers still ends the run.
const workersBusyFeedback = "Background workers are still running or have results waiting. Call wait_for_workers to collect them before anything else."

const maxBusyHolds = 10

// reserveTurns is how many turns before maxTurns the turn-reserve reminder
// fires. Small enough to leave room for finish_scan, not so large that it
// pre-empts a normal run.
const reserveTurns = 3

// gateModel enforces the control gate before every model request, aborts the
// request already in flight when a pause/seize lands, drains orchestrator
// instructions into the next request, and compacts history deterministically.
// It is engine-owned: the Eino adapter below sees only a model.BaseModel.
type terminator interface {
	Finished() bool
}

type gateModel struct {
	// privacy masks every message content before it reaches the provider
	// (LLM privacy gateway). nil = gateway off.
	privacy    *privacy.Vault
	next       model.BaseModel[*schema.Message]
	ctrl       *events.Controller
	onResponse func(*schema.Message)
	onApplied  func(int)
	activity   func()
	meter      *meter
	agentID    string
	lifecycle  terminator
	maxChars   int
	textOnly   int
	// carried is operator text already delivered; prepare replays it each call.
	// Touched only from the agent's loop goroutine.
	carried    []carriedText
	historyMu  sync.Mutex
	history    []*schema.Message
	compaction bool
	// stateBlock supplies the pinned [RUN STATE] message (nil = off).
	stateBlock func() string
	// workersBusy reports background workers still running or finished results
	// not yet collected (lead only). While true, a text-only reply is not the
	// end of the run: the gate asks for wait_for_workers instead.
	workersBusy func() bool
	busyHolds   int
	// loop is shared with this agent's gateTools (nil = detection off).
	loop *loopState
	// turns counts model requests for this agent (1-based inside nudge).
	turns int
	// turnLimit is the operator-set hard turn ceiling (0 = no extra limit).
	// limitMu guards turnLimit and turns: ExtendTurns runs from the control
	// goroutine while the agent loop increments turns.
	turnLimit int
	limitMu   sync.Mutex
	// maxTurns is the same limit Eino enforces via MaxIterations; 0 disables
	// the turn-reserve reminder.
	maxTurns int
	// nudge returns engine reminders for this turn. They ride the same
	// extra-context document as orchestrator instructions.
	nudge func(turn, maxTurns int) []string
	// inbox is the per-worker operator steer channel. The worker factory wires
	// it; the lead has no inbox (its steer goes through TurnLoop.Push).
	inbox *steerInbox
	// streaming asks the provider for a streamed reply (PARRIER_STREAM); see
	// stream.go. The reply is assembled back into one message either way.
	streaming bool
	// emit receives this agent's delta and stream-reset events. nil = none.
	emit func(*events.Event)
	// streamMessages marks agents whose answers are shown as agent_message
	// (lead, reviewer). Only those stream answer text; a worker's answer is not
	// a message, so there is nothing for its deltas to become.
	streamMessages bool
}

func newGateModel(next model.BaseModel[*schema.Message], ctrl *events.Controller, onResponse func(*schema.Message)) *gateModel {
	return &gateModel{next: next, ctrl: ctrl, onResponse: onResponse, maxChars: contextMaxChars, compaction: true}
}

// SetCompaction toggles deterministic history compaction for benchmark
// ablations. The default is on; disabling it leaves the transcript intact.
func (g *gateModel) SetCompaction(enabled bool) { g.compaction = enabled }

// SetStateBlock installs the pinned run-state provider. Its non-empty output is
// appended to every model request as one "[RUN STATE]" user message.
func (g *gateModel) SetStateBlock(fn func() string) { g.stateBlock = fn }

// SetWorkersBusy installs the background-worker probe used by the text-only
// guard. See gateModel.workersBusy.
func (g *gateModel) SetWorkersBusy(fn func() bool) { g.workersBusy = fn }

// SetInbox wires the per-worker operator steer inbox drained at the next model
// request. Worker-only; the lead drives steer through adk.TurnLoop.Push.
func (g *gateModel) SetInbox(inbox *steerInbox) { g.inbox = inbox }

// SetLoopDetection toggles repeated-call detection. When on, g.loop holds the
// state the agent's gateTools must share (set gateTool.loop = g.loop).
func (g *gateModel) SetLoopDetection(enabled bool) {
	g.loop = nil
	if enabled {
		g.loop = &loopState{}
	}
}

// ExtendTurns raises this agent's hard turn ceiling by delta from the greater
// of the current ceiling and the turns already used. It is called by the
// operator's extend command while the agent may be running. Returns the new
// ceiling (0 when delta is not positive and no ceiling exists).
func (g *gateModel) ExtendTurns(delta int) int {
	if delta <= 0 {
		return g.TurnLimit()
	}
	g.limitMu.Lock()
	defer g.limitMu.Unlock()
	base := g.turnLimit
	if base <= 0 {
		base = g.turns
	}
	if base < g.turns {
		base = g.turns
	}
	g.turnLimit = base + delta
	return g.turnLimit
}

// TurnLimit returns the current hard turn ceiling (0 = none).
func (g *gateModel) TurnLimit() int {
	g.limitMu.Lock()
	defer g.limitMu.Unlock()
	return g.turnLimit
}

// turnLimitReached is checked before prepare (which counts the turn and drains
// operator text), so a refused call neither pays for a request nor swallows a
// steer. It reports whether the coming turn would exceed the ceiling.
func (g *gateModel) turnLimitReached() bool {
	g.limitMu.Lock()
	defer g.limitMu.Unlock()
	return g.turnLimit > 0 && g.turns+1 > g.turnLimit
}

func (g *gateModel) Generate(ctx context.Context, in []*schema.Message, opts ...model.Option) (*schema.Message, error) {
	if g.meter != nil && g.meter.capReached(g.agentID) {
		return nil, ErrBudgetCap
	}
	if g.turnLimitReached() {
		return nil, ErrAgentTurnLimit
	}
	// Gate before prepare drains: a paused agent must not claim delivery of
	// text the model has not read. The loop below re-gates each retry.
	if g.ctrl != nil {
		if err := g.ctrl.GateFor(ctx, g.agentID); err != nil {
			return nil, err
		}
	}
	input := g.prepare(in)
	if g.privacy != nil {
		input = maskMessages(input, g.privacy)
	}
	for {
		// Gate every model request, including the text-only retries inside this
		// call. Otherwise a pause/seize arriving mid-retry would be ignored until
		// the retry budget was exhausted.
		if g.ctrl != nil {
			if err := g.ctrl.GateFor(ctx, g.agentID); err != nil {
				return nil, err
			}
		}
		// Text that arrived since the last request (an interrupt's steer, a
		// message during a retry) rides the next request.
		if ops := g.drainOperator(len(in)); len(ops) > 0 {
			msg := []*schema.Message{schema.UserMessage("[USER INSTRUCTION] " + strings.Join(ops, "\n\n"))}
			if g.privacy != nil {
				msg = maskMessages(msg, g.privacy)
			}
			input = append(append([]*schema.Message(nil), input...), msg...)
		}
		if g.activity != nil {
			g.activity()
		}
		// Register this request so a pause/seize can abort it in place.
		// Without this the control verb would only take effect at the next
		// gate, i.e. after the current turn finished on its own.
		req := g.withState(input)
		// Pre-call budget check: stop before paying for a request that the
		// post-hoc check below would only flag after the money is spent.
		// Workers only: the estimate ignores cache hits, and refusing the lead's
		// call could cost the finish_scan that writes the report; the lead keeps
		// the post-hoc check.
		if g.meter != nil && g.agentID != "lead" && g.meter.wouldExceed(g.agentID, int64(estTokens(totalChars(req)))) {
			return nil, ErrBudgetCap
		}
		callCtx, release := g.register(ctx)
		out, shown, err := g.callModel(callCtx, req, opts...)
		// Read the cancel state before release (release always cancels).
		aborted := callCtx.Err() != nil && ctx.Err() == nil
		release()
		if err != nil {
			if aborted {
				// Our own pause/seize killed the request. Re-enter the gate:
				// paused blocks until resume, seized returns *SeizeError.
				continue
			}
			return nil, err
		}
		if g.activity != nil {
			g.activity()
		}
		finished := g.lifecycle != nil && g.lifecycle.Finished()
		if !finished && g.onResponse != nil {
			g.onResponse(out)
		}
		capHit := false
		if g.meter != nil && out != nil && out.ResponseMeta != nil && out.ResponseMeta.Usage != nil {
			capHit = g.meter.record(g.agentID, "", out.ResponseMeta.Usage)
		}
		// Streamed partials give way to the full events for this reply. The
		// reply is returned to the agent loop (and so shown as agent_message)
		// unless it was budget-capped or is about to be re-prompted below.
		returned := finished || (!capHit && (out == nil || len(out.ToolCalls) > 0))
		thoughtFull := g.onResponse != nil && !finished && out != nil && strings.TrimSpace(out.ReasoningContent) != ""
		messageFull := g.streamMessages && returned && out != nil && strings.TrimSpace(out.Content) != ""
		g.settleStream(shown, thoughtFull, messageFull)
		if finished {
			// The lifecycle tool already persisted the report. The next model
			// answer is the final answer: ignore any further tool calls and
			// let the loop terminate normally.
			if out == nil {
				out = schema.AssistantMessage("scan completed", nil)
			}
			if strings.TrimSpace(out.Content) == "" {
				out.Content = "scan completed"
			}
			out.ToolCalls = nil
			g.recordHistory(input, out)
			return out, nil
		}
		if capHit {
			g.recordHistory(input, out)
			return nil, ErrBudgetCap
		}
		if out == nil || len(out.ToolCalls) > 0 {
			g.textOnly = 0
			g.busyHolds = 0
			g.recordHistory(input, out)
			return out, nil
		}
		if g.workersBusy != nil && g.workersBusy() && g.busyHolds < maxBusyHolds {
			g.busyHolds++
			next := append([]*schema.Message(nil), input...)
			if out != nil && strings.TrimSpace(out.Content) != "" {
				next = append(next, out)
			} else {
				next = append(next, schema.AssistantMessage("(empty response)", nil))
			}
			next = append(next, schema.UserMessage(workersBusyFeedback))
			input = Compact(next, g.maxChars)
			continue
		}
		g.textOnly++
		if g.textOnly > len(textOnlyFeedback) {
			g.recordHistory(input, out)
			return nil, ErrTextOnlyStop
		}
		feedback := textOnlyFeedback[g.textOnly-1]
		next := append([]*schema.Message(nil), input...)
		if out != nil && strings.TrimSpace(out.Content) != "" {
			next = append(next, out)
		} else {
			next = append(next, schema.AssistantMessage("(empty response)", nil))
		}
		next = append(next, schema.UserMessage(feedback))
		input = Compact(next, g.maxChars)
	}
}

func (g *gateModel) Stream(ctx context.Context, in []*schema.Message, opts ...model.Option) (*schema.StreamReader[*schema.Message], error) {
	if g.ctrl != nil {
		if err := g.ctrl.GateFor(ctx, g.agentID); err != nil {
			return nil, err
		}
	}
	if g.meter != nil && g.meter.capReached(g.agentID) {
		return nil, ErrBudgetCap
	}
	if g.turnLimitReached() {
		return nil, ErrAgentTurnLimit
	}
	if g.activity != nil {
		g.activity()
	}
	// ponytail: only the stream OPEN is covered here. Cancelling a live stream
	// would need the reader's Close wired to the registry; the engine's agent
	// loop is non-streaming, so nothing depends on it today.
	out, err := g.next.Stream(ctx, g.withState(maskMessages(g.prepare(in), g.privacy)), opts...)
	if g.activity != nil {
		g.activity()
	}
	return out, err
}

// register wires one model request into the controller's canceler registry.
func (g *gateModel) register(ctx context.Context) (context.Context, func()) {
	if g.ctrl == nil {
		return ctx, func() {}
	}
	return g.ctrl.RegisterFor(ctx, g.agentID)
}

// carriedText is delivered operator text and len(in) when it was first given.
type carriedText struct {
	at   int
	text string
}

func (g *gateModel) prepare(in []*schema.Message) []*schema.Message {
	out := in
	g.limitMu.Lock()
	g.turns++
	g.limitMu.Unlock()
	// Operator text drained on earlier calls: the agent loop's own state never
	// saw it, so replay each piece at the position it was first given (inside
	// the cached prefix, never as the newest message).
	if len(g.carried) > 0 {
		replay := make([]*schema.Message, 0, len(out)+len(g.carried))
		replay = append(replay, out...)
		for n, c := range g.carried {
			at := c.at + n // earlier replays already shifted the tail by n
			if at > len(replay) {
				at = len(replay)
			}
			replay = append(replay, nil)
			copy(replay[at+1:], replay[at:])
			replay[at] = schema.UserMessage("[USER INSTRUCTION] " + c.text)
		}
		out = replay
	}
	extra := g.drainOperator(len(in))
	if g.nudge != nil {
		extra = append(extra, g.nudge(g.turns, g.maxTurns)...)
	}
	if g.loop != nil {
		extra = append(extra, g.loop.take()...)
	}
	if len(extra) > 0 {
		out = append(append([]*schema.Message(nil), out...),
			schema.UserMessage("[USER INSTRUCTION] "+strings.Join(extra, "\n\n")))
	}
	if g.compaction {
		return Compact(out, g.maxChars)
	}
	return out
}

// drainOperator takes the operator text queued for this agent (controller
// queue, then the worker inbox), remembers it in carried at position base,
// and announces its delivery. prepare calls it once per Generate; the retry
// loop calls it again so a steer or interrupt during a retry reaches the
// next request instead of waiting for a later call.
func (g *gateModel) drainOperator(base int) []string {
	var operator []string
	applied := 0
	// Draining is NOT conditional on onApplied: only the "applied N"
	// notification is. Workers and the reviewer set no callback.
	if g.ctrl != nil {
		if instructions := g.ctrl.TakeInstructionsFor(g.agentID); len(instructions) > 0 {
			operator = append(operator, instructions...)
			applied = len(instructions)
		}
	}
	if g.inbox != nil {
		for _, steer := range g.inbox.drain() {
			operator = append(operator, "[OPERATOR STEER] "+steer)
		}
	}
	if len(operator) > 0 {
		g.carried = append(g.carried, carriedText{at: base, text: strings.Join(operator, "\n\n")})
		if g.emit != nil {
			g.emit(events.NewInstructionDelivered(g.agentID, len(operator)))
		}
	}
	if applied > 0 && g.onApplied != nil {
		g.onApplied(applied)
	}
	return operator
}

// withState appends the pinned [RUN STATE] block to the model-visible request.
// It runs after Compact (compaction can never drop it) and the result is never
// recorded as history. RUN STATE and [USER INSTRUCTION] change every turn, so
// the prompt-cache breakpoint goes on the last history message before them;
// a breakpoint on the request's last message would never be read back.
func (g *gateModel) withState(in []*schema.Message) []*schema.Message {
	out := append([]*schema.Message(nil), in...)
	for i := len(out) - 1; i >= 0; i-- {
		if out[i] != nil && !strings.HasPrefix(out[i].Content, "[USER INSTRUCTION]") {
			out[i] = llm.CacheBreakpoint(out[i])
			break
		}
	}
	if g.stateBlock == nil {
		return out
	}
	s := g.stateBlock()
	if s == "" {
		return out
	}
	msg := maskMessages([]*schema.Message{schema.UserMessage("[RUN STATE]\n" + s)}, g.privacy)
	return append(out, msg...)
}

// finishNudger produces the two one-time convergence reminders injected into
// the lead's next model request: the objective is already satisfied, or the
// turn cap is close. It is text only — it never records findings or coverage
// and never finishes the scan, so a run that ignores it still ends honestly as
// run_finished{max_turns}.
type finishNudger struct {
	mu        sync.Mutex
	objective bool
	reserve   bool
	met       func() (string, bool)
	notify    func(string)
}

func newFinishNudger(met func() (string, bool), notify func(string)) *finishNudger {
	return &finishNudger{met: met, notify: notify}
}

// next returns the reminders owed at turn (1-based) of maxTurns. Each fires at
// most once per run.
func (n *finishNudger) next(turn, maxTurns int) []string {
	if n == nil {
		return nil
	}
	var out []string
	n.mu.Lock()
	if !n.objective && n.met != nil {
		if id, ok := n.met(); ok {
			n.objective = true
			out = append(out, fmt.Sprintf(
				"Objective satisfied (finding %s). Resolve any open needs_follow_up rows, confirm_finding or drop_lead every open lead, pursue or record_impact (not_exploitable with evidence) any medium+ confirmed finding with unproven impact, then call finish_scan with executive_summary, methodology and technical_analysis.", id))
		}
	}
	if !n.reserve && maxTurns > reserveTurns && turn > 0 {
		if left := maxTurns - turn + 1; left >= 1 && left <= reserveTurns {
			n.reserve = true
			out = append(out, fmt.Sprintf(
				"You are close to the turn limit (%d turns left, this turn included). Close each open surface with a final outcome and concrete evidence, then call finish_scan with executive_summary, methodology and technical_analysis.", left))
		}
	}
	notify := n.notify
	n.mu.Unlock()
	if notify != nil && len(out) > 0 {
		notify(strings.Join(out, " "))
	}
	return out
}

// soloWorkNudger produces one one-time reminder when the lead has been
// running turns on its own, with no worker ever spawned, past threshold. It
// is text only — same contract as finishNudger: it never spawns a worker or
// records anything itself, so a lead that genuinely decides solo is right for
// the target just says so and keeps going.
type soloWorkNudger struct {
	mu        sync.Mutex
	fired     bool
	threshold int
	spawned   func() int
	notify    func(string)
}

func newSoloWorkNudger(threshold int, spawned func() int, notify func(string)) *soloWorkNudger {
	return &soloWorkNudger{threshold: threshold, spawned: spawned, notify: notify}
}

// next returns the reminder owed at turn (1-based). It fires at most once per
// run, the first time turn >= threshold while spawned() is still 0; it never
// re-fires afterward even if the lead keeps going solo.
func (n *soloWorkNudger) next(turn, maxTurns int) []string {
	if n == nil {
		return nil
	}
	n.mu.Lock()
	if n.fired || turn < n.threshold || (n.spawned != nil && n.spawned() > 0) {
		n.mu.Unlock()
		return nil
	}
	n.fired = true
	notify := n.notify
	n.mu.Unlock()
	msg := fmt.Sprintf(
		"You have been running solo for %d turns — no worker has been spawned yet. You lead a team, not the only worker: spawn_agents one worker per open independent todo track NOW (recon, exploit, validate are the usual roles). If solo really is the right call for this target, say so explicitly in your final report and continue.",
		turn)
	if notify != nil {
		notify(msg)
	}
	return []string{msg}
}

// diminishingReturnsNudger fires a one-time convergence reminder once at least
// one confirmed finding exists and `threshold` consecutive completed workers
// produced no new confirmed findings. Prevents unbudgeted deep runs from
// spinning indefinitely on secondary variants or low-value follow-ups.
type diminishingReturnsNudger struct {
	mu            sync.Mutex
	threshold     int
	stopWhenDone  bool
	dryWorkers    int
	lastConfirmed int
	fired         bool
	confirmed     func() int
	notify        func(string)
}

func newDiminishingReturnsNudger(threshold int, stopWhenDone bool, confirmed func() int, notify func(string)) *diminishingReturnsNudger {
	return &diminishingReturnsNudger{
		threshold:    threshold,
		stopWhenDone: stopWhenDone,
		confirmed:    confirmed,
		notify:       notify,
	}
}

// RecordWorkerDone updates the consecutive-dry-worker streak when a worker ends.
func (n *diminishingReturnsNudger) RecordWorkerDone() {
	if n == nil || n.confirmed == nil {
		return
	}
	cur := n.confirmed()
	n.mu.Lock()
	defer n.mu.Unlock()
	if cur > n.lastConfirmed {
		n.lastConfirmed = cur
		n.dryWorkers = 0
		return
	}
	if cur > 0 {
		n.dryWorkers++
	}
}

func (n *diminishingReturnsNudger) next(_, _ int) []string {
	if n == nil {
		return nil
	}
	n.mu.Lock()
	if n.fired || n.lastConfirmed == 0 || n.dryWorkers < n.threshold {
		n.mu.Unlock()
		return nil
	}
	n.fired = true
	confirmed := n.lastConfirmed
	dry := n.dryWorkers
	stopWhenDone := n.stopWhenDone
	notify := n.notify
	n.mu.Unlock()
	var msg string
	if stopWhenDone {
		msg = fmt.Sprintf(
			"Convergence check: %d confirmed finding(s) are already filed and the last %d completed workers produced no new findings. Do not spawn redundant workers for secondary variants (such as extra ABIs or minor caveats). If a confirmed finding already satisfies the operator's goal, call task_done(finding_id, reason) NOW; otherwise close remaining coverage and call finish_scan.",
			confirmed, dry)
	} else {
		msg = fmt.Sprintf(
			"Convergence check: %d confirmed finding(s) are already filed and the last %d completed workers produced no new findings. Do not spawn redundant workers for secondary variants — consolidate your findings, close remaining coverage, and call review_scan / finish_scan.",
			confirmed, dry)
	}
	if notify != nil {
		notify(msg)
	}
	return []string{msg}
}

// gateTool enforces the same pause/seize gate before every tool dispatch and
// reports the actual result.
//
// A seize cancels the running tool's context; a pause only holds the next
// dispatch, so a running tool finishes.
//
// ponytail: cancelling the context only helps tools that honour it; an os/exec
// child needs process-group kills in the sandbox to actually die.
type gateTool struct {
	next      tool.InvokableTool
	ctrl      *events.Controller
	onResult  func(name, callID string, ok bool, summary string)
	activity  func()
	meter     *meter
	agentID   string
	lifecycle terminator
	// loop is the agent's loop-detection state, shared with its gateModel
	// (gateModel.loop). nil = detection off.
	loop *loopState
}

// loopWindow is how many recent dispatches loop detection remembers; loopRepeat
// identical ones inside it trigger the reflection.
const (
	loopWindow = 12
	loopRepeat = 3
)

// pollingTools are legitimately called again with identical arguments.
var pollingTools = map[string]bool{
	"wait_agents": true, "session_read": true, "session_list": true, "proxy_status": true,
}

// loopState is one agent's sliding window of dispatch hashes plus the one-shot
// reflection messages waiting for its next model request.
type loopState struct {
	mu      sync.Mutex
	window  []uint64
	fired   map[uint64]bool
	pending []string
}

// observe records one dispatch and queues a reflection the first time the same
// call shows up loopRepeat times in the window.
func (l *loopState) observe(name, args string) {
	if pollingTools[name] {
		return // repeating a poll is how waiting works, not a loop
	}
	var v any
	norm := strings.TrimSpace(args)
	if json.Unmarshal([]byte(args), &v) == nil {
		if b, err := json.Marshal(v); err == nil { // map keys marshal sorted
			norm = string(b)
		}
	}
	h := fnv.New64a()
	h.Write([]byte(name + "\x00" + norm))
	sum := h.Sum64()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.window = append(l.window, sum)
	if len(l.window) > loopWindow {
		l.window = l.window[1:]
	}
	n := 0
	for _, w := range l.window {
		if w == sum {
			n++
		}
	}
	if n < loopRepeat || l.fired[sum] {
		return
	}
	if l.fired == nil {
		l.fired = map[uint64]bool{}
	}
	l.fired[sum] = true
	l.pending = append(l.pending, fmt.Sprintf(
		"You have called %s with the same arguments %d times. Before continuing, state in one paragraph: your current hypothesis, what the repeated result showed, and what you will do differently.",
		name, loopRepeat))
}

func (l *loopState) take() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := l.pending
	l.pending = nil
	return out
}

func newGateTool(next tool.InvokableTool, ctrl *events.Controller, onResult func(name, callID string, ok bool, summary string)) *gateTool {
	return &gateTool{next: next, ctrl: ctrl, onResult: onResult}
}

func (t *gateTool) Info(ctx context.Context) (*schema.ToolInfo, error) {
	return t.next.Info(ctx)
}

func (t *gateTool) InvokableRun(ctx context.Context, args string, opts ...tool.Option) (string, error) {
	if t.ctrl != nil {
		if err := t.ctrl.GateFor(ctx, t.agentID); err != nil {
			return "", err
		}
	}
	if t.meter != nil && t.meter.capReached(t.agentID) {
		return "", ErrBudgetCap
	}
	name := toolName(ctx, t.next)
	if t.lifecycle != nil && t.lifecycle.Finished() {
		if name != "finish_scan" {
			return "ERROR: scan already finished; no more tool calls", nil
		}
	}
	if t.loop != nil {
		t.loop.observe(name, args)
	}
	if t.activity != nil {
		t.activity()
	}
	runCtx, release := ctx, func() {}
	if t.ctrl != nil {
		runCtx, release = t.ctrl.RegisterTool(ctx)
	}
	defer release() // a panicking tool must not leak its seize registration
	out, err := t.next.InvokableRun(runCtx, args, opts...)
	if err != nil && t.ctrl != nil && ctx.Err() == nil {
		// Our own seize killed the tool: report it as the seize, not a tool fault.
		if seized, reason := t.ctrl.Seized(); seized {
			err = &events.SeizeError{Reason: reason}
		}
	}
	if t.activity != nil {
		t.activity()
	}
	if t.onResult != nil {
		callID := compose.GetToolCallID(ctx)
		ok := err == nil && !strings.HasPrefix(strings.TrimSpace(out), "ERROR:")
		t.onResult(toolName(ctx, t.next), callID, ok, toolSummary(out, err))
	}
	return out, err
}

func toolName(ctx context.Context, t tool.InvokableTool) string {
	if info, err := t.Info(ctx); err == nil && info != nil {
		return info.Name
	}
	return "tool"
}

func toolSummary(out string, err error) string {
	text := out
	if err != nil {
		if text != "" {
			text += "\n"
		}
		text += "error: " + err.Error()
	}
	text = strings.TrimSpace(text)
	if len(text) > 300 {
		text = text[:300]
	}
	return text
}

// Compact deterministically shrinks an over-budget history while preserving
// every message that carries evidence or tool state. It never rewrites the
// content of kept messages, never drops the system message, and never drops a
// tool-call/tool-result pair (that would corrupt the provider transcript).
//
// Dropped spans become one marker message. The algorithm is pure: the same
// input always yields the same output, so compaction cannot perturb prompt
// caching beyond the point where the budget actually forced it.
//
// Staged: stage 1 elides the bulk of old oversized tool results (the message and
// its tool_call_id stay, so pairing is intact); only if the history is still over
// budget does stage 2 drop droppable messages. Sizes are estimated tokens
// (chars/4); maxChars keeps its meaning and is converted.
//
// Compact runs on the raw, append-only history every turn. A boundary that
// slid with every new message would rewrite mid-history each turn and void
// the prompt cache, so the boundary is first snapped down to a multiple of
// compactBatch: the output then only grows at the end and the cached prefix
// changes once per compactBatch messages. Only when that still exceeds the
// budget does the exact boundary apply.
func Compact(messages []*schema.Message, maxChars int) []*schema.Message {
	if maxChars <= 0 || estTokens(totalChars(messages)) <= estTokens(maxChars) || len(messages) <= 1 {
		return messages
	}
	// ponytail: the recent tail is never shrunk, so a single huge tail message
	// can exceed maxChars. Upgrade path: split/truncate oversized messages once
	// real token accounting lands.
	const keepTail = 12
	tailStart := len(messages) - keepTail
	if tailStart < 1 {
		tailStart = 1
	}
	if q := tailStart / compactBatch * compactBatch; q > 1 && q < tailStart {
		if out := compactAt(messages, maxChars, q); estTokens(totalChars(out)) <= estTokens(maxChars) {
			return out
		}
	}
	return compactAt(messages, maxChars, tailStart)
}

// compactBatch is the step of the stable compaction boundary, in messages.
const compactBatch = 16

// compactAt is Compact with a fixed boundary: messages from tailStart on are
// kept verbatim.
func compactAt(messages []*schema.Message, maxChars, tailStart int) []*schema.Message {
	head := messages[0]
	messages = elideOldToolResults(messages, tailStart)
	if estTokens(totalChars(messages)) <= estTokens(maxChars) {
		return messages
	}

	kept := make([]*schema.Message, 0, len(messages))
	dropped := 0
	for i := 1; i < tailStart; i++ {
		msg := messages[i]
		if keepMessage(msg) {
			kept = append(kept, msg)
		} else {
			dropped++
		}
	}
	tail := messages[tailStart:]
	if dropped == 0 {
		return messages
	}
	out := make([]*schema.Message, 0, 2+len(kept)+len(tail))
	out = append(out, head)
	// No count in the marker: a changing number would rewrite the cached prefix.
	out = append(out, schema.UserMessage(
		compactMarker+" Earlier messages were dropped; evidence and tool state were preserved. Continue from the evidence below."))
	out = append(out, kept...)
	out = append(out, tail...)
	return out
}

const (
	elideOver = 2048 // tool results longer than this are elided once old
	elideKeep = 600  // leading chars kept
	spillDir  = "/workspace/.tool-output/"
)

var spillPathRe = regexp.MustCompile(`\S*/\.tool-output/[^\s"'<>)\]]+`)

func estTokens(chars int) int { return chars / 4 }

// elideOldToolResults returns messages with tool results before tailStart cut to
// their first elideKeep chars. Originals are never mutated. A spill path named
// in the original is kept in the replacement so the model can re-read it.
func elideOldToolResults(messages []*schema.Message, tailStart int) []*schema.Message {
	var out []*schema.Message
	for i := 1; i < tailStart && i < len(messages); i++ {
		m := messages[i]
		if m == nil || m.Role != schema.Tool || len(m.Content) <= elideOver {
			continue
		}
		where := spillDir
		if p := spillPathRe.FindString(m.Content); p != "" {
			where = p
		}
		cut := *m
		cut.Content = fmt.Sprintf("%s\n[…elided %d chars; full output may be in %s — re-read with read_file if needed]",
			strings.ToValidUTF8(m.Content[:elideKeep], ""), len(m.Content)-elideKeep, where)
		if out == nil {
			out = append([]*schema.Message(nil), messages...)
		}
		out[i] = &cut
	}
	if out == nil {
		return messages
	}
	return out
}

// keepMessage is the evidence-aware retention rule. Text-only chatter is
// droppable; anything carrying tool calls/results or evidence markers is not.
func keepMessage(msg *schema.Message) bool {
	if msg == nil {
		return false
	}
	if len(msg.ToolCalls) > 0 || msg.ToolCallID != "" || msg.Role == schema.Tool {
		return true
	}
	if strings.HasPrefix(strings.TrimSpace(msg.Content), compactMarker) {
		return false
	}
	lower := strings.ToLower(msg.Content)
	for _, marker := range []string{
		"evidence", "proof of concept", "poc", "finding", "cve-", "cwe-",
		"reproduce", "request:", "response:", "payload",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func totalChars(messages []*schema.Message) int {
	total := 0
	for _, m := range messages {
		if m == nil {
			continue
		}
		total += len(m.Content) + len(m.ReasoningContent)
		for _, tc := range m.ToolCalls {
			total += len(tc.Function.Arguments) + len(tc.Function.Name)
		}
	}
	return total
}

func (g *gateModel) recordHistory(input []*schema.Message, out *schema.Message) {
	if out == nil {
		return
	}
	history := append([]*schema.Message(nil), input...)
	history = append(history, out)
	g.historyMu.Lock()
	g.history = history
	g.historyMu.Unlock()
}

// History returns the settled model input + final response for this agent.
// The lead history is seeded on resume; worker/reviewer histories are written
// for audit and never replayed.
func (g *gateModel) History() []*schema.Message {
	g.historyMu.Lock()
	defer g.historyMu.Unlock()
	return append([]*schema.Message(nil), g.history...)
}

// ParseToolArgs decodes model tool-call arguments for the tool_call event,
// falling back to a raw wrapper so no argument text is lost.
func ParseToolArgs(raw string) map[string]any {
	var args map[string]any
	if err := json.Unmarshal([]byte(raw), &args); err == nil && args != nil {
		return args
	}
	if strings.TrimSpace(raw) == "" {
		return map[string]any{}
	}
	return map[string]any{"raw": raw}
}

// identitySecretTools name the tool calls whose arguments can carry a stored
// identity's credentials (or caller-supplied headers that stand in for one).
var identitySecretTools = map[string]bool{
	"identity_add": true, "identity_replay": true, "compare_identities": true,
}

// identitySecretArgKeys are the argument fields redacted on those calls
// before a tool_call event is emitted: raw tokens/cookies/headers must never
// reach the NDJSON event log or stdout.
var identitySecretArgKeys = map[string]bool{"token": true, "headers": true, "cookies": true}

// redactToolCallArgs blanks secret-shaped fields on identity tool calls so
// tool_call events never carry a raw bearer token, cookie jar or header set.
// Every other tool's args pass through unchanged.
func redactToolCallArgs(toolName string, args map[string]any) map[string]any {
	if !identitySecretTools[toolName] {
		return args
	}
	out := make(map[string]any, len(args))
	for k, v := range args {
		if identitySecretArgKeys[k] {
			out[k] = "***"
			continue
		}
		out[k] = v
	}
	return out
}

// redactToolArgsJSON is the string form used by the approval interrupt: the
// request is gob-persisted in the checkpoint and rendered to the operator, so
// a raw identity token/cookie/header must never enter it. Unparseable identity
// args are replaced wholesale rather than risk echoing a secret.
func redactToolArgsJSON(toolName, argsJSON string) string {
	if !identitySecretTools[toolName] {
		return argsJSON
	}
	var args map[string]any
	if err := json.Unmarshal([]byte(argsJSON), &args); err != nil || args == nil {
		return `{"_redacted":"unparseable identity tool args"}`
	}
	data, err := json.Marshal(redactToolCallArgs(toolName, args))
	if err != nil {
		return `{"_redacted":"identity tool args"}`
	}
	return string(data)
}
