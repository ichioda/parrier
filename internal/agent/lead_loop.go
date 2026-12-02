package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"

	"parrier/internal/events"
)

// ErrAwaitingDecision is returned by Run/Resume when the lead TurnLoop exited on
// a business interrupt (approval/decision). The run is checkpointed; the caller
// collects the operator's decision, Push()es it, and calls Resume.
var ErrAwaitingDecision = errors.New("lead loop awaiting operator decision")

// LeadDeps is everything the lead TurnLoop needs. Engine-owned services (budget,
// events, registry) are passed as live handles; durable state (the query, the
// checkpoint store, the state dir) is passed as data. Model is the lead's model;
// in production it is the gateModel (which emits tool_call/tool_result/thought
// events itself), so this loop only adds agent_message and decision_requested.
type LeadDeps struct {
	RunName            string
	Target             string
	Query              string
	Model              model.BaseModel[*schema.Message]
	Instruction        string
	Tools              []tool.InvokableTool
	ToolInfoProvider   func(context.Context) ([]*schema.ToolInfo, error)
	UnknownToolHandler func(ctx context.Context, name, argumentsJSON string) (string, bool, error)
	Store              adk.CheckPointStore
	Lifecycle          *lifecycle
	Registry           *WorkerRegistry
	Emit               func(*events.Event)
	StateDir           string
	MaxTurns           int
	// StopOnTurnComplete is the headless policy: one agent turn that ends without
	// finish_scan stops the loop so the caller can classify the run (the old
	// Execute behavior). Interactive mode leaves it false so the loop stays open
	// for steer/decisions between turns.
	StopOnTurnComplete bool
}

// pendingInterrupt correlates one operator-facing request id to the Eino
// interrupt id that ResumeParams must target, plus the kind of decision the
// resumed tool expects (approval -> *ApprovalDecision, decision -> string).
// Fields are exported so the correlation survives a cold process restart via
// .state/pending_interrupts.json; without it, --resume of an approval-paused run
// could not target the decision after the process died.
type pendingInterrupt struct {
	EinoID string `json:"eino_id"`
	Kind   string `json:"kind"`
}

// LeadLoop drives the lead agent on top of adk.TurnLoop. Run is single-use, so
// pause/resume recreates the inner loop with the same Store/CheckpointID; the
// LeadLoop object persists across that swap and carries the in-memory history
// and the pending-interrupt correlation map.
type LeadLoop struct {
	deps LeadDeps

	mu          sync.Mutex
	loop        *adk.TurnLoop[OperatorItem, *schema.Message]
	queued      []OperatorItem
	started     bool
	leadHistory []*schema.Message
	pendingUser *schema.Message
	pending     map[string]pendingInterrupt
	exit        *adk.TurnLoopExitState[OperatorItem, *schema.Message]
}

// NewLeadLoop validates deps and restores the write-ahead lead history if one is
// present under StateDir.
func NewLeadLoop(deps LeadDeps) (*LeadLoop, error) {
	if deps.Model == nil {
		return nil, fmt.Errorf("lead loop: model is required")
	}
	if deps.Store == nil {
		return nil, fmt.Errorf("lead loop: checkpoint store is required")
	}
	if strings.TrimSpace(deps.RunName) == "" {
		return nil, fmt.Errorf("lead loop: run name is required")
	}
	l := &LeadLoop{deps: deps, pending: map[string]pendingInterrupt{}}
	if deps.StateDir != "" {
		hist, err := LoadAgentHistory(AgentHistoryPath(deps.StateDir, "lead"))
		if err != nil {
			return nil, fmt.Errorf("lead loop: restore history: %w", err)
		}
		l.leadHistory = hist
		l.pending = loadPendingInterrupts(deps.StateDir)
	}
	return l, nil
}

// pendingInterruptsPath is the cold-restart sidecar for the request-id ->
// Eino-interrupt-id map captured from agent events. The checkpoint carries the
// runner bytes but not this operator-facing correlation, so resume needs it on
// disk.
func pendingInterruptsPath(stateDir string) string {
	return filepath.Join(stateDir, "pending_interrupts.json")
}

func loadPendingInterrupts(stateDir string) map[string]pendingInterrupt {
	out := map[string]pendingInterrupt{}
	if strings.TrimSpace(stateDir) == "" {
		return out
	}
	data, err := os.ReadFile(pendingInterruptsPath(stateDir))
	if err != nil {
		return out
	}
	if err := json.Unmarshal(data, &out); err != nil || out == nil {
		return map[string]pendingInterrupt{}
	}
	return out
}

// savePendingLocked persists the correlation map. Caller holds l.mu.
func (l *LeadLoop) savePendingLocked() {
	if strings.TrimSpace(l.deps.StateDir) == "" {
		return
	}
	data, err := json.MarshalIndent(l.pending, "", "  ")
	if err != nil {
		return
	}
	if err := os.MkdirAll(l.deps.StateDir, 0o755); err != nil {
		return
	}
	_ = os.WriteFile(pendingInterruptsPath(l.deps.StateDir), append(data, '\n'), 0o644)
}

func (l *LeadLoop) emit(ev *events.Event) {
	if l.deps.Emit != nil && ev != nil {
		l.deps.Emit(ev)
	}
}

func (l *LeadLoop) newTurnLoop() *adk.TurnLoop[OperatorItem, *schema.Message] {
	return adk.NewTurnLoop[OperatorItem, *schema.Message](adk.TurnLoopConfig[OperatorItem, *schema.Message]{
		GenInput:      l.genInput,
		GenResume:     l.genResume,
		PrepareAgent:  l.prepareAgent,
		OnAgentEvents: l.onAgentEvents,
		Store:         l.deps.Store,
		CheckpointID:  l.deps.RunName,
	})
}

// Run starts the lead from the query (first call) or re-runs after a clean stop.
// It blocks until the loop exits and maps the exit to an error.
func (l *LeadLoop) Run(ctx context.Context) error {
	loop := l.newTurnLoop()
	l.mu.Lock()
	l.loop = loop
	queued := l.queued
	l.queued = nil
	first := !l.started
	l.started = true
	l.mu.Unlock()

	if first {
		loop.Push(OperatorItem{ID: newItemID(), Kind: KindStart, Text: l.deps.Query, At: nowMS()})
	}
	for _, it := range queued {
		loop.Push(it)
	}
	loop.Run(ctx)
	return l.finish(loop.Wait())
}

// Resume recreates the loop with the same Store/CheckpointID so the persisted
// checkpoint drives GenResume. Queued decisions/steers are pushed first.
func (l *LeadLoop) Resume(ctx context.Context) error {
	loop := l.newTurnLoop()
	l.mu.Lock()
	l.loop = loop
	queued := l.queued
	l.queued = nil
	l.mu.Unlock()

	for _, it := range queued {
		loop.Push(it)
	}
	loop.Run(ctx)
	return l.finish(loop.Wait())
}

func (l *LeadLoop) finish(st *adk.TurnLoopExitState[OperatorItem, *schema.Message]) error {
	l.mu.Lock()
	l.exit = st
	l.mu.Unlock()
	if st == nil {
		return nil
	}
	if st.ExitReason != nil {
		var ie *adk.InterruptError
		if errors.As(st.ExitReason, &ie) {
			// Interrupt contexts were captured in OnAgentEvents; the checkpoint is
			// saved. The caller resumes once a decision arrives.
			return ErrAwaitingDecision
		}
		return st.ExitReason
	}
	return nil
}

// Push buffers an operator item into the running loop, or queues it for the next
// Run/Resume if the loop is not running (e.g. between an interrupt and resume).
func (l *LeadLoop) Push(item OperatorItem) bool {
	l.mu.Lock()
	loop := l.loop
	l.mu.Unlock()
	if loop != nil {
		if ok, _ := loop.Push(item); ok {
			return true
		}
	}
	l.mu.Lock()
	l.queued = append(l.queued, item)
	l.mu.Unlock()
	return true
}

// PushWithPreempt pushes an urgent lead steer and asks the current turn to
// cancel at the next tool-call safe point, so the steer is seen now instead of
// after the turn. The item is still durable (TurnLoop buffers it) if the turn
// has already ended.
func (l *LeadLoop) PushWithPreempt(item OperatorItem) bool {
	l.mu.Lock()
	loop := l.loop
	l.mu.Unlock()
	if loop != nil {
		if ok, _ := loop.Push(item, adk.WithPreempt[OperatorItem, *schema.Message](adk.AfterToolCalls)); ok {
			return true
		}
	}
	l.mu.Lock()
	l.queued = append(l.queued, item)
	l.mu.Unlock()
	return true
}

// Stop requests the loop to stop; options select graceful/immediate/skip.
func (l *LeadLoop) Stop(opts ...adk.StopOption) {
	l.mu.Lock()
	loop := l.loop
	l.mu.Unlock()
	if loop != nil {
		loop.Stop(opts...)
	}
}

// Wait blocks until the current loop exits.
func (l *LeadLoop) Wait() {
	l.mu.Lock()
	loop := l.loop
	l.mu.Unlock()
	if loop != nil {
		loop.Wait()
	}
}

// ExitState returns the last loop exit (nil before the first Run returns).
func (l *LeadLoop) ExitState() *adk.TurnLoopExitState[OperatorItem, *schema.Message] {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.exit
}

func (l *LeadLoop) genInput(_ context.Context, _ *adk.TurnLoop[OperatorItem, *schema.Message], items []OperatorItem) (*adk.GenInputResult[OperatorItem, *schema.Message], error) {
	consumed, remaining, text := coalesceLead(items)
	if strings.TrimSpace(text) == "" {
		// Nothing lead-addressed buffered: run a minimal operator turn so the loop
		// still advances rather than blocking forever.
		text = "operator: continue"
	}
	user := schema.UserMessage(text)

	l.mu.Lock()
	msgs := make([]*schema.Message, 0, len(l.leadHistory)+1)
	msgs = append(msgs, l.leadHistory...)
	msgs = append(msgs, user)
	l.pendingUser = user
	l.mu.Unlock()

	return &adk.GenInputResult[OperatorItem, *schema.Message]{
		Input:     &adk.AgentInput{Messages: msgs},
		Consumed:  consumed,
		Remaining: remaining,
	}, nil
}

func (l *LeadLoop) genResume(_ context.Context, _ *adk.TurnLoop[OperatorItem, *schema.Message], interrupted, unhandled, newItems []OperatorItem) (*adk.GenResumeResult[OperatorItem, *schema.Message], error) {
	all := make([]OperatorItem, 0, len(interrupted)+len(unhandled)+len(newItems))
	all = append(all, interrupted...)
	all = append(all, unhandled...)
	all = append(all, newItems...)

	targets := map[string]any{}
	var consumed, remaining []OperatorItem
	for _, it := range all {
		if it.Kind == KindDecision {
			if einoID, val, resolvedID, ok := l.resolveDecision(it); ok {
				targets[einoID] = val
				consumed = append(consumed, it)
				// Additive: tell the TUI/NDJSON side the pending request is
				// gone, so a polling render clears it even without replaying
				// the whole decision. resolvedID is the id actually deleted
				// from l.pending — the single-pending fallback in
				// resolveDecision can resolve a different id than it.ID.
				l.emit(events.NewDecisionResolved(resolvedID, it.Decision, it.Scope, "operator"))
				continue
			}
		}
		remaining = append(remaining, it)
	}

	res := &adk.GenResumeResult[OperatorItem, *schema.Message]{Consumed: consumed, Remaining: remaining}
	if len(targets) > 0 {
		res.ResumeParams = &adk.ResumeParams{Targets: targets}
	}
	return res, nil
}

// resolveDecision maps a decision item to the Eino interrupt id and the resume
// value the interrupted tool expects. A decision whose id matches a pending
// request wins; if exactly one interrupt is pending, an unmatched decision is
// applied to it (the common single-prompt case). resolvedID is the pending
// key actually consumed (it.ID on a direct match, or the sole pending id on
// the fallback), so the caller can tell the operator-facing side which
// request just closed even when it differs from it.ID.
func (l *LeadLoop) resolveDecision(it OperatorItem) (einoID string, val any, resolvedID string, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	key := it.ID
	if _, exists := l.pending[key]; !exists {
		if len(l.pending) == 1 {
			for k := range l.pending {
				key = k
			}
		} else {
			return "", nil, "", false
		}
	}
	p := l.pending[key]
	delete(l.pending, key)
	l.savePendingLocked()
	return p.EinoID, decisionValue(p.Kind, it), key, true
}

func (l *LeadLoop) prepareAgent(ctx context.Context, _ *adk.TurnLoop[OperatorItem, *schema.Message], _ []OperatorItem) (adk.Agent, error) {
	// finish_scan is NOT ReturnDirectly: a refused finish_scan (missing section,
	// objective unmet, child still active) returns an ERROR tool result the model
	// must see and retry. ReturnDirectly would terminate the turn on that refusal
	// with the run unfinished. The loop instead stops on lc.Finished() in
	// onAgentEvents once a finish_scan actually succeeds, so the only cost of not
	// returning directly is one trailing model call that ends the turn naturally.
	agent, err := NewChatAgent(ctx, BuildConfig{
		Name:               "lead",
		Description:        "Parrier lead pentest agent",
		Instruction:        l.deps.Instruction,
		Model:              l.deps.Model,
		Tools:              l.deps.Tools,
		MaxIterations:      l.deps.MaxTurns,
		ToolInfoProvider:   l.deps.ToolInfoProvider,
		UnknownToolHandler: l.deps.UnknownToolHandler,
	})
	if err != nil {
		return nil, err
	}
	return agent, nil
}

func (l *LeadLoop) onAgentEvents(_ context.Context, tc *adk.TurnContext[OperatorItem, *schema.Message], iter *adk.AsyncIterator[*adk.AgentEvent]) error {
	var turnMsgs []*schema.Message
	interrupted := false
	for {
		ev, ok := iter.Next()
		if !ok {
			break
		}
		if ev == nil {
			continue
		}
		if ev.Err != nil {
			// A cancel from Stop/preempt is handled by the framework; never
			// propagate it. Real model/tool errors abort the loop.
			// The cancelled turn still ran its tool calls (side effects happened),
			// so keep what was produced before the cancel in the history.
			var ce *adk.CancelError
			if errors.As(ev.Err, &ce) {
				l.commitTurn(turnMsgs)
				return nil
			}
			return ev.Err
		}
		if ev.Action != nil && ev.Action.Interrupted != nil {
			interrupted = true
			l.captureInterrupts(ev.Action.Interrupted.InterruptContexts)
			continue
		}
		msg := messageOf(ev)
		if msg == nil {
			continue
		}
		if msg.Role == schema.Assistant {
			if txt := strings.TrimSpace(msg.Content); txt != "" {
				l.emit(events.NewAgentMessage("lead", txt))
			}
		}
		if msg.Role == schema.Assistant || msg.Role == schema.Tool {
			turnMsgs = append(turnMsgs, msg)
		}
	}
	l.commitTurn(turnMsgs)

	// An interrupt already exited the loop and saved a checkpoint; do not turn
	// the completed part of the turn into a "turn complete" stop.
	if interrupted {
		return nil
	}
	// finish_scan (ReturnDirectly) already persisted the report; stop the loop
	// cleanly so the checkpoint is deleted rather than retained.
	if l.deps.Lifecycle != nil && l.deps.Lifecycle.Finished() {
		tc.Loop.Stop(adk.WithSkipCheckpoint())
		return nil
	}
	// Headless: one agent turn without finish_scan ends the run (the caller
	// classifies it). Interactive mode leaves the loop idle for steer/decisions.
	if l.deps.StopOnTurnComplete {
		tc.Loop.Stop()
	}
	return nil
}

// captureInterrupts records the pending request -> Eino interrupt id mapping and
// emits a decision_requested event per interrupt so the operator sees the prompt.
func (l *LeadLoop) captureInterrupts(ctxs []*adk.InterruptCtx) {
	for _, ic := range ctxs {
		if ic == nil {
			continue
		}
		reqID, kind, ev := describeInterrupt(ic)
		if reqID == "" {
			reqID = ic.ID
		}
		l.mu.Lock()
		l.pending[reqID] = pendingInterrupt{EinoID: ic.ID, Kind: kind}
		l.savePendingLocked()
		l.mu.Unlock()
		if ev != nil {
			l.emit(ev)
		}
	}
}

// describeInterrupt extracts the operator-facing request id, the kind of resume
// value expected, and the decision_requested event from one interrupt context.
func describeInterrupt(ic *adk.InterruptCtx) (reqID, kind string, ev *events.Event) {
	switch info := ic.Info.(type) {
	case *ApprovalRequest:
		return info.ID, "approval", newApprovalRequested(info)
	case ApprovalRequest:
		return info.ID, "approval", newApprovalRequested(&info)
	case *DecisionRequest:
		return info.ID, "decision", newDecisionRequested(info)
	case DecisionRequest:
		return info.ID, "decision", newDecisionRequested(&info)
	default:
		return "", "", nil
	}
}

// newApprovalRequested builds decision_requested for an approval interrupt:
// Risk and Reason are the approval-specific fields; Options/Default/
// DeadlineMS stay empty (an approval is always yes/no).
func newApprovalRequested(info *ApprovalRequest) *events.Event {
	question := "approval required: " + info.Tool + " (" + info.Risk + ")"
	return &events.Event{
		Type: "decision_requested", ID: info.ID, Agent: info.Agent, Tool: info.Tool,
		Text: question, Question: question, Risk: info.Risk, Reason: info.Reason,
	}
}

// newDecisionRequested builds decision_requested for a request_decision
// interrupt: Options/Default/DeadlineMS are the decision-specific fields; Risk
// stays empty (request_decision carries no risk classification).
func newDecisionRequested(info *DecisionRequest) *events.Event {
	return &events.Event{
		Type: "decision_requested", ID: info.ID, Agent: info.Agent, Tool: "request_decision",
		Text: info.Question, Question: info.Question, Options: info.Options,
		Default: info.Default, DeadlineMS: info.DeadlineMS,
	}
}

// commitTurn appends this turn's user message and emitted assistant/tool
// messages to the in-memory lead history and write-aheads it to disk.
func (l *LeadLoop) commitTurn(turnMsgs []*schema.Message) {
	l.mu.Lock()
	if l.pendingUser != nil {
		l.leadHistory = append(l.leadHistory, l.pendingUser)
		l.pendingUser = nil
	}
	l.leadHistory = append(l.leadHistory, turnMsgs...)
	hist := append([]*schema.Message(nil), l.leadHistory...)
	stateDir := l.deps.StateDir
	l.mu.Unlock()
	if stateDir == "" {
		return
	}
	if err := SaveAgentHistory(AgentHistoryPath(stateDir, "lead"), hist); err != nil {
		l.emit(events.NewAgentMessage("engine", "lead history write failed: "+err.Error()))
	}
}

// messageOf pulls the settled message out of an agent event, materializing a
// streamed message if needed.
func messageOf(ev *adk.AgentEvent) *schema.Message {
	if ev == nil || ev.Output == nil || ev.Output.MessageOutput == nil {
		return nil
	}
	v := ev.Output.MessageOutput
	if v.Message != nil {
		return v.Message
	}
	msg, err := v.GetMessage()
	if err != nil {
		return nil
	}
	return msg
}
