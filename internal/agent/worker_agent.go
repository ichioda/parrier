package agent

import (
	"context"
	"sync"

	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/schema"

	"parrier/internal/events"
)

// WorkerAgent is an adk.Agent wrapper around a worker's ChatModelAgent. It
// carries the worker's own settled history across Run calls so a re-invocation
// (steer, follow-up request) continues the same transcript instead of starting
// cold, and it turns the worker's agent_finish state into a structured tool
// result the parent can read.
//
// It exists so a worker can be exposed to its parent via adk.NewAgentTool: the
// parent calls the worker like any tool, and WorkerAgent makes the last emitted
// event carry the JSON WorkerCompletion so NewAgentTool's text extraction
// returns the structured completion verbatim.
type WorkerAgent struct {
	name        string
	description string
	role        string
	// model is the resolved model ref this worker runs on (configuredWorkerModelFor),
	// carried so WorkerRegistry can build the agent_started event lazily at
	// first Invoke instead of at construction (Spawn).
	model string

	inner *adk.ChatModelAgent
	gate  *gateModel
	state *workerState
	inbox *steerInbox

	mu      sync.Mutex
	history []*schema.Message
	// runMu serializes Run calls for one worker. The parent can emit two tool
	// calls for the same worker in one model turn (or a steer can race a
	// follow-up); the inner ChatModelAgent, gate model and history are per-worker
	// state, so concurrent runs would interleave transcripts. Holding runMu for
	// the whole run makes the second call wait for the first's settled history.
	runMu sync.Mutex
}

var _ adk.ResumableAgent = (*WorkerAgent)(nil)

// NewWorkerAgent wires a constructed ChatModelAgent (and its gate/state/inbox)
// into an adk.Agent. inner must have been built with gate as its model so
// gate.History() reflects the inner run.
func NewWorkerAgent(_ context.Context, name, description, role, model string, inner *adk.ChatModelAgent, gate *gateModel, state *workerState, inbox *steerInbox) *WorkerAgent {
	return &WorkerAgent{name: name, description: description, role: role, model: model, inner: inner, gate: gate, state: state, inbox: inbox}
}

func (w *WorkerAgent) Name(context.Context) string        { return w.name }
func (w *WorkerAgent) Description(context.Context) string { return w.description }

// History is the worker's settled transcript (snapshot).
func (w *WorkerAgent) History() []*schema.Message {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]*schema.Message(nil), w.history...)
}

// State is the terminal-completion seam shared with agent_finish.
func (w *WorkerAgent) State() *workerState { return w.state }

// Inbox is the per-worker steer inbox (may be nil).
func (w *WorkerAgent) Inbox() *steerInbox { return w.inbox }

// ExtendTurns raises this worker's runtime turn ceiling by delta. It affects
// the next model call, including inside a currently-running invocation; it does
// not rebuild Eino's fixed MaxIterations (the default worker ceiling is
// MaxInt32, so the runtime limit is the effective one). Returns the new ceiling.
func (w *WorkerAgent) ExtendTurns(delta int) int {
	if w == nil || w.gate == nil {
		return 0
	}
	return w.gate.ExtendTurns(delta)
}

// ExtendBudget raises this worker's per-agent spend ceiling by usd and returns
// the effective cap. Runtime-only; it is not persisted across a restart.
func (w *WorkerAgent) ExtendBudget(usd float64) float64 {
	if w == nil || w.gate == nil || w.gate.meter == nil {
		return 0
	}
	return w.gate.meter.ExtendAgentBudget(w.gate.agentID, usd)
}

// Run executes the inner agent on history + new input, forwards every inner
// event, then (once the inner iterator closes) refreshes history from the gate
// and, if the worker called agent_finish, appends a synthetic assistant event
// whose content is the JSON WorkerCompletion so NewAgentTool returns it as the
// tool result. Interrupt events are forwarded unchanged so AgentTool's
// CompositeInterrupt can propagate the interrupt across the tool boundary.
func (w *WorkerAgent) Run(ctx context.Context, in *adk.AgentInput, opts ...adk.AgentRunOption) *adk.AsyncIterator[*adk.AgentEvent] {
	w.mu.Lock()
	combined := make([]*schema.Message, 0, len(w.history)+len(in.Messages))
	for _, m := range w.history {
		// The inner ChatModelAgent re-applies its own system instruction; a
		// carried system message would double it.
		if m != nil && m.Role != schema.System {
			combined = append(combined, m)
		}
	}
	w.mu.Unlock()
	if in != nil {
		combined = append(combined, in.Messages...)
	}

	streaming := in != nil && in.EnableStreaming
	return w.drive(func() *adk.AsyncIterator[*adk.AgentEvent] {
		return w.inner.Run(ctx, &adk.AgentInput{Messages: combined, EnableStreaming: streaming}, opts...)
	})
}

// Resume continues a worker run that was interrupted (approval or decision
// point) so adk.NewAgentTool can resume the worker across the tool boundary.
// It drives the same post-run bookkeeping as Run; the inner ChatModelAgent
// restores its own checkpointed transcript, so no input messages are passed.
func (w *WorkerAgent) Resume(ctx context.Context, info *adk.ResumeInfo, opts ...adk.AgentRunOption) *adk.AsyncIterator[*adk.AgentEvent] {
	return w.drive(func() *adk.AsyncIterator[*adk.AgentEvent] {
		return w.inner.Resume(ctx, info, opts...)
	})
}

// drive runs start (the inner Run or Resume) under runMu, forwards its events,
// refreshes the carried history and posts the synthetic completion. See Run.
func (w *WorkerAgent) drive(start func() *adk.AsyncIterator[*adk.AgentEvent]) *adk.AsyncIterator[*adk.AgentEvent] {
	iter, gen := adk.NewAsyncIteratorPair[*adk.AgentEvent]()
	go func() {
		defer gen.Close()
		// One run at a time per worker: see runMu.
		w.runMu.Lock()
		defer w.runMu.Unlock()
		// A completed worker can be resumed with a follow-up; clear the previous
		// terminal completion before the new turn, otherwise the post-run check
		// would repost the old completion without ever calling the model.
		if w.state != nil {
			w.state.Reset()
		}
		inner := start()
		interrupted := false
		for {
			ev, ok := inner.Next()
			if !ok {
				break
			}
			if ev != nil && ev.Action != nil && ev.Action.Interrupted != nil {
				interrupted = true
			}
			if ev != nil {
				gen.Send(ev)
			}
		}
		// Refresh the carried transcript from the gate's settled history.
		settled := w.gate.History()
		w.mu.Lock()
		w.history = settled
		w.mu.Unlock()
		// settled already contains every delivered steer; replaying carried
		// on the next invocation would show each one twice. After an interrupt
		// Resume restores the inner checkpoint, which never held the steer, so
		// the gate keeps carrying it.
		if !interrupted {
			w.gate.carried = nil
		}

		// A finished worker posts its structured completion as the LAST event so
		// NewAgentTool's text extraction returns the JSON. Never do this after an
		// interrupt: the interrupt event must stay last for CompositeInterrupt.
		if !interrupted && w.state != nil && w.state.Finished() {
			c := w.state.Completion()
			c.Name = w.name
			c.Role = w.role
			if c.Status == "" {
				c.Status = events.AgentCompleted
			}
			msg := schema.AssistantMessage(marshalJSON(c), nil)
			// Keep the completion in the worker's own transcript so a follow-up
			// sees what it reported, not only the pre-finish turns.
			w.mu.Lock()
			w.history = append(w.history, msg)
			w.mu.Unlock()
			ev := adk.EventFromMessage(msg, nil, schema.Assistant, "")
			ev.AgentName = w.name
			gen.Send(ev)
		}
	}()

	return iter
}

// Reset clears a previous terminal completion so a follow-up run starts from a
// clean state. It is called at the beginning of every WorkerAgent.Run; the
// agent_finish tool later marks the new run finished if the worker terminates.
func (w *workerState) Reset() {
	if w == nil {
		return
	}
	w.mu.Lock()
	w.finished = false
	w.completion = WorkerCompletion{}
	w.mu.Unlock()
}
