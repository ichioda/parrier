package events

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
)

// SeizeError is returned by Gate once the orchestrator has seized the run.
type SeizeError struct{ Reason string }

func (e *SeizeError) Error() string {
	if e.Reason == "" {
		return "run seized by orchestrator"
	}
	return "run seized by orchestrator: " + e.Reason
}

// ControllerHooks observes control transitions. Hooks are called after the
// controller lock is released, so they may emit events or call back into the
// controller.
type ControllerHooks struct {
	// OnStatus fires on entry to paused, on resume to live, and on seize to
	// stopped.
	OnStatus func(status string)
	// OnNotice reports malformed/unknown control lines and instruction
	// acknowledgements. It never fails the run.
	OnNotice func(text string)
	// OnInstructionsChanged reports the current pending instruction queue
	// after a command is queued or drained. Resume persistence uses it.
	OnInstructionsChanged func(pending []string)
}

// Controller is the stdin control channel: pause/resume/seize/instruction.
//
// Gate blocks while paused and returns *SeizeError once seized. The engine
// calls Gate before every model request and every tool dispatch, which is the
// contract's guarantee: while paused no model call is made and no tool runs.
//
// Gate alone only stops the NEXT request. The canceler registry below aborts
// the request already on the wire, so a pause/seize takes effect now instead of
// at the end of the current turn.
type Controller struct {
	mu           sync.Mutex
	pauseCh      chan struct{}
	seized       bool
	seizeReason  string
	instructions []string
	hooks        ControllerHooks
	// cancelers holds one cancel func per in-flight model call. Register adds,
	// the call's release removes, and pause/seize drains the whole set.
	cancelers  map[int]context.CancelFunc
	nextCancel int
	// cancelerAgents maps canceler id to the agent that registered it, so a
	// per-agent pause only aborts that agent's in-flight calls.
	cancelerAgents map[int]string
	// toolCancelers holds in-flight tool calls; only Seize drains it.
	toolCancelers map[int]context.CancelFunc
	// agentInstructions queues instructions addressed to ONE agent. They are
	// drained only by that agent's Gate; the global queue stays untouched.
	agentInstructions map[string][]string
	// agentPaused tracks which agents are individually paused (their Gate
	// blocks until Resume clears it).
	agentPaused map[string]bool
}

// NewController builds a controller in the live state.
func NewController(hooks ControllerHooks) *Controller {
	return &Controller{hooks: hooks}
}

type controlCommand struct {
	Type   string `json:"type"`
	Reason string `json:"reason"`
	Text   string `json:"text"`
	Agent  string `json:"agent"`
}

// Serve reads NDJSON control commands until EOF or ctx cancellation.
// Malformed lines and unknown types are reported through OnNotice and
// ignored; they never crash the run.
func (c *Controller) Serve(ctx context.Context, r io.Reader) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var cmd controlCommand
		if err := json.Unmarshal([]byte(line), &cmd); err != nil {
			c.notice(fmt.Sprintf("ignored malformed control line: %v", err))
			continue
		}
		switch cmd.Type {
		case "pause":
			if cmd.Agent != "" {
				c.PauseAgent(cmd.Agent)
			} else {
				c.Pause()
			}
		case "resume":
			c.Resume()
		case "seize":
			c.Seize(cmd.Reason)
		case "instruction":
			if cmd.Agent != "" {
				c.QueueInstructionFor(cmd.Agent, cmd.Text)
			} else {
				c.QueueInstruction(cmd.Text)
			}
		default:
			c.notice(fmt.Sprintf("ignored unknown control command %q", cmd.Type))
		}
	}
	if err := scanner.Err(); err != nil {
		if errors.Is(err, context.Canceled) {
			return nil
		}
		return fmt.Errorf("control channel: %w", err)
	}
	return nil
}

// Register tracks one in-flight model call so a pause or seize can abort it.
// The returned context is a child of parent; release must run when the call
// returns. Registration is per call: a resumed run issues fresh requests and
// re-registers, so resume never has to un-cancel anything.
//
// If a pause or seize was applied between Gate and this call, the returned
// context is already cancelled — the request never reaches the wire.
func (c *Controller) Register(parent context.Context) (context.Context, func()) {
	return c.RegisterFor(parent, "")
}

// RegisterFor is Register with the calling agent's identity, so a per-agent
// pause only aborts that agent's in-flight calls.
func (c *Controller) RegisterFor(parent context.Context, agent string) (context.Context, func()) {
	ctx, cancel := context.WithCancel(parent)
	c.mu.Lock()
	if c.seized || c.pauseCh != nil {
		c.mu.Unlock()
		cancel()
		return ctx, func() {}
	}
	c.nextCancel++
	id := c.nextCancel
	if c.cancelers == nil {
		c.cancelers = map[int]context.CancelFunc{}
		c.cancelerAgents = map[int]string{}
	}
	c.cancelers[id] = cancel
	c.cancelerAgents[id] = agent
	c.mu.Unlock()
	return ctx, func() {
		c.mu.Lock()
		delete(c.cancelers, id)
		delete(c.cancelerAgents, id)
		c.mu.Unlock()
		cancel()
	}
}

// RegisterTool tracks one in-flight tool call. Unlike RegisterFor, only a seize
// cancels it: a pause holds the next dispatch at Gate but lets a running tool
// finish. If the run is already seized the returned context is cancelled.
func (c *Controller) RegisterTool(parent context.Context) (context.Context, func()) {
	ctx, cancel := context.WithCancel(parent)
	c.mu.Lock()
	if c.seized {
		c.mu.Unlock()
		cancel()
		return ctx, func() {}
	}
	c.nextCancel++
	id := c.nextCancel
	if c.toolCancelers == nil {
		c.toolCancelers = map[int]context.CancelFunc{}
	}
	c.toolCancelers[id] = cancel
	c.mu.Unlock()
	return ctx, func() {
		c.mu.Lock()
		delete(c.toolCancelers, id)
		c.mu.Unlock()
		cancel()
	}
}

// cancelInFlight aborts every registered model call and empties the registry.
// It returns how many requests it aborted. Cancels run outside the lock so an
// abort that reacts instantly cannot deadlock against a state transition.
func (c *Controller) cancelInFlight() int {
	return c.cancelInFlightFor("")
}

// cancelInFlightFor aborts in-flight calls. An empty agent aborts everything;
// a named agent aborts only that agent's calls.
func (c *Controller) cancelInFlightFor(agent string) int {
	c.mu.Lock()
	if agent == "" {
		cancelers := c.cancelers
		c.cancelers = nil
		c.cancelerAgents = nil
		c.mu.Unlock()
		for _, cancel := range cancelers {
			cancel()
		}
		return len(cancelers)
	}
	var matched []context.CancelFunc
	for id, cancel := range c.cancelers {
		if c.cancelerAgents[id] == agent {
			matched = append(matched, cancel)
			delete(c.cancelers, id)
			delete(c.cancelerAgents, id)
		}
	}
	c.mu.Unlock()
	for _, cancel := range matched {
		cancel()
	}
	return len(matched)
}

// cancelledNotice is the transcript line that explains an abort, so a model call
// that dies mid-flight does not look like a provider fault.
func cancelledNotice(verb string, n int) string {
	noun := "model calls"
	if n == 1 {
		noun = "model call"
	}
	return fmt.Sprintf("%s applied: cancelled %d in-flight %s", verb, n, noun)
}

// PauseAgent aborts ONE agent's in-flight calls without holding the whole run.
// The agent's next Gate call blocks until Resume (the run-level pause state is
// untouched: other agents keep running).
func (c *Controller) PauseAgent(agent string) {
	n := c.cancelInFlightFor(agent)
	c.mu.Lock()
	if c.agentPaused == nil {
		c.agentPaused = map[string]bool{}
	}
	c.agentPaused[agent] = true
	c.mu.Unlock()
	c.notice(cancelledNotice("pause ["+agent+"]", n))
}

// ResumeAgent releases ONE agent's pause. The run-level state and other agents'
// pauses are untouched, and no run status is emitted.
func (c *Controller) ResumeAgent(agent string) {
	c.mu.Lock()
	delete(c.agentPaused, agent)
	c.mu.Unlock()
}

// InterruptFor cancels one agent's in-flight model calls without pausing it;
// the agent's next call proceeds normally. Returns how many were cancelled.
func (c *Controller) InterruptFor(agent string) int {
	n := c.cancelInFlightFor(agent)
	if n > 0 {
		c.notice(cancelledNotice("interrupt ["+agent+"]", n))
	}
	return n
}

// Pause enters the paused state. Repeated pauses are idempotent. An in-flight
// model call is aborted; the next Gate holds the run until Resume.
func (c *Controller) Pause() {
	c.mu.Lock()
	if c.seized || c.pauseCh != nil {
		c.mu.Unlock()
		return
	}
	c.pauseCh = make(chan struct{})
	c.mu.Unlock()
	c.status(StatusPaused)
	if n := c.cancelInFlight(); n > 0 {
		c.notice(cancelledNotice("pause", n))
	}
}

// Resume releases the pause gate. It is a no-op when not paused.
func (c *Controller) Resume() {
	c.mu.Lock()
	ch := c.pauseCh
	if ch == nil && len(c.agentPaused) == 0 {
		c.mu.Unlock()
		return
	}
	c.pauseCh = nil
	c.agentPaused = nil
	if ch != nil {
		close(ch)
	}
	c.mu.Unlock()
	c.status(StatusLive)
}

// Seize stops the run. It aborts an in-flight model call and releases any
// blocked gate; the next Gate re-entry returns *SeizeError, which is how the
// run finalizes as stopped.
func (c *Controller) Seize(reason string) {
	c.mu.Lock()
	if c.seized {
		c.mu.Unlock()
		return
	}
	c.seized = true
	c.seizeReason = reason
	ch := c.pauseCh
	c.pauseCh = nil
	if ch != nil {
		close(ch)
	}
	tools := c.toolCancelers
	c.toolCancelers = nil
	c.mu.Unlock()
	for _, cancel := range tools {
		cancel()
	}
	c.status(StatusStopped)
	if n := c.cancelInFlight(); n > 0 {
		c.notice(cancelledNotice("seize", n))
	}
}

// Seized reports whether the run was seized and why.
func (c *Controller) Seized() (bool, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.seized, c.seizeReason
}

// Paused reports whether the pause gate is closed.
func (c *Controller) Paused() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pauseCh != nil
}

// Gate blocks while paused and fails after a seize. Call it before every model
// request and every tool dispatch.
// Gate blocks while paused and returns *SeizeError once seized. The engine
// calls Gate before every model request and every tool dispatch.
// A per-agent pause only blocks the named agent; a run-level pause blocks
// everyone.
func (c *Controller) Gate(ctx context.Context) error {
	return c.GateFor(ctx, "")
}

// GateFor is Gate with the calling agent's identity.
func (c *Controller) GateFor(ctx context.Context, agent string) error {
	for {
		c.mu.Lock()
		if c.seized {
			reason := c.seizeReason
			c.mu.Unlock()
			return &SeizeError{Reason: reason}
		}
		ch := c.pauseCh
		myPaused := agent != "" && c.agentPaused[agent]
		c.mu.Unlock()
		if ch == nil && !myPaused {
			return nil
		}
		if myPaused && ch == nil {
			// Only this agent is paused: wait for Resume (which clears all
			// per-agent pauses) or context death.
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(250 * time.Millisecond):
				// Poll: per-agent resume is not channel-based.
			}
			continue
		}
		select {
		case <-ch:
			// Resume or seize: loop to re-check the seized flag.
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// QueueInstruction queues one instruction. Resume also uses this to restore
// pending messages before Serve starts.
func (c *Controller) QueueInstruction(text string) {
	text = strings.TrimSpace(text)
	if text == "" {
		return
	}
	c.mu.Lock()
	c.instructions = append(c.instructions, text)
	pending := append([]string(nil), c.instructions...)
	c.mu.Unlock()
	c.instructionsChanged(pending)
}

// QueueInstructionFor queues one instruction for ONE agent. Only that agent's
// Gate drains it.
func (c *Controller) QueueInstructionFor(agent, text string) {
	agent = strings.TrimSpace(agent)
	text = strings.TrimSpace(text)
	if agent == "" || text == "" {
		return
	}
	c.mu.Lock()
	if c.agentInstructions == nil {
		c.agentInstructions = map[string][]string{}
	}
	c.agentInstructions[agent] = append(c.agentInstructions[agent], text)
	c.mu.Unlock()
}

// TakeInstructionsFor drains queued instructions for one agent. The agent's
// dedicated queue goes first; the global queue follows as fallback (global
// instructions still reach whoever calls next, which preserves the resume
// path and operator broadcast semantics).
func (c *Controller) TakeInstructionsFor(agent string) []string {
	c.mu.Lock()
	var out []string
	if agent != "" {
		out = append(out, c.agentInstructions[agent]...)
		delete(c.agentInstructions, agent)
	}
	if len(c.instructions) > 0 {
		out = append(out, c.instructions...)
		c.instructions = nil
	}
	c.mu.Unlock()
	if len(out) == 0 {
		return nil
	}
	c.instructionsChanged(nil)
	return out
}

// PendingInstructions returns a copy of the undrained queue.
func (c *Controller) PendingInstructions() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.instructions...)
}

// TakeInstructions drains queued orchestrator instructions. The lead calls this
// at the next model request and appends them as one extra-context document.
func (c *Controller) TakeInstructions() []string {
	c.mu.Lock()
	if len(c.instructions) == 0 {
		c.mu.Unlock()
		return nil
	}
	out := c.instructions
	c.instructions = nil
	c.mu.Unlock()
	c.instructionsChanged(nil)
	return out
}

func (c *Controller) status(status string) {
	if c.hooks.OnStatus != nil {
		c.hooks.OnStatus(status)
	}
}

func (c *Controller) notice(text string) {
	if c.hooks.OnNotice != nil {
		c.hooks.OnNotice(text)
	}
}

func (c *Controller) instructionsChanged(pending []string) {
	if c.hooks.OnInstructionsChanged != nil {
		c.hooks.OnInstructionsChanged(pending)
	}
}
