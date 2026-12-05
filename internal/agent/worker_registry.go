package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"

	"parrier/internal/events"
)

// Registry-local status strings for WorkerInfo.Status. These are distinct
// from the wire-protocol agent_finished statuses in package events
// (completed/exited/failed/stale): idle means registered but never invoked,
// running means an Invoke call is currently executing. The terminal values
// are set by the caller (run.go / pursue.go) via SetStatus once Invoke
// returns.
const (
	workerIdle    = "idle"
	workerRunning = "running"
)

// WorkerFactory builds one worker from a validated spec. depth is the worker's
// own depth (parentDepth+1). The registry owns naming and limits; the factory
// owns model/tool/gate construction.
type WorkerFactory func(ctx context.Context, spec AgentSpec, name string, depth int) (*WorkerAgent, error)

// WorkerInfo is the registry's view of one worker, shaped for the rail/state
// readers that consume it.
type WorkerInfo struct {
	Name           string `json:"name"`
	Role           string `json:"role"`
	Model          string `json:"model"`
	Task           string `json:"task"`
	Parent         string `json:"parent"`
	Depth          int    `json:"depth"`
	Status         string `json:"status"`
	StartedAtMS    int64  `json:"started_at_ms"`
	LastActivityMS int64  `json:"last_activity_ms"`
	// TodoID is the lead todo this worker covers (AgentSpec.TodoID), ticked as
	// the worker starts and ends. Empty when the spec named none.
	TodoID string `json:"todo_id,omitempty"`
}

// WorkerRegistry owns worker naming, spawn limits, the shared concurrency
// semaphore, and the per-worker invokable tool. It does NOT run workers: Spawn
// registers a worker-as-tool and returns; the parent model invokes it when it
// chooses, and the semaphore bounds how many run at once.
type WorkerRegistry struct {
	factory       WorkerFactory
	maxTotal      int
	maxConcurrent int
	maxDepth      int
	sem           chan struct{}
	// emit publishes events (agent_started on first Invoke); nil-safe, set via
	// SetEmit. Not a constructor parameter so every existing test construction
	// of NewWorkerRegistry keeps compiling.
	emit func(*events.Event)

	mu        sync.Mutex
	nameTaken map[string]bool
	byName    map[string]*WorkerInfo
	workers   map[string]*WorkerAgent
	tools     map[string]tool.InvokableTool
	order     []string
	// started marks a worker that has had agent_started emitted for it
	// already (its first Invoke). A worker re-invoked later (steer follow-up,
	// pursue_finding continuing the same worker) must not emit it again.
	started map[string]bool
	// inflight counts how many invocations of each worker tool are executing
	// right now. finish_scan's "no active children" guard reads this (via
	// InFlight), not status: a worker is "active" from Start (or Invoke) until
	// its invocation ends, including while parked on an operator decision.
	inflight map[string]int
	// cancels holds the cancel func of every in-flight invocation of each
	// worker, keyed by name and then by a per-invocation id. Two overlapping
	// calls to the same worker each get an entry; StopAgent cancels all of
	// them, and each Invoke removes only its own entry when its call returns.
	cancels   map[string]map[uint64]context.CancelFunc
	cancelSeq uint64

	// Background runs (Start). Guarded by mu.
	baseCtx     context.Context
	store       adk.CheckPointStore
	operator    bool
	onDone      func(name, out string, err error) string
	closed      bool
	bgSeq       uint64
	bgWG        sync.WaitGroup
	completions []WorkerCompletionText
	bgPending   map[string]*bgPending
	// changed is closed and replaced on every completion, invocation end, so
	// WaitCompletions can block on it and re-check.
	changed chan struct{}
}

// NewWorkerRegistry builds a registry. maxConcurrent < 1 is clamped to 1.
func NewWorkerRegistry(factory WorkerFactory, maxTotal, maxConcurrent, maxDepth int) *WorkerRegistry {
	return &WorkerRegistry{
		factory: factory, maxTotal: maxTotal, maxConcurrent: maxInt(maxConcurrent, 1), maxDepth: maxDepth,
		sem:       make(chan struct{}, maxInt(maxConcurrent, 1)),
		nameTaken: map[string]bool{"lead": true},
		byName:    map[string]*WorkerInfo{},
		workers:   map[string]*WorkerAgent{},
		tools:     map[string]tool.InvokableTool{},
		started:   map[string]bool{},
		inflight:  map[string]int{},
		cancels:   map[string]map[uint64]context.CancelFunc{},
		store:     newMemCheckPointStore(),
		bgPending: map[string]*bgPending{},
		changed:   make(chan struct{}),
	}
}

// SetEmit wires the event sink Invoke uses to fire agent_started on a
// worker's first invocation. Unset (nil) means no event is emitted, which is
// fine for tests that only exercise registry mechanics.
func (r *WorkerRegistry) SetEmit(emit func(*events.Event)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.emit = emit
}

// Spawn validates the batch as one atomic unit, then registers each worker as a
// semaphore-bounded invokable tool. It returns the assigned names; it never
// runs or waits for the workers.
func (r *WorkerRegistry) Spawn(ctx context.Context, specs []AgentSpec, parent string, depth int) ([]string, error) {
	if len(specs) == 0 {
		return nil, fmt.Errorf("at least one agent spec is required")
	}
	if len(specs) > r.maxConcurrent {
		return nil, fmt.Errorf("batch of %d exceeds max concurrent agents %d", len(specs), r.maxConcurrent)
	}
	if depth > r.maxDepth {
		return nil, fmt.Errorf("agent depth %d exceeds max depth %d (parent %s)", depth, r.maxDepth, parent)
	}
	for _, spec := range specs {
		if !validRoles[spec.Role] {
			return nil, fmt.Errorf("invalid role %q (want recon, exploit, validate, report, cleanup)", spec.Role)
		}
		if strings.TrimSpace(spec.Task) == "" {
			return nil, fmt.Errorf("worker task is required")
		}
	}

	r.mu.Lock()
	if len(r.order)+len(specs) > r.maxTotal {
		used := len(r.order)
		r.mu.Unlock()
		return nil, fmt.Errorf("spawning %d workers would exceed max total agents %d (already %d)", len(specs), r.maxTotal, used)
	}
	// Reserve unique role-based names first so a mid-batch factory failure does
	// not leave half a batch registered under taken names.
	names := make([]string, 0, len(specs))
	for _, spec := range specs {
		names = append(names, r.reserveNameLocked(string(spec.Role)))
	}
	r.mu.Unlock()

	registered := make([]string, 0, len(specs))
	for i, spec := range specs {
		name := names[i]
		worker, err := r.factory(ctx, spec, name, depth)
		if err != nil {
			r.rollback(registered, names)
			return nil, fmt.Errorf("build worker %s: %w", name, err)
		}
		base := adk.NewAgentTool(ctx, worker)
		inv, ok := base.(tool.InvokableTool)
		if !ok {
			r.rollback(registered, names)
			return nil, fmt.Errorf("worker %s tool is not invokable", name)
		}
		r.mu.Lock()
		r.workers[name] = worker
		r.tools[name] = &limitedTool{next: inv, sem: r.sem}
		r.byName[name] = &WorkerInfo{
			// Spawn only registers the worker as a callable tool; it has not
			// run yet, so it starts idle (not running) and agent_started is
			// not emitted until Invoke actually calls it. worker.model fills
			// in the resolved model ref for that deferred event.
			Name: name, Role: string(spec.Role), Model: worker.model, Task: spec.Task, Parent: parent, Depth: depth,
			Status: workerIdle, StartedAtMS: nowMS(), LastActivityMS: nowMS(),
			TodoID: spec.TodoID,
		}
		r.order = append(r.order, name)
		r.mu.Unlock()
		registered = append(registered, name)
	}
	return registered, nil
}

// reserveNameLocked assigns a unique role-based name (recon, recon-2, …).
func (r *WorkerRegistry) reserveNameLocked(role string) string {
	base := strings.TrimSpace(role)
	if base == "" {
		base = "worker"
	}
	name := base
	for n := 2; r.nameTaken[name]; n++ {
		name = fmt.Sprintf("%s-%d", base, n)
	}
	r.nameTaken[name] = true
	return name
}

// rollback undoes a partially registered batch after a factory failure: every
// reserved name is released and any already-registered worker is removed.
func (r *WorkerRegistry) rollback(registered, reserved []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, name := range reserved {
		delete(r.nameTaken, name)
	}
	kept := r.order[:0]
	skip := map[string]bool{}
	for _, name := range registered {
		skip[name] = true
		delete(r.workers, name)
		delete(r.tools, name)
		delete(r.byName, name)
	}
	for _, name := range r.order {
		if !skip[name] {
			kept = append(kept, name)
		}
	}
	r.order = append([]string(nil), kept...)
}

// List is every worker in spawn order.
func (r *WorkerRegistry) List() []WorkerInfo {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]WorkerInfo, 0, len(r.order))
	for _, name := range r.order {
		if info := r.byName[name]; info != nil {
			out = append(out, *info)
		}
	}
	return out
}

// ToolInfos returns the schema for every registered worker tool (for the
// parent's dynamic tool-info provider).
func (r *WorkerRegistry) ToolInfos(ctx context.Context) []*schema.ToolInfo {
	r.mu.Lock()
	tools := make([]tool.InvokableTool, 0, len(r.order))
	for _, name := range r.order {
		if t := r.tools[name]; t != nil {
			tools = append(tools, t)
		}
	}
	r.mu.Unlock()
	out := make([]*schema.ToolInfo, 0, len(tools))
	for _, t := range tools {
		if info, err := t.Info(ctx); err == nil && info != nil {
			out = append(out, info)
		}
	}
	return out
}

// Lookup returns a worker's invokable tool.
func (r *WorkerRegistry) Lookup(name string) (tool.InvokableTool, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.tools[name]
	return t, ok
}

// Invoke runs a worker tool by name. handled is false when no such worker
// exists, so a caller can fall back to its unknown-tool message. The call
// runs under its own cancelable context, derived from ctx and stashed under
// name so StopAgent can cancel this ONE invocation without touching the lead
// or any other worker; the entry is removed as soon as the call returns,
// cancelled or not.
func (r *WorkerRegistry) Invoke(ctx context.Context, name, argsJSON string) (string, bool, error) {
	t, ok := r.Lookup(name)
	if !ok {
		return "", false, nil
	}
	r.beginInvoke(name)
	cctx, cancel := context.WithCancel(ctx)
	r.mu.Lock()
	r.inflight[name]++
	r.cancelSeq++
	id := r.cancelSeq
	if r.cancels[name] == nil {
		r.cancels[name] = map[uint64]context.CancelFunc{}
	}
	r.cancels[name][id] = cancel
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		if r.inflight[name] > 0 {
			r.inflight[name]--
		}
		delete(r.cancels[name], id)
		if len(r.cancels[name]) == 0 {
			delete(r.cancels, name)
		}
		r.notifyLocked()
		r.mu.Unlock()
		cancel() // release resources even when the call finished on its own
	}()
	out, err := t.InvokableRun(cctx, argsJSON)
	return out, true, err
}

// StopAgent cancels every in-flight invocation of name, returning true. False
// means nothing to stop: name is idle or unknown — never a panic, and never a
// reach into the lead or another worker.
func (r *WorkerRegistry) StopAgent(name string) bool {
	r.mu.Lock()
	cancels := make([]context.CancelFunc, 0, len(r.cancels[name]))
	for _, cancel := range r.cancels[name] {
		cancels = append(cancels, cancel)
	}
	r.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
	return len(cancels) > 0
}

// InFlight lists the workers whose tool call is executing right now, in spawn
// order. It is the finish_scan guard (lc.activeChildren): a worker counts as an
// active child while an invocation of it (background or synchronous) is running.
func (r *WorkerRegistry) InFlight() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, name := range r.order {
		if r.inflight[name] > 0 {
			out = append(out, name)
		}
	}
	return out
}

// Worker returns the WorkerAgent registered under name (for history persistence
// and steer delivery).
func (r *WorkerRegistry) Worker(name string) (*WorkerAgent, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	w, ok := r.workers[name]
	return w, ok
}

// Steer delivers operator steer text to one worker's inbox. The worker drains it
// at its next model call, so a steer never kills the run. False when no worker
// with that name exists or it has no invocation running (nothing would drain it).
func (r *WorkerRegistry) Steer(name, text string) bool {
	w, ok := r.Worker(name)
	if !ok || w == nil {
		return false
	}
	r.mu.Lock()
	running := r.inflight[name] > 0
	r.mu.Unlock()
	if !running {
		return false
	}
	w.Inbox().Push(text)
	return true
}

// Extend raises one worker's runtime turn ceiling and/or per-agent spend cap.
// It applies to the live WorkerAgent (including a running invocation) and is
// runtime-only, not persisted. Returns the effective values and whether the
// worker exists.
func (r *WorkerRegistry) Extend(name string, turns int, budgetUSD float64) (int, float64, bool) {
	w, ok := r.Worker(name)
	if !ok || w == nil {
		return 0, 0, false
	}
	newTurns, newBudget := 0, 0.0
	if turns > 0 {
		newTurns = w.ExtendTurns(turns)
	}
	if budgetUSD > 0 {
		newBudget = w.ExtendBudget(budgetUSD)
	}
	return newTurns, newBudget, true
}

// Active lists workers not yet in a terminal status, in spawn order.
func (r *WorkerRegistry) Active() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, name := range r.order {
		if info := r.byName[name]; info != nil && info.Status == workerRunning {
			out = append(out, name)
		}
	}
	return out
}

// Total is the number of spawned workers.
func (r *WorkerRegistry) Total() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.order)
}

// TodoID returns the lead todo a worker covers, or "" when it has none.
func (r *WorkerRegistry) TodoID(name string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if info := r.byName[name]; info != nil {
		return info.TodoID
	}
	return ""
}

// SetStatus records a worker's terminal (or current) status.
func (r *WorkerRegistry) SetStatus(name, status string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if info := r.byName[name]; info != nil {
		info.Status = status
		info.LastActivityMS = nowMS()
	}
}

// beginInvoke marks name running and, on its first-ever invocation only,
// fires agent_started exactly once — subsequent invocations (steer
// follow-ups, pursue_finding continuing the same worker) update status
// without re-emitting it. This is the single chokepoint both run.go's
// unknown-tool dispatch and pursue_finding's direct call go through, so
// "first invocation" is well-defined regardless of caller.
func (r *WorkerRegistry) beginInvoke(name string) {
	r.mu.Lock()
	info := r.byName[name]
	firstTime := info != nil && !r.started[name]
	var role, model string
	if info != nil {
		r.started[name] = true
		info.Status = workerRunning
		info.LastActivityMS = nowMS()
		role, model = info.Role, info.Model
	}
	emit := r.emit
	r.mu.Unlock()
	if firstTime && emit != nil {
		emit(events.NewAgentStarted(name, role, model))
	}
}

// limitedTool bounds a worker tool to the shared concurrency semaphore: at most
// maxConcurrent workers run their InvokableRun at once. Info delegates
// unguarded so tool discovery never blocks on a full semaphore.
type limitedTool struct {
	next tool.InvokableTool
	sem  chan struct{}
}

func (t *limitedTool) Info(ctx context.Context) (*schema.ToolInfo, error) {
	return t.next.Info(ctx)
}

func (t *limitedTool) InvokableRun(ctx context.Context, args string, opts ...tool.Option) (string, error) {
	select {
	case t.sem <- struct{}{}:
		defer func() { <-t.sem }()
	case <-ctx.Done():
		return "", ctx.Err()
	}
	return t.next.InvokableRun(ctx, args, opts...)
}

// ErrWorkerNeedsOperator ends a background worker whose run paused for an
// operator decision when no operator is connected to answer it.
var ErrWorkerNeedsOperator = errors.New("worker paused for an operator decision but no operator is connected")

// ErrWorkerBusy is returned by Start when the worker already has an invocation in flight.
var ErrWorkerBusy = errors.New("worker is already running")

// workerTickEvery is how often a blocked WaitCompletions calls its tick.
const workerTickEvery = 30 * time.Second

// WorkerCompletionText is one finished background invocation's lead-facing text.
type WorkerCompletionText struct{ Name, Text string }

// bgPending is one operator request a background worker is parked on. resume is
// buffered so ResolveDecision never blocks on a worker that is not yet waiting.
type bgPending struct {
	reqID  string
	worker string
	einoID string
	kind   string
	cpID   string
	resume chan OperatorItem
}

// memCheckPointStore is the default checkpoint store for background runs when
// SetCheckPointStore was never given a real one.
type memCheckPointStore struct {
	mu sync.Mutex
	m  map[string][]byte
}

var _ adk.CheckPointStore = (*memCheckPointStore)(nil)

func newMemCheckPointStore() *memCheckPointStore {
	return &memCheckPointStore{m: map[string][]byte{}}
}

func (s *memCheckPointStore) Get(_ context.Context, key string) ([]byte, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, ok := s.m[key]
	return data, ok, nil
}

func (s *memCheckPointStore) Set(_ context.Context, key string, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[key] = append([]byte(nil), data...)
	return nil
}

// SetBaseContext sets the run-scoped context background workers derive from.
// It is deliberately not the lead's tool-call context, which ends with the call.
func (r *WorkerRegistry) SetBaseContext(ctx context.Context) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.baseCtx = ctx
}

// SetCheckPointStore sets the store for per-invocation worker runners. nil
// falls back to an in-memory store.
func (r *WorkerRegistry) SetCheckPointStore(store adk.CheckPointStore) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if store == nil {
		store = newMemCheckPointStore()
	}
	r.store = store
}

// SetOperator says whether an operator can answer a worker's decision request.
// False (the default) ends a worker that pauses for one with ErrWorkerNeedsOperator.
func (r *WorkerRegistry) SetOperator(available bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.operator = available
}

// SetOnDone sets the hook called in the worker goroutine when a background
// invocation ends (not when it parks). Its return value is the lead-facing text
// queued for wait_for_workers. nil queues the output, or "worker <name> failed: <err>".
func (r *WorkerRegistry) SetOnDone(fn func(name, out string, err error) string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.onDone = fn
}

// Start launches one invocation of a registered worker in a background goroutine
// and returns at once. handled is false when no such worker exists. err is
// ErrWorkerBusy when the worker already has an invocation running. post (may be
// nil) runs after the global OnDone and may replace the queued text.
func (r *WorkerRegistry) Start(name, argsJSON string, post func(text string, err error) string) (bool, error) {
	r.mu.Lock()
	worker, ok := r.workers[name]
	if !ok {
		r.mu.Unlock()
		return false, nil
	}
	if r.closed {
		r.mu.Unlock()
		return true, errors.New("worker registry is shut down")
	}
	if r.inflight[name] > 0 {
		r.mu.Unlock()
		return true, ErrWorkerBusy
	}
	parent := r.baseCtx
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	r.inflight[name]++
	r.cancelSeq++
	id := r.cancelSeq
	if r.cancels[name] == nil {
		r.cancels[name] = map[uint64]context.CancelFunc{}
	}
	r.cancels[name][id] = cancel
	r.bgSeq++
	cpID := fmt.Sprintf("worker-%s-%d", name, r.bgSeq)
	var fallbackTask string
	if info := r.byName[name]; info != nil {
		fallbackTask = info.Task
	}
	store := r.store
	r.bgWG.Add(1)
	r.mu.Unlock()

	r.beginInvoke(name)
	go r.runBackground(ctx, cancel, id, name, worker, workerRequest(argsJSON, fallbackTask), cpID, store, post)
	return true, nil
}

// workerRequest is the message a worker receives. It mirrors adk.NewAgentTool,
// which reads the "request" field of the JSON args. When the caller omits
// arguments (e.g. `{}` after supplying the task in spawn_agents), it falls back
// to the worker's registered task so providers never receive an empty user
// message (which Anthropic rejects with HTTP 400).
func workerRequest(argsJSON, fallbackTask string) string {
	var req struct {
		Request string `json:"request"`
	}
	if err := json.Unmarshal([]byte(argsJSON), &req); err != nil {
		if strings.TrimSpace(argsJSON) != "" {
			// Not the tool's JSON shape: pass the raw text through as the request.
			return argsJSON
		}
	} else if strings.TrimSpace(req.Request) != "" {
		return req.Request
	}
	if strings.TrimSpace(fallbackTask) != "" {
		return fallbackTask
	}
	return "Execute your assigned task."
}

// runBackground is the body of one background invocation's goroutine. It waits
// for a semaphore slot, runs the worker, then queues the completion and drops
// inflight under one lock, so WaitCompletions never sees "nothing in flight,
// nothing queued" for a finished worker.
func (r *WorkerRegistry) runBackground(ctx context.Context, cancel context.CancelFunc, id uint64, name string, worker *WorkerAgent, msg, cpID string, store adk.CheckPointStore, post func(string, error) string) {
	var out string
	var err error
	func() {
		defer func() {
			if p := recover(); p != nil {
				err = fmt.Errorf("worker %s panicked: %v", name, p)
			}
		}()
		select {
		case r.sem <- struct{}{}:
			defer func() { <-r.sem }()
			out, err = r.drainWorker(ctx, name, worker, msg, cpID, store)
		case <-ctx.Done():
			err = ctx.Err()
		}
	}()

	r.mu.Lock()
	onDone := r.onDone
	r.mu.Unlock()
	text := completionText(name, out, err, onDone, post)

	r.mu.Lock()
	r.completions = append(r.completions, WorkerCompletionText{Name: name, Text: text})
	if r.inflight[name] > 0 {
		r.inflight[name]--
	}
	delete(r.cancels[name], id)
	if len(r.cancels[name]) == 0 {
		delete(r.cancels, name)
	}
	r.notifyLocked()
	r.mu.Unlock()
	cancel()
	r.bgWG.Done()
}

// completionText applies OnDone then post. A panicking callback becomes the
// queued text instead of leaving the invocation unfinished.
func completionText(name, out string, err error, onDone func(string, string, error) string, post func(string, error) string) (text string) {
	defer func() {
		if p := recover(); p != nil {
			text = fmt.Sprintf("worker %s failed: completion callback panicked: %v", name, p)
		}
	}()
	text = out
	switch {
	case onDone != nil:
		text = onDone(name, out, err)
	case err != nil:
		text = fmt.Sprintf("worker %s failed: %v", name, err)
	}
	if post != nil {
		text = post(text, err)
	}
	return text
}

// drainWorker runs one background invocation to its end. On an interrupt it
// parks until an operator answers every request, then resumes the same
// checkpoint. The result is what adk.NewAgentTool would return: the text of the
// last event of the final run.
func (r *WorkerRegistry) drainWorker(ctx context.Context, name string, worker *WorkerAgent, msg, cpID string, store adk.CheckPointStore) (string, error) {
	// The checkpoint only matters while this invocation can still resume.
	defer func() {
		if d, ok := store.(adk.CheckPointDeleter); ok {
			_ = d.Delete(context.Background(), cpID)
		}
	}()
	runner := adk.NewRunner(ctx, adk.RunnerConfig{Agent: worker, CheckPointStore: store, EnableStreaming: false})
	iter := runner.Run(ctx, []*schema.Message{schema.UserMessage(msg)}, adk.WithCheckPointID(cpID))
	for {
		var last *adk.AgentEvent
		var runErr error
		var ics []*adk.InterruptCtx
		for {
			ev, ok := iter.Next()
			if !ok {
				break
			}
			if ev == nil {
				continue
			}
			if ev.Err != nil {
				if runErr == nil {
					runErr = ev.Err
				}
				continue
			}
			last = ev
			if ev.Action != nil && ev.Action.Interrupted != nil {
				ics = append(ics, ev.Action.Interrupted.InterruptContexts...)
			}
		}
		if runErr != nil {
			return "", runErr
		}
		if len(ics) == 0 {
			if last == nil {
				return "", errors.New("no event returned")
			}
			if final := messageOf(last); final != nil {
				return final.Content, nil
			}
			return "", nil
		}

		r.mu.Lock()
		operator := r.operator
		r.mu.Unlock()
		if !operator {
			return "", ErrWorkerNeedsOperator
		}
		targets, err := r.park(ctx, name, cpID, ics)
		if err != nil {
			return "", err
		}
		resumed, err := runner.ResumeWithParams(ctx, cpID, &adk.ResumeParams{Targets: targets})
		if err != nil {
			return "", err
		}
		iter = resumed
	}
}

// park registers every request one interrupt raised, emits decision_requested
// for each, and blocks until all are answered or ctx ends. The result maps each
// Eino interrupt id to its resume value.
func (r *WorkerRegistry) park(ctx context.Context, name, cpID string, ics []*adk.InterruptCtx) (map[string]any, error) {
	var reqs []*bgPending
	defer func() { r.dropPending(reqs) }()
	for _, ic := range ics {
		if ic == nil {
			continue
		}
		reqID, kind, ev := describeInterrupt(ic)
		if kind == "" {
			return nil, fmt.Errorf("worker %s paused on a request the operator cannot answer", name)
		}
		if reqID == "" {
			reqID = ic.ID
		}
		p := &bgPending{reqID: reqID, worker: name, einoID: ic.ID, kind: kind, cpID: cpID, resume: make(chan OperatorItem, 1)}
		r.mu.Lock()
		r.bgPending[reqID] = p
		r.mu.Unlock()
		reqs = append(reqs, p)
		if ev != nil {
			if ev.Agent == "" {
				ev.Agent = name
			}
			r.emitEvent(ev)
		}
	}
	if len(reqs) == 0 {
		return nil, fmt.Errorf("worker %s paused without a resumable request", name)
	}
	// A parked worker does no work: give its concurrency slot back while the
	// operator decides, and take one again before resuming (the caller's
	// deferred release expects the slot held).
	<-r.sem
	defer func() { r.sem <- struct{}{} }()
	targets := make(map[string]any, len(reqs))
	for _, p := range reqs {
		select {
		case it := <-p.resume:
			targets[p.einoID] = decisionValue(p.kind, it)
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return targets, nil
}

// dropPending forgets requests a parked worker no longer waits on.
func (r *WorkerRegistry) dropPending(reqs []*bgPending) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range reqs {
		if r.bgPending[p.reqID] == p {
			delete(r.bgPending, p.reqID)
		}
	}
}

// ResolveDecision routes an operator decision to a background worker parked on
// the request with this exact ID. false means no such parked worker request.
func (r *WorkerRegistry) ResolveDecision(item OperatorItem) bool {
	if item.ID == "" {
		return false
	}
	r.mu.Lock()
	p, ok := r.bgPending[item.ID]
	if !ok {
		r.mu.Unlock()
		return false
	}
	delete(r.bgPending, item.ID)
	r.mu.Unlock()
	p.resume <- item
	r.emitEvent(events.NewDecisionResolved(item.ID, item.Decision, item.Scope, "operator"))
	return true
}

// WaitCompletions blocks until a completion is queued, or nothing is in flight,
// or ctx ends. It removes and returns every queued completion in completion
// order. While blocked it calls tick every workerTickEvery, if tick is set.
func (r *WorkerRegistry) WaitCompletions(ctx context.Context, tick func()) ([]WorkerCompletionText, error) {
	var tickC <-chan time.Time
	if tick != nil {
		t := time.NewTicker(workerTickEvery)
		defer t.Stop()
		tickC = t.C
	}
	for {
		r.mu.Lock()
		if len(r.completions) > 0 || r.runningLocked() == 0 {
			out := r.completions
			r.completions = nil
			r.mu.Unlock()
			return out, nil
		}
		changed := r.changed
		r.mu.Unlock()
		select {
		case <-changed:
		case <-tickC:
			tick()
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// PendingCompletions is the number of finished invocations not yet collected.
func (r *WorkerRegistry) PendingCompletions() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.completions)
}

// Shutdown cancels every in-flight invocation (background and synchronous) and
// waits for all background goroutines to exit. It is idempotent, and Start
// returns an error after it.
func (r *WorkerRegistry) Shutdown() {
	r.mu.Lock()
	r.closed = true
	var cancels []context.CancelFunc
	for _, byID := range r.cancels {
		for _, cancel := range byID {
			cancels = append(cancels, cancel)
		}
	}
	r.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
	r.bgWG.Wait()
}

// emitEvent sends ev through the wired sink, if any.
func (r *WorkerRegistry) emitEvent(ev *events.Event) {
	r.mu.Lock()
	emit := r.emit
	r.mu.Unlock()
	if emit != nil && ev != nil {
		emit(ev)
	}
}

// runningLocked counts invocations in flight, background or synchronous. Caller holds mu.
func (r *WorkerRegistry) runningLocked() int {
	n := 0
	for _, c := range r.inflight {
		n += c
	}
	return n
}

// notifyLocked wakes every WaitCompletions blocked on the current changed channel.
// Caller holds mu.
func (r *WorkerRegistry) notifyLocked() {
	close(r.changed)
	r.changed = make(chan struct{})
}
