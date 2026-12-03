package events

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestEmitterEnvelopeAndSeqUnderConcurrency(t *testing.T) {
	var buf bytes.Buffer
	em := NewEmitter(&buf, "run-1")
	const n = 200
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if err := em.Emit(NewAgentMessage("agent", "hello")); err != nil {
				t.Errorf("emit: %v", err)
			}
		}(i)
	}
	wg.Wait()

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != n {
		t.Fatalf("got %d lines, want %d", len(lines), n)
	}
	seen := map[uint64]bool{}
	for _, line := range lines {
		var env Envelope
		if err := json.Unmarshal([]byte(line), &env); err != nil {
			t.Fatalf("bad line %q: %v", line, err)
		}
		if env.SchemaVersion != 2 || env.RunID != "run-1" {
			t.Fatalf("bad envelope %+v", env)
		}
		if env.Seq < 1 || env.Seq > n || seen[env.Seq] {
			t.Fatalf("bad seq %d", env.Seq)
		}
		seen[env.Seq] = true
		if env.Event == nil || env.Event.Type != "agent_message" {
			t.Fatalf("bad event %+v", env.Event)
		}
	}
	if em.Seq() != n {
		t.Fatalf("seq=%d want %d", em.Seq(), n)
	}
}

func TestEventShapesExact(t *testing.T) {
	cases := []struct {
		name string
		ev   *Event
		want string
	}{
		{
			"run_started",
			NewRunStarted("r", "https://t/", "deepseek/deepseek-chat", "quick", 1700000000000),
			`{"type":"run_started","run_id":"r","target":"https://t/","model":"deepseek/deepseek-chat","effort":"quick","started_at":1700000000000}`,
		},
		{"run_status_changed", NewStatus(StatusPaused), `{"type":"run_status_changed","status":"paused"}`},
		{"agent_started", NewAgentStarted("lead", "lead", "m"), `{"type":"agent_started","name":"lead","role":"lead","model":"m"}`},
		{"agent_finished", NewAgentFinished("lead", AgentCompleted), `{"type":"agent_finished","name":"lead","status":"completed"}`},
		{"tool_result false ok", NewToolResult("exec", "c1", false, "boom"), `{"type":"tool_result","tool":"exec","call_id":"c1","ok":false,"summary":"boom"}`},
		{"budget zero kept", NewBudget(0, 10, 0, 0, boolp(true)), `{"type":"budget_updated","spent_usd":0,"cap_usd":10,"input_tokens":0,"cached_input_tokens":0,"cost_complete":true}`},
		{"instruction delivered", NewInstructionDelivered("lead", 1), `{"type":"instruction_delivered","agent":"lead","count":1}`},
		{"coverage false kept", NewCoverage("s", "r", "reported", "e", false), `{"type":"coverage_recorded","surface":"s","risk_area":"r","outcome":"reported","evidence":"e","needs_follow_up":false}`},
		{
			"finding optional skipped",
			NewFinding(FindingRecorded{ID: "F-1", Title: "XSS", Severity: "high", Endpoints: []string{"https://t/"}}),
			`{"type":"finding_recorded","id":"F-1","title":"XSS","severity":"high","endpoints":["https://t/"]}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			line, err := tc.ev.MarshalLine("r", 1)
			if err != nil {
				t.Fatal(err)
			}
			// Unwrap the envelope so the payload shape is directly readable.
			var env struct {
				Event json.RawMessage `json:"event"`
			}
			if err := json.Unmarshal(line, &env); err != nil {
				t.Fatal(err)
			}
			var got, want any
			if err := json.Unmarshal(env.Event, &got); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal([]byte(tc.want), &want); err != nil {
				t.Fatalf("bad expectation: %v", err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("got  %s\nwant %s", env.Event, tc.want)
			}
		})
	}
}

func TestControllerPauseResumeLifecycle(t *testing.T) {
	var mu sync.Mutex
	var statuses, notices []string
	c := NewController(ControllerHooks{
		OnStatus: func(s string) { mu.Lock(); statuses = append(statuses, s); mu.Unlock() },
		OnNotice: func(s string) { mu.Lock(); notices = append(notices, s); mu.Unlock() },
	})
	ctx := context.Background()
	if err := c.Gate(ctx); err != nil {
		t.Fatalf("live gate: %v", err)
	}
	c.Pause()
	c.Pause() // idempotent
	if !c.Paused() {
		t.Fatal("want paused")
	}

	blocked := make(chan error, 1)
	go func() { blocked <- c.Gate(ctx) }()
	select {
	case err := <-blocked:
		t.Fatalf("gate released while paused: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	c.Resume()
	if err := <-blocked; err != nil {
		t.Fatalf("gate after resume: %v", err)
	}
	if c.Paused() {
		t.Fatal("still paused")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(statuses) != 2 || statuses[0] != StatusPaused || statuses[1] != StatusLive {
		t.Fatalf("statuses=%v", statuses)
	}
}

func TestControllerSeizeReleasesBlockedGate(t *testing.T) {
	c := NewController(ControllerHooks{})
	c.Pause()
	done := make(chan error, 1)
	go func() { done <- c.Gate(context.Background()) }()
	time.Sleep(20 * time.Millisecond)
	c.Seize("user requested stop")

	select {
	case err := <-done:
		var seized *SeizeError
		if !errors.As(err, &seized) {
			t.Fatalf("want SeizeError, got %v", err)
		}
		if seized.Reason != "user requested stop" {
			t.Fatalf("reason=%q", seized.Reason)
		}
	case <-time.After(time.Second):
		t.Fatal("gate did not wake on seize")
	}
	if err := c.Gate(context.Background()); err == nil {
		t.Fatal("want gate error after seize")
	}
	if ok, reason := c.Seized(); !ok || reason != "user requested stop" {
		t.Fatalf("seized=%v reason=%q", ok, reason)
	}
}

func TestControllerServeCommandsAndMalformed(t *testing.T) {
	var notices []string
	c := NewController(ControllerHooks{OnNotice: func(s string) { notices = append(notices, s) }})
	input := strings.Join([]string{
		`{"type":"instruction","text":"focus on auth"}`,
		`not json`,
		`{"type":"bogus"}`,
		``,
		`{"type":"instruction","text":"check IDOR"}`,
		`{"type":"seize","reason":"done"}`,
	}, "\n")
	if err := c.Serve(context.Background(), strings.NewReader(input)); err != nil {
		t.Fatal(err)
	}
	got := c.TakeInstructions()
	if len(got) != 2 || got[0] != "focus on auth" || got[1] != "check IDOR" {
		t.Fatalf("instructions=%v", got)
	}
	if again := c.TakeInstructions(); len(again) != 0 {
		t.Fatalf("drain not idempotent: %v", again)
	}
	if len(notices) != 2 {
		t.Fatalf("notices=%v", notices)
	}
	if ok, _ := c.Seized(); !ok {
		t.Fatal("seize not applied")
	}
}

func TestControllerGateContextCancel(t *testing.T) {
	c := NewController(ControllerHooks{})
	c.Pause()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := c.Gate(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want deadline exceeded, got %v", err)
	}
}

func TestControllerConcurrentInstructionAndGate(t *testing.T) {
	c := NewController(ControllerHooks{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				if err := c.Gate(ctx); err != nil {
					return
				}
				c.TakeInstructions()
			}
		}()
	}
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				c.Pause()
				c.Resume()
				c.Seize("")
				c.mu.Lock()
				c.seized = false
				c.seizeReason = ""
				c.mu.Unlock()
			}
		}()
	}
	wg.Wait()
}

func TestInstructionChangeHookAndRestore(t *testing.T) {
	var pendingSnapshots [][]string
	c := NewController(ControllerHooks{OnInstructionsChanged: func(p []string) {
		pendingSnapshots = append(pendingSnapshots, append([]string(nil), p...))
	}})
	c.QueueInstruction("restored instruction")
	if len(pendingSnapshots) != 1 || len(pendingSnapshots[0]) != 1 {
		t.Fatalf("hook snapshots=%v", pendingSnapshots)
	}
	if got := c.PendingInstructions(); len(got) != 1 || got[0] != "restored instruction" {
		t.Fatalf("pending=%v", got)
	}
	got := c.TakeInstructions()
	if len(got) != 1 || got[0] != "restored instruction" {
		t.Fatalf("drain=%v", got)
	}
	if len(pendingSnapshots) != 2 || len(pendingSnapshots[1]) != 0 {
		t.Fatalf("drain did not notify empty queue: %v", pendingSnapshots)
	}
}

// A pause/seize must abort the model call already in flight, not just the next
// one: that is the difference between "pause does nothing until the turn ends"
// and "pause works now".
func TestControllerCancelInFlightOnPauseAndSeize(t *testing.T) {
	var mu sync.Mutex
	var notices []string
	c := NewController(ControllerHooks{OnNotice: func(s string) {
		mu.Lock()
		notices = append(notices, s)
		mu.Unlock()
	}})
	registered := func() int {
		c.mu.Lock()
		defer c.mu.Unlock()
		return len(c.cancelers)
	}

	ctx1, release1 := c.Register(context.Background())
	ctx2, release2 := c.Register(context.Background())
	if registered() != 2 {
		t.Fatalf("registry=%d want 2", registered())
	}
	c.Pause()
	for i, ctx := range []context.Context{ctx1, ctx2} {
		select {
		case <-ctx.Done():
			if !errors.Is(ctx.Err(), context.Canceled) {
				t.Fatalf("call %d err=%v want context.Canceled", i, ctx.Err())
			}
		default:
			t.Fatalf("call %d survived the pause", i)
		}
	}
	if n := registered(); n != 0 {
		t.Fatalf("registry not drained after pause: %d", n)
	}
	// Releases after the drain are harmless and must not resurrect entries.
	release1()
	release2()
	if n := registered(); n != 0 {
		t.Fatalf("release re-added to the registry: %d", n)
	}
	if len(notices) != 1 || !strings.Contains(notices[0], "pause applied: cancelled 2 in-flight model calls") {
		t.Fatalf("notices=%v want the pause cancellation line", notices)
	}

	// Resume does not re-cancel: a fresh call registers into a live controller.
	c.Resume()
	ctx3, release3 := c.Register(context.Background())
	if err := c.Gate(context.Background()); err != nil {
		t.Fatalf("gate after resume: %v", err)
	}
	select {
	case <-ctx3.Done():
		t.Fatal("resume cancelled a fresh call")
	default:
	}

	// Seize aborts the call that is on the wire and reports one line.
	c.Seize("operator stop")
	<-ctx3.Done()
	release3()
	var seized *SeizeError
	if err := c.Gate(context.Background()); !errors.As(err, &seized) {
		t.Fatalf("gate after seize = %v", err)
	}
	if len(notices) != 2 || !strings.Contains(notices[1], "seize applied: cancelled 1 in-flight model call") {
		t.Fatalf("notices=%v want the seize cancellation line", notices)
	}
	if n := registered(); n != 0 {
		t.Fatalf("registry leaked after seize: %d", n)
	}
}

// Register after the verb was applied must not hand out a live context: Gate
// and Register are separate steps, and a pause landing in between has to win.
func TestControllerRegisterAfterPauseIsCancelled(t *testing.T) {
	c := NewController(ControllerHooks{})
	c.Pause()
	ctx, release := c.Register(context.Background())
	defer release()
	select {
	case <-ctx.Done():
	default:
		t.Fatal("registered a live call while paused")
	}
	c.Seize("stop")
	ctx2, release2 := c.Register(context.Background())
	defer release2()
	select {
	case <-ctx2.Done():
	default:
		t.Fatal("registered a live call while seized")
	}
}

func TestResumeAgentClearsOnlyThatAgent(t *testing.T) {
	var statuses []string
	c := NewController(ControllerHooks{OnStatus: func(s string) { statuses = append(statuses, s) }})
	c.PauseAgent("a")
	c.PauseAgent("b")
	c.ResumeAgent("a")
	c.mu.Lock()
	a, b := c.agentPaused["a"], c.agentPaused["b"]
	c.mu.Unlock()
	if a || !b || c.Paused() || len(statuses) != 0 {
		t.Fatalf("a=%v b=%v statuses=%v", a, b, statuses)
	}
}

func TestInterruptForCancelsOnlyThatAgent(t *testing.T) {
	c := NewController(ControllerHooks{})
	ctxA, relA := c.RegisterFor(context.Background(), "a")
	ctxB, relB := c.RegisterFor(context.Background(), "b")
	defer relA()
	defer relB()
	if n := c.InterruptFor("a"); n != 1 {
		t.Fatalf("n=%d", n)
	}
	if ctxA.Err() == nil || ctxB.Err() != nil {
		t.Fatal("wrong agent cancelled")
	}
}
