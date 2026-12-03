package agent

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"parrier/internal/events"
)

func TestParseControlLine(t *testing.T) {
	cases := []struct {
		name    string
		line    string
		wantOK  bool
		wantErr bool
		kind    string
		agent   string
	}{
		{"blank", "   ", false, false, "", ""},
		{"malformed", "{bad", false, true, "", ""},
		{"no type", `{"text":"x"}`, false, true, "", ""},
		{"unknown", `{"type":"nope"}`, false, true, "", ""},
		{"instruction alias lead", `{"type":"instruction","text":"focus auth"}`, true, false, KindSteer, ""},
		{"instruction to worker", `{"type":"instruction","agent":"recon-2","text":"x"}`, true, false, KindSteer, "recon-2"},
		{"steer lead", `{"type":"steer","agent":"lead","text":"x"}`, true, false, KindSteer, "lead"},
		{"decision approve", `{"type":"decision","id":"op-1","decision":"approve"}`, true, false, KindDecision, ""},
		{"decision missing", `{"type":"decision","id":"op-1"}`, false, true, "", ""},
		{"pause", `{"type":"pause"}`, true, false, KindPause, ""},
		{"resume", `{"type":"resume"}`, true, false, KindResume, ""},
		{"seize", `{"type":"seize","reason":"stop"}`, true, false, KindSeize, ""},
		{"extend ok", `{"type":"extend","agent":"exploit","turns":20}`, true, false, KindExtend, "exploit"},
		{"extend budget only", `{"type":"extend","agent":"exploit","budget_usd":2.5}`, true, false, KindExtend, "exploit"},
		{"extend no target", `{"type":"extend","turns":20}`, false, true, "", ""},
		{"extend no amount", `{"type":"extend","agent":"exploit"}`, false, true, "", ""},
		{"stop_agent ok", `{"type":"stop_agent","agent":"recon-2"}`, true, false, KindStopAgent, "recon-2"},
		{"stop_agent lead refused", `{"type":"stop_agent","agent":"lead"}`, false, true, "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			item, ok, err := ParseControlLine([]byte(c.line))
			if ok != c.wantOK {
				t.Fatalf("ok=%v want %v (err=%v)", ok, c.wantOK, err)
			}
			if (err != nil) != c.wantErr {
				t.Fatalf("err=%v wantErr=%v", err, c.wantErr)
			}
			if c.wantOK {
				if item.Kind != c.kind {
					t.Errorf("kind=%q want %q", item.Kind, c.kind)
				}
				if item.Agent != c.agent {
					t.Errorf("agent=%q want %q", item.Agent, c.agent)
				}
				if item.ID == "" {
					t.Error("item has no ID")
				}
			}
		})
	}
}

func TestParseControlLineDecisionDefaults(t *testing.T) {
	item, ok, err := ParseControlLine([]byte(`{"type":"decision","decision":"deny","reason":"out of scope"}`))
	if !ok || err != nil {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	if item.Scope != "once" {
		t.Errorf("default scope=%q want once", item.Scope)
	}
	if item.ID == "" {
		t.Error("decision without id should get a generated id")
	}
	if item.Decision != "deny" || item.Reason != "out of scope" {
		t.Errorf("decision=%q reason=%q", item.Decision, item.Reason)
	}
}

func TestWantsPreempt(t *testing.T) {
	if !wantsPreempt([]byte(`{"type":"steer","interrupt":true}`)) {
		t.Error("interrupt:true should want preempt")
	}
	if wantsPreempt([]byte(`{"type":"steer"}`)) {
		t.Error("absent interrupt should not want preempt")
	}
}

// TestServeLeadControlStopAgent: a stop_agent control line reaches the
// WorkerRegistry and cancels exactly the named worker's in-flight call — the
// same cancellation TestWorkerRegistryStopAgent exercises directly, now
// through the NDJSON control-line path serveLeadControl actually runs.
func TestServeLeadControlStopAgent(t *testing.T) {
	ctrl := events.NewController(events.ControllerHooks{})
	reg := NewWorkerRegistry(nil, 10, 2, 2)
	bt := &blockingTool{entered: make(chan struct{})}
	registerFakeWorker(reg, "recon", bt)

	errCh := make(chan error, 1)
	go func() {
		_, _, err := reg.Invoke(context.Background(), "recon", "{}")
		errCh <- err
	}()
	<-bt.entered // the call is genuinely running before the control line lands

	var mu sync.Mutex
	var notices []string
	notice := func(s string) { mu.Lock(); notices = append(notices, s); mu.Unlock() }

	line := strings.NewReader(`{"type":"stop_agent","agent":"recon"}` + "\n")
	serveLeadControl(context.Background(), line, ctrl, nil, reg, make(chan OperatorItem), notice)

	if err := <-errCh; !errors.Is(err, context.Canceled) {
		t.Fatalf("invocation err=%v, want context.Canceled", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(notices) != 1 || !strings.Contains(notices[0], "recon") {
		t.Fatalf("notices=%v, want one mentioning recon", notices)
	}
}

// TestServeLeadControlExtendDelivers: an extend control line (valid per
// ParseControlLine) reaches the named WorkerAgent through the registry and
// reports the new limits; it is no longer an acknowledged-but-dropped verb.
func TestServeLeadControlExtendDelivers(t *testing.T) {
	ctrl := events.NewController(events.ControllerHooks{})
	reg := NewWorkerRegistry(trivialFactory(t), 10, 2, 2)
	if _, err := reg.Spawn(context.Background(), specs(RoleExploit), "lead", 1); err != nil {
		t.Fatal(err)
	}

	var notices []string
	notice := func(s string) { notices = append(notices, s) }

	line := strings.NewReader(`{"type":"extend","agent":"exploit","turns":20}` + "\n")
	serveLeadControl(context.Background(), line, ctrl, nil, reg, make(chan OperatorItem), notice)

	if len(notices) != 1 || !strings.Contains(notices[0], "extend delivered") || !strings.Contains(notices[0], "turn_limit=20") {
		t.Fatalf("notices=%v, want one extend-delivered notice with turn_limit=20", notices)
	}
}

func TestCoalesceLead(t *testing.T) {
	items := []OperatorItem{
		{Kind: KindStart, Text: "scan example.com"},
		{Kind: KindSteer, Agent: "lead", Text: "focus on payment"},
		{Kind: KindSteer, Agent: "recon-2", Text: "worker only"},
		{Kind: KindPause},
		{Kind: KindDecision, Agent: "lead", Text: ""},
	}
	consumed, remaining, text := coalesceLead(items)
	if len(consumed) != 3 { // start + lead steer + lead decision
		t.Fatalf("consumed=%d want 3", len(consumed))
	}
	if len(remaining) != 2 { // worker steer + pause
		t.Fatalf("remaining=%d want 2", len(remaining))
	}
	if text != "scan example.com\n\nfocus on payment" {
		t.Fatalf("folded text=%q", text)
	}
}

func TestStaleDecisionDoesNotBlockControls(t *testing.T) {
	ctrl := events.NewController(events.ControllerHooks{})
	in := strings.NewReader(`{"type":"decision","id":"op-stale","decision":"approve"}` + "\n" + `{"type":"seize"}` + "\n")
	done := make(chan struct{})
	go func() {
		serveLeadControl(context.Background(), in, ctrl, nil, nil, make(chan OperatorItem, decisionBuffer), func(string) {})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("serveLeadControl blocked")
	}
	if s, _ := ctrl.Seized(); !s {
		t.Fatal("seize not applied")
	}
}

func TestDecisionQueueFullIsDropped(t *testing.T) {
	ctrl := events.NewController(events.ControllerHooks{})
	ch := make(chan OperatorItem, 1)
	ch <- OperatorItem{ID: "x"}
	var notices []string
	in := strings.NewReader(`{"type":"decision","id":"op-1","decision":"approve"}` + "\n" + `{"type":"pause"}` + "\n")
	serveLeadControl(context.Background(), in, ctrl, nil, nil, ch, func(s string) { notices = append(notices, s) })
	if len(notices) != 1 || !strings.Contains(notices[0], "decision op-1 ignored") {
		t.Fatalf("notices=%v", notices)
	}
	if !ctrl.Paused() {
		t.Fatal("pause not applied")
	}
}

func TestDecisionBeforeWaitStillApplies(t *testing.T) {
	l := &LeadLoop{pending: map[string]pendingInterrupt{"op-1": {EinoID: "e1", Kind: "approval"}}}
	ch := make(chan OperatorItem, decisionBuffer)
	ch <- OperatorItem{ID: "op-old", Kind: KindDecision}
	ch <- OperatorItem{ID: "op-1", Kind: KindDecision, Decision: "approve"}
	var notices []string
	notice := func(s string) { notices = append(notices, s) }
	if acceptDecision(l, <-ch, notice) {
		t.Fatal("stale id accepted")
	}
	if !acceptDecision(l, <-ch, notice) {
		t.Fatal("pending id rejected")
	}
	if len(notices) != 1 || !strings.Contains(notices[0], "decision op-old ignored · no pending request") {
		t.Fatalf("notices=%v", notices)
	}
}
