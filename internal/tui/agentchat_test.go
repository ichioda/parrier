package tui

import (
	"bufio"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"testing"

	"parrier/internal/events"
)

// Clicking a rail row switches to that agent's CHAT: their conversation
// (messages, thinking) — never their tool calls. Same row again returns to
// the lead's chat.
func TestRailClickSwitchesToAgentChat(t *testing.T) {
	r := runningFixture(t, 140, 40,
		events.NewAgentStarted("lead", "lead", "m"),
		events.NewAgentMessage("lead", "lead message"),
		events.NewAgentStarted("recon", "recon", "m"),
		events.NewAgentMessage("recon", "recon speaks"),
		events.NewToolCall("recon", "exec_command", map[string]any{"command": "id"}),
	)
	_ = r.render()
	dump := stripANSI(r.render())
	if strings.Contains(dump, "recon speaks") {
		t.Fatalf("worker message leaked into the lead's chat before any click:\n%s", dump)
	}
	rect, ok := r.hits.find(hitRailRow + "1")
	if !ok {
		t.Fatal("no rail row for recon")
	}
	r.Update(clickAt(rect.x+2, rect.y))
	if r.agentFilter != "recon" {
		t.Fatalf("agentFilter = %q, want recon", r.agentFilter)
	}
	dump = stripANSI(r.render())
	if !strings.Contains(dump, "recon speaks") {
		t.Fatal("agent chat missing the worker's message")
	}
	if !strings.Contains(dump, " run ") { // exec_command reads as "run <command>"
		t.Fatal("agent chat must show the agent's tool calls")
	}
	if strings.Contains(dump, "lead message") {
		t.Fatal("lead message leaked into the worker's chat")
	}
	// Esc returns to the lead's chat without interrupting.
	r.Update(keyPress(tea.KeyEscape))
	if r.agentFilter != "" {
		t.Fatal("esc must leave the agent chat")
	}
	dump = stripANSI(r.render())
	if strings.Contains(dump, "recon speaks") || !strings.Contains(dump, "lead message") {
		t.Fatal("esc did not restore the lead's chat")
	}
}

// The rail orders rows by birth: an existing row never moves when a new agent
// appears (name-sorting reshuffled the list mid-run).
func TestRailOrderStableByBirth(t *testing.T) {
	r := runningFixture(t, 140, 40,
		events.NewAgentStarted("lead", "lead", "m"),
		events.NewAgentStarted("recon", "recon", "m"),
	)
	_ = r.render()
	snap1 := r.snapshot()
	names1 := agentNames(snap1)
	appendEvent(t, r, 3, events.NewAgentStarted("exploit", "exploit", "m"))
	r.lastPoll = time.Time{}
	_ = r.render()
	names2 := agentNames(r.snapshot())
	if len(names2) != 3 || names2[0] != names1[0] || names2[1] != names1[1] || names2[2] != "exploit" {
		t.Fatalf("rail reordered: %v then %v", names1, names2)
	}
}

func agentNames(snap Snapshot) []string {
	out := make([]string, 0, len(snap.Agents))
	for _, a := range snap.Agents {
		out = append(out, a.Name)
	}
	return out
}

// Esc in a worker's chat only returns to the lead: no verb is written.
func TestEscInAgentChatOnlyReturns(t *testing.T) {
	sup, pr := pipeSupervisor(t)
	r := runningFixture(t, 120, 30,
		events.NewAgentStarted("lead", "lead", "m"),
		events.NewAgentStarted("recon", "recon", "m"))
	r.sup = sup
	r.poll(true)
	r.agentFilter = "recon"
	r.Update(teaKey("esc"))
	if r.agentFilter != "" {
		t.Fatal("esc did not return to the lead chat")
	}
	noVerb(t, bufio.NewReader(pr))
}

// The chat footer and placeholder name the agent; x pauses the open chat's agent.
func TestAgentChatFooterAndPlaceholder(t *testing.T) {
	sup, pr := pipeSupervisor(t)
	r := runningFixture(t, 140, 40,
		events.NewAgentStarted("lead", "lead", "m"),
		events.NewAgentStarted("recon", "recon", "m"))
	r.sup = sup
	r.poll(true)
	r.acDismissed = "/btw @recon"
	r.ta.SetValue("/btw @recon")
	r.Update(teaKey("enter"))
	if r.agentFilter != "recon" {
		t.Fatalf("agentFilter = %q", r.agentFilter)
	}
	out := stripANSI(r.render())
	if r.ta.Placeholder != "message recon…" {
		t.Fatalf("placeholder = %q", r.ta.Placeholder)
	}
	want := "enter sends to recon · x pause agent · esc back to lead · ? keys"
	if r.hint() != want || !strings.Contains(out, want) {
		t.Fatalf("hint = %q\n%s", r.hint(), out)
	}
	r.Update(tea.KeyPressMsg{Code: 'x', Text: "x"})
	if r.armed == nil || r.armed.target != "recon" {
		t.Fatalf("x armed %+v, want pause recon", r.armed)
	}
	r.Update(teaKey("enter"))
	if v := readVerb(t, bufio.NewReader(pr)); !strings.Contains(v, `"agent":"recon"`) {
		t.Fatalf("verb = %q", v)
	}
}

// The run-input autocomplete: slash commands filter by prefix, /btw offers
// the live @roster, and tab/enter inserts the selection (no send).
func TestRunInputAutocomplete(t *testing.T) {
	r := runningFixture(t, 140, 40,
		events.NewAgentStarted("lead", "lead", "m"),
		events.NewAgentStarted("worker-1", "recon", "m"),
	)
	r.poll(true) // the roster is populated by the event tail, not the fixture
	r.ta.SetValue("/p")
	r.acRefresh()
	if len(r.acItems) != 1 || r.acItems[0].insert != "/pause " {
		t.Fatalf("candidates = %#v", r.acItems)
	}
	r.ta.SetValue("/btw @wo")
	r.acRefresh()
	if len(r.acItems) != 1 || r.acItems[0].insert != "/btw @worker-1 " {
		t.Fatalf("roster candidates = %#v", r.acItems)
	}
	r.Update(keyPress(tea.KeyEnter))
	if got := r.ta.Value(); got != "/btw @worker-1 " {
		t.Fatalf("box = %q, want the inserted completion", got)
	}
	// The inserted command itself is NOT submitted: the list closed and the
	// operator now types the message.
	if len(r.acItems) != 0 {
		t.Fatal("completion did not close the list")
	}
	// No draft: no suggestions, enter behaves as before.
	r.ta.Reset()
	r.acRefresh()
	if len(r.acItems) != 0 {
		t.Fatal("empty draft must not suggest")
	}
}

// Suggestions live in the reserved activity row: the frame keeps its exact
// height and the transcript keeps its rows. Esc hides them until the draft
// changes; a fully typed command runs on ONE enter; the roster has no
// duplicates and no system agents.
func TestRunAutocompleteRowEscAndExactEnter(t *testing.T) {
	r := runningFixture(t, 140, 40,
		events.NewAgentStarted("lead", "lead", "m"),
		events.NewAgentStarted("engine", "engine", "m"),
		events.NewAgentStarted("worker-1", "recon", "m"),
		events.NewAgentMessage("lead", "chat line that must stay visible"),
	)
	r.poll(true)
	before := stripANSI(r.render())

	r.ta.SetValue("/btw ")
	after := stripANSI(r.render())
	if got := len(strings.Split(after, "\n")); got != 40 {
		t.Fatalf("frame is %d rows with suggestions, want 40", got)
	}
	if !strings.Contains(after, "chat line that must stay visible") {
		t.Fatalf("suggestions hid the chat:\n%s", after)
	}
	if strings.Index(after, "chat line") != strings.Index(before, "chat line") {
		t.Fatal("suggestions moved the transcript")
	}
	if n := len(r.acItems); n != 2 || r.acItems[0].insert != "/btw @lead " || r.acItems[1].insert != "/btw @worker-1 " {
		t.Fatalf("roster = %#v, want lead once and no system agents", r.acItems)
	}

	r.Update(keyPress(tea.KeyEscape))
	r.render()
	if len(r.acItems) != 0 {
		t.Fatal("esc did not keep the suggestions hidden")
	}
	r.ta.SetValue("/btw @w")
	r.render()
	if len(r.acItems) != 1 {
		t.Fatal("a changed draft must bring suggestions back")
	}

	r.ta.SetValue("/help")
	r.render()
	r.Update(keyPress(tea.KeyEnter))
	if !r.km.open {
		t.Fatal("an exact command did not run on the first enter")
	}
}
