package tui

import (
	"os"
	"path/filepath"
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

// Esc in a worker's chat stops THAT agent: a scoped pause verb lands on the
// child's stdin, the view returns to the lead, and the run itself is not
// interrupted. A second esc (now in the lead) is the run interrupt.
func TestEscInAgentChatStopsThatAgent(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(fakeChildEnv, dir)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cfg := RunConfig{
		Target: "https://esc.example", RunName: "esc-run",
		Model: "fake/model", RunsDir: t.TempDir(), BinPath: exe, ScanMode: "deep",
	}
	sup := NewSupervisor(cfg)
	if err := sup.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer func() { _ = sup.Seize() }()
	r := newRunScreen(cfg, sup, newTheme(true))
	for _, line := range script(t, "esc-run",
		events.NewAgentStarted("lead", "lead", "fake/model"),
		events.NewAgentStarted("recon", "recon", "fake/model"),
	) {
		r.state.Apply(line)
	}
	r.agentFilter = "recon"
	r.Update(keyPress(tea.KeyEscape))
	if r.agentFilter != "" {
		t.Fatal("esc did not return to the lead chat")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		data, _ := os.ReadFile(filepath.Join(dir, "verbs.ndjson"))
		if strings.Contains(string(data), `{"type":"pause","agent":"recon"}`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("scoped pause verb never reached the child: %s", data)
		}
		time.Sleep(50 * time.Millisecond)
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
