package tui

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"

	"parrier/internal/events"
)

// snapshotFrom applies synthetic v2 events (sequence numbers 1..n) and returns
// the state a renderer would see.
func snapshotFrom(t *testing.T, evs ...*events.Event) Snapshot {
	t.Helper()
	st := NewEventState()
	applyEvents(t, st, 1, evs...)
	return st.Snapshot()
}

func applyEvents(t *testing.T, st *EventState, firstSeq uint64, evs ...*events.Event) {
	t.Helper()
	for i, ev := range evs {
		raw, err := ev.MarshalLine("run-x", firstSeq+uint64(i))
		if err != nil {
			t.Fatalf("marshal event: %v", err)
		}
		st.Apply(raw)
	}
}

// plainText flattens rendered lines with the styling stripped.
func plainText(lines []Line) string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = ansi.Strip(l.Text)
	}
	return strings.Join(out, "\n")
}

func renderStr(t *testing.T, snap Snapshot, opt renderOpts) (string, []Line) {
	t.Helper()
	if opt.Width == 0 {
		opt.Width = 100
	}
	lines := renderTranscript(snap, newTheme(true), opt)
	return plainText(lines), lines
}

func boolp(v bool) *bool { return &v }

// The whole event table in one run: speech headers per role family, tool rows,
// finding cards, system notices, the seq-gap line — and no raw JSON anywhere.
func TestTranscriptGrammar(t *testing.T) {
	if got := sum("a", "b"); got != "ab" {
		t.Fatalf("sum = %q", got)
	}

	st := NewEventState()
	applyEvents(t, st, 1,
		events.NewRunStarted("run-x", "example.com", "deepseek/deepseek-chat", "high", 0),
		events.NewAgentStarted("lead", "lead", "deepseek/deepseek-chat"),
		events.NewAgentStarted("recon", "recon", "deepseek/deepseek-chat"),
		events.NewAgentStarted("reviewer", "reviewer", ""),
		events.NewAgentMessage("lead", "Starting on the login flow."),
		events.NewAgentMessage("reviewer", "The PINNED evidence looks right."),
		events.NewToolCall("lead", "frida_spawn_hook", map[string]any{
			"package": "com.example.app",
			"script":  "Java.perform(function () {\n  send('a');\n  send('b');\n});",
		}),
		events.NewToolResult("frida_spawn_hook", "", true, "hooked SSL pinning at okhttp3.CertificatePinner"),
		events.NewFinding(events.FindingRecorded{
			ID: "vuln-0001", Title: "SSL pinning bypassed", Severity: "critical", AgentName: "lead",
		}),
		&events.Event{Type: "agent_message", Agent: "control", Text: "operator pause requested"},
		events.NewAgentFinished("lead", events.AgentCompleted),
	)
	// A deliberate sequence hole: 12 and 13 never arrive.
	applyEvents(t, st, 14, events.NewAgentMessage("recon", "still enumerating"))

	snap := st.Snapshot()
	if snap.GapAt != 12 || snap.GapEvents != 2 {
		t.Fatalf("gap not tracked: %#v", snap)
	}

	lines := renderTranscript(snap, newTheme(true), renderOpts{Width: 100})
	dump := plainText(lines)

	for _, want := range []string{
		"◉ lead",
		"Starting on the login flow.",
		"frida spawn hook",
		"▌ ▲ CRITICAL · lead",
		"▌ SSL pinning bypassed",
	} {
		if !strings.Contains(dump, want) {
			t.Fatalf("transcript missing %q:%s%s", want, "\n", dump)
		}
	}

	// Slice 2, the binding rule: the control notice, the agent-finished line and
	// the sequence-gap line are machinery. None of them is a chat line.
	for _, banned := range []string{
		"operator pause requested",
		"lead finished (done)",
		"events missing after seq",
	} {
		if strings.Contains(dump, banned) {
			t.Fatalf("machinery leaked into the chat (%q):\n%s", banned, dump)
		}
	}

	// Slice 1: the collapsed tool row is name + duration + verdict only. The
	// argument summaries and the result excerpt live inside the fold now.
	if strings.Contains(dump, "pkg com.example.app") || strings.Contains(dump, "hooked SSL pinning") {
		t.Fatalf("collapsed tool row still carries its args/summary:%s%s", "\n", dump)
	}

	// The transcript is never a JSON view.
	for _, banned := range []string{"schema_version", `"seq":`, `{"event"`} {
		if strings.Contains(dump, banned) {
			t.Fatalf("transcript leaks raw JSON (%q):\n%s", banned, dump)
		}
	}
}

// sum is a trivial helper proving the render tests link against plain Go; it is
// also the smallest check that a test file compiled.
func sum(parts ...string) string { return strings.Join(parts, "") }

// Every expanded KV row: scalars in, hash/lines for scripts, `$` for commands.
func TestToolArgRows(t *testing.T) {
	js := "line1\nline2\nline3"
	th := newTheme(true)

	rows := argKVRows(th, map[string]any{
		"package": "com.x.y",
		"script":  js,
		"nested":  map[string]any{"x": 1},
		"list":    []any{1, 2},
		"verbose": true,
	})
	flat := ansi.Strip(strings.Join(rows, "\n"))
	if len(rows) != 3 {
		t.Fatalf("%d KV rows, want 3 (maps and arrays stay in the raw fold):\n%s", len(rows), flat)
	}
	for _, want := range []string{
		"package → com.x.y",
		// sha256(js)[:4] as 8 hex cells, next to the script's real line count.
		"script → JS · 3 lines · #",
		"verbose → true",
	} {
		if !strings.Contains(flat, want) {
			t.Fatalf("KV rows missing %q:\n%s", want, flat)
		}
	}
	if strings.Contains(flat, "nested") || strings.Contains(flat, "list") {
		t.Fatalf("a map/array leaked into the KV rows:\n%s", flat)
	}
	if got := ansi.Strip(argCell(th, "script", js)); !strings.HasPrefix(got, "JS · 3 lines · #") || len(strings.Split(got, "#")[1]) != 8 {
		t.Fatalf("script cell = %q, want %q", got, "JS · 3 lines · #<8 hex>")
	}
	// The hash is content-addressed: same script, same cell; one more newline,
	// a different one.
	if argCell(th, "script", js) != argCell(th, "script", js) {
		t.Fatal("script hash is not deterministic")
	}
	if argCell(th, "script", js) == argCell(th, "script", js+"\n") {
		t.Fatal("script hash ignores content")
	}

	// A command keeps its shape: one line, `$`, truncated to the arg width.
	long := "curl -s -X POST https://example.com/api/v1/session --data '{\"user\":\"admin\"}' -H 'Content-Type: application/json'"
	got := ansi.Strip(argCell(th, "command", long+"\nsecond line"))
	if !strings.HasPrefix(got, "$ curl") {
		t.Fatalf("command cell = %q, want a `$` prefix", got)
	}
	if strings.Contains(got, "second line") {
		t.Fatalf("command cell kept a second line: %q", got)
	}
	if ansi.StringWidth(got) > toolArgWidth+2 {
		t.Fatalf("command cell is %d cells, want <= %d: %q", ansi.StringWidth(got), toolArgWidth+2, got)
	}

	// The result panel is a teaser: the first three non-empty lines, trimmed.
	if got := trimTop("\n  a  \n\n b\n c\n d\n", 3); strings.Join(got, "|") != "a|b|c" {
		t.Fatalf("trimTop = %v, want a|b|c", got)
	}
}

// A tool row is one line collapsed and a bounded detail block expanded; the
// full JSON lives behind a nested raw fold, one level deeper again.
func TestExpandToggleChangesDump(t *testing.T) {
	snap := Snapshot{
		Status: events.StatusLive,
		Timeline: []TimelineItem{{
			Kind: ItemTool, Key: "t0", Agent: "lead", Tool: "exec_command", CallID: "c1",
		}},
		Complete: []CompletedCall{{
			ToolCall: ToolCall{CallID: "c1", Agent: "lead", Tool: "exec_command", Args: map[string]any{
				"command": "id -a", "timeout_secs": float64(30), "extra": map[string]any{"k": "v"},
			}},
			OK: true, Summary: "uid=0(root) gid=0(root)\nsecond result line", Duration: 4200 * time.Millisecond,
		}},
	}

	collapsed, _ := renderStr(t, snap, renderOpts{})
	if !strings.Contains(collapsed, "✓") || !strings.Contains(collapsed, "4.2s") {
		t.Fatalf("collapsed tool row missing verdict/duration:\n%s", collapsed)
	}
	if strings.Contains(collapsed, "timeout_secs") || strings.Contains(collapsed, "uid=0") {
		t.Fatalf("collapsed row dumped the arguments or the result:\n%s", collapsed)
	}

	expanded, lines := renderStr(t, snap, renderOpts{Expanded: map[string]bool{"t0": true}})
	for _, want := range []string{
		"▾ run (exec_command) · lead", // the raw name survives in the detail
		"✓ 4.2s",
		"│ command → $ id -a",
		"│ timeout_secs → 30",
		"│ uid=0(root)",
		"│ ── output ──",
		"╰ raw ⌄",
	} {
		if !strings.Contains(expanded, want) {
			t.Fatalf("expanded dump missing %q:\n%s", want, expanded)
		}
	}
	// A nested map is only in the raw fold, which is still closed here.
	if strings.Contains(expanded, "extra") {
		t.Fatalf("expanded rows leaked the nested args outside the fold:\n%s", expanded)
	}
	if len(lines) <= len(strings.Split(collapsed, "\n")) {
		t.Fatalf("expanded dump is not longer: %d lines", len(lines))
	}

	// Keys: the tool row plus the nested fold line, so both are clickable.
	keys := map[string]bool{}
	for _, l := range lines {
		if l.Key != "" {
			keys[l.Key] = true
		}
	}
	if len(keys) != 2 || !keys["t0"] || !keys["t0:raw"] {
		t.Fatalf("expansion keys = %v, want t0 and t0:raw", keys)
	}

	// Opening the raw fold is the second tier: the full JSON, bounded.
	raw, rawLines := renderStr(t, snap, renderOpts{Expanded: map[string]bool{"t0": true, "t0:raw": true}})
	if !strings.Contains(raw, "╰ raw ⌃") || !strings.Contains(raw, `"timeout_secs": 30`) || !strings.Contains(raw, `"extra"`) {
		t.Fatalf("raw fold did not render the full JSON:\n%s", raw)
	}
	if !strings.Contains(raw, "second result line") {
		t.Fatalf("raw fold dropped the result body:\n%s", raw)
	}
	if len(rawLines) <= len(lines) {
		t.Fatalf("raw fold did not grow the block: %d vs %d lines", len(rawLines), len(lines))
	}
}

// The three tool tiers, as the spec writes them.
func TestToolTiers(t *testing.T) {
	now := time.Now()
	snap := Snapshot{
		Status: events.StatusLive,
		Timeline: []TimelineItem{
			{Kind: ItemTool, Key: "t0", Agent: "lead", Tool: "frida_spawn_hook", CallID: "c1"},
			{Kind: ItemTool, Key: "t1", Agent: "lead", Tool: "exec_command", CallID: "c2"},
			{Kind: ItemTool, Key: "t2", Agent: "lead", Tool: "nmap_scan", Settled: true, OK: true, Duration: time.Second},
		},
		Complete: []CompletedCall{{
			ToolCall: ToolCall{CallID: "c1", Agent: "lead", Tool: "frida_spawn_hook"},
			OK:       true, Summary: "hooked", Duration: 4200 * time.Millisecond,
		}},
		InFlight: []ToolCall{{
			CallID: "c2", Agent: "lead", Tool: "exec_command", StartedAt: now.Add(-7 * time.Second),
		}},
	}
	lines := renderTranscript(snap, newTheme(true), renderOpts{Width: 100, Frame: 1, Now: now})

	byKey := map[string]Line{}
	byTool := map[string]Line{}
	for _, l := range lines {
		if l.Key != "" {
			byKey[l.Key] = l
		}
		if l.Tool != "" {
			byTool[l.Tool] = l
		}
	}

	// Collapsed: `  ✓ action           duration` — status glyph on left, timing right-aligned.
	collapsed := ansi.Strip(byKey["t0"].Text)
	if !strings.HasPrefix(collapsed, "  ✓ frida spawn hook") || !strings.HasSuffix(collapsed, "4.2s") || ansi.StringWidth(collapsed) != 98 {
		t.Fatalf("collapsed tier = %q (w=%d), want `  ✓ frida spawn hook … 4.2s` right-aligned at 98", collapsed, ansi.StringWidth(collapsed))
	}
	if strings.HasSuffix(collapsed, "✓") {
		t.Fatalf("collapsed tool row should not put status glyph on right: %q", collapsed)
	}

	// Active: spinner, name, right-aligned ticking elapsed.
	active := ansi.Strip(byKey["t1"].Text)
	if !strings.HasPrefix(active, "  "+spinFrame(1)+" run") || !strings.HasSuffix(active, "7.0s") || ansi.StringWidth(active) != 98 {
		t.Fatalf("active tier = %q (w=%d), want spinner + verb on left and 7.0s right-aligned at 98", active, ansi.StringWidth(active))
	}

	// Orphan result: no call to merge into, so it says so.
	orphan := ansi.Strip(byTool["nmap_scan"].Text)
	if !strings.Contains(orphan, "✓ nmap scan (orphan result)") {
		t.Fatalf("orphan tier = %q, want `✓ nmap scan (orphan result)`", orphan)
	}

	// Every tool row is its own lane and names its tool.
	for _, name := range []string{"frida_spawn_hook", "exec_command", "nmap_scan"} {
		if l := byTool[name]; l.Lane != LaneTool || l.Tool != name {
			t.Fatalf("row %s = %+v, want lane tool with a tool identity", name, l)
		}
	}

	// An unsettled call on a screen nothing is running behind says so instead of
	// spinning forever.
	settled := renderTranscript(snap, newTheme(true), renderOpts{Width: 100, Settled: true, Now: now})
	for _, l := range settled {
		if strings.Contains(ansi.Strip(l.Text), "exec_command") && !strings.Contains(ansi.Strip(l.Text), "unsettled") {
			t.Fatalf("a settled screen still shows a running call: %q", ansi.Strip(l.Text))
		}
	}
}

// The per-agent thinking state exists exactly while that agent waits on the
// model: active, none of its tools in flight. The tail line renders only in
// that agent's chat; the global transcript carries no thinking line at all.
func TestThinkingIndicatorOnlyWhileModelCallInFlight(t *testing.T) {
	st := NewEventState()
	applyEvents(t, st, 1,
		events.NewRunStarted("run-x", "example.com", "m", "high", 0),
		events.NewAgentStarted("lead", "lead", "m"),
		events.NewAgentMessage("lead", "starting"),
	)
	now := time.Now()
	snap := st.Snapshot()

	if d, ok := snap.Thinking("lead", now); !ok || d < 0 {
		t.Fatalf("Thinking(lead) = %v,%v want true", d, ok)
	}
	// The transcript never carries a thinking line: the status row above the
	// input box speaks instead (running.go).
	dump, _ := renderStr(t, snap, renderOpts{Now: now})
	if strings.Contains(dump, "thinking") {
		t.Fatalf("transcript carries a thinking line:\n%s", dump)
	}
	if _, ok := snap.Thinking("engine", now); ok {
		t.Fatal("a system agent never thinks")
	}

	// A tool in flight is visible activity: no thinking state for its agent.
	applyEvents(t, st, 4, events.NewToolCall("lead", "exec_command", map[string]any{"command": "ls"}))
	busy := st.Snapshot()
	if _, ok := busy.Thinking("lead", now); ok {
		t.Fatal("thinking shown while a tool call is in flight")
	}
	if dump, _ := renderStr(t, busy, renderOpts{ViewAgent: "lead", Now: now}); strings.Contains(dump, "thinking…") {
		t.Fatalf("thinking tail rendered without a model call:\n%s", dump)
	}

	// Finished runs never think.
	applyEvents(t, st, 6, &events.Event{Type: "run_finished", Status: events.FinishCompleted, Reason: "done"})
	if _, ok := st.Snapshot().Thinking("lead", now); ok {
		t.Fatal("thinking shown on a finished run")
	}
}

// The reveal animation is a pure prefix of the message, so the same renderer
// draws every frame.
func TestRevealProgresses(t *testing.T) {
	body := "Enumerating exported activities before attempting the deeplink handoff."
	snap := Snapshot{
		Status:   events.StatusLive,
		Timeline: []TimelineItem{{Kind: ItemMessage, Key: "t0", Agent: "lead", Text: body}},
	}
	lengths := make([]int, 0, 4)
	var last string
	for _, n := range []int{1, 4, 9, 200} {
		dump, _ := renderStr(t, snap, renderOpts{Reveal: "t0", RevealChars: n})
		lengths = append(lengths, ansi.StringWidth(dump))
		last = dump
	}
	for i := 1; i < len(lengths); i++ {
		if lengths[i] <= lengths[i-1] {
			t.Fatalf("reveal did not grow: %v", lengths)
		}
	}
	// n=0 means "not revealing": the full message is on screen in one frame.
	if dump, _ := renderStr(t, snap, renderOpts{}); !strings.Contains(dump, body) {
		t.Fatalf("reveal=0 did not render the whole message:\n%s", dump)
	}
	if !strings.Contains(last, strings.TrimSuffix(body, ".")) {
		t.Fatalf("full reveal did not reach the whole message:\n%s", last)
	}

	// Past the end it clamps instead of panicking.
	if dump, _ := renderStr(t, snap, renderOpts{Reveal: "t0", RevealChars: 10_000}); !strings.Contains(dump, body) {
		t.Fatalf("over-reveal lost the message:\n%s", dump)
	}

	// A different message key leaves this one complete.
	if dump, _ := renderStr(t, snap, renderOpts{Reveal: "t9", RevealChars: 3}); !strings.Contains(dump, body) {
		t.Fatalf("reveal key hijacked another message:\n%s", dump)
	}
}

// Header fields: pulsing dot (no `live` word while live), status word when not
// live, target, compact right telemetry, budget bar.
func TestHeaderFields(t *testing.T) {
	snap := Snapshot{
		RunID:  "uncrackable3",
		Model:  "deepseek/deepseek-chat",
		Status: events.StatusLive,
		Cost:   0.21,
		CapUSD: 10,
		Turns:  29,
	}
	lines := renderHeader(snap, newTheme(true), renderOpts{Width: 140, BudgetShown: 0.21, MaxTurns: 150})
	dump := ansi.Strip(strings.Join(lines, "\n"))
	if strings.Contains(dump, "live") {
		t.Fatalf("live header must omit 'live' word:\n%s", dump)
	}
	for _, want := range []string{"● uncrackable3", "deepseek-chat", "$0.21 / $10.00", "29/150t", "0"} {
		if !strings.Contains(dump, want) {
			t.Fatalf("header missing %q:\n%s", want, dump)
		}
	}
	if strings.Contains(dump, "tok") || strings.Contains(dump, "turns") || strings.Contains(dump, "▏") {
		t.Fatalf("header kept old verbose telemetry:\n%s", dump)
	}
	if len(lines) != 1 || !strings.Contains(ansi.Strip(lines[0]), "2%") {
		t.Fatalf("budget meter = %#v, want one row with an inline 2%% meter", lines)
	}

	// No cap known with spend > 0: no bar row, keeps $0.42 without unbudgeted noise.
	noCap := renderHeader(Snapshot{Status: events.StatusLive}, newTheme(true), renderOpts{Width: 120, BudgetShown: 0.42})
	if len(noCap) != 1 || !strings.Contains(ansi.Strip(noCap[0]), "$0.42") || strings.Contains(ansi.Strip(noCap[0]), "unbudgeted") {
		t.Fatalf("uncapped header = %#v, want one row with $0.42 and no unbudgeted noise", noCap)
	}

	// Status transitions recolor in one frame: non-live states show their status word.
	for _, c := range []struct{ status, finish, want string }{
		{events.StatusPaused, "", "● paused"},
		{"interrupted", "", "● interrupted"},
		{"seizing", "", "● seizing"},
		{events.StatusStopped, "", "● stopped"},
		{"completed", "", "● done"},
		{events.StatusExitedErr, "", "● error"},
		{events.FinishSeized, events.FinishSeized, "● stopped"},
	} {
		s := Snapshot{Status: c.status, FinishStatus: c.finish, Target: "android://app"}
		got := ansi.Strip(renderHeader(s, newTheme(true), renderOpts{Width: 100})[0])
		if !strings.Contains(got, c.want+"  android://app") {
			t.Fatalf("status %q rendered %q, want %q", c.status, got, c.want+"  android://app")
		}
	}

	// The live pulse dot rides the frame counter, on a slow beat.
	live := Snapshot{Status: events.StatusLive, Target: "android://owasp.mstg.uncrackable3"}
	a := renderHeader(live, newTheme(true), renderOpts{Frame: 0})[0]
	b := renderHeader(live, newTheme(true), renderOpts{Frame: 20})[0]
	if a == b {
		t.Fatal("live status dot does not pulse across frames")
	}
	paused := Snapshot{Status: events.StatusPaused}
	if renderHeader(paused, newTheme(true), renderOpts{Frame: 0})[0] ==
		renderHeader(paused, newTheme(true), renderOpts{Frame: 20})[0] {
		t.Fatal("paused chip does not blink across frames")
	}
}

// The FINISHED card carries every field the spec lists.
func TestFinishedCardFields(t *testing.T) {
	snap := Snapshot{
		RunID:        "run-x",
		Status:       "completed",
		Finished:     true,
		FinishStatus: "completed",
		FinishReason: "objective_met",
		Cost:         1.2345,
		CostComplete: true,
		Turns:        29,
		Elapsed:      3*time.Minute + 12*time.Second,
		Agents: []AgentState{{
			Name: "lead", Kind: KindLead, InputTokens: 120_000, CachedInputTokens: 80_000, OutputTokens: 9_000,
		}},
		Findings: []Finding{
			{Severity: "critical", Title: "a"}, {Severity: "high", Title: "b"}, {Severity: "high", Title: "c"},
		},
	}
	opt := renderOpts{Width: 100, Frame: 0}
	dump := plainText(renderFinishedCard(snap, newTheme(true), opt, "parrier_runs/run-x"))
	for _, want := range []string{
		"completed", "objective_met", "$1.23", "3m12s", "29",
		"120.0k in", "67%", "1 critical", "2 high", "parrier_runs/run-x",
		"[e] extend", "[n] new run",
	} {
		if !strings.Contains(dump, want) {
			t.Fatalf("finished card missing %q:\n%s", want, dump)
		}
	}
}

// A sequence gap is a visible, honest row — in the system feed, never a chat
// line (slice 2 moved every notice there).
func TestSeqGapLine(t *testing.T) {
	st := NewEventState()
	applyEvents(t, st, 1, events.NewStatus(events.StatusLive))
	applyEvents(t, st, 5, events.NewAgentMessage("lead", "after the hole"))
	dump, _ := renderStr(t, st.Snapshot(), renderOpts{})
	if strings.Contains(dump, "events missing") {
		t.Fatalf("the gap line became a chat line:\n%s", dump)
	}
	feed := systemFeed(st.Snapshot(), nil)
	if len(feed) == 0 || !strings.Contains(feed[len(feed)-1].Text, "3 events missing after seq 2") {
		t.Fatalf("feed = %+v, want the gap notice", feed)
	}
}

// Operator instructions echo as `you` on the accent rail, in sequence order,
// never as agent speech.
func TestOperatorEcho(t *testing.T) {
	st := NewEventState()
	applyEvents(t, st, 1,
		events.NewAgentMessage("lead", "first"),
		events.NewAgentMessage("lead", "second"),
	)
	snap := st.Snapshot()
	// Echo sits between the two messages by seq.
	echo := []Echo{{Seq: 1, Text: "focus on the login form"}}
	lines := renderTranscript(snap, newTheme(true), renderOpts{Width: 100, Echoes: echo})
	dump := plainText(lines)
	if !strings.Contains(dump, "you") || !strings.Contains(dump, "focus on the login form") {
		t.Fatalf("echo missing:\n%s", dump)
	}

	// The whole echo is one operator turn: header and body share a turn id,
	// which is what makes the rail read as one thread.
	var turn string
	for _, l := range lines {
		if !strings.Contains(ansi.Strip(l.Text), "focus on the login form") {
			continue
		}
		if l.Lane != LaneOperator {
			t.Fatalf("echo lane = %q, want operator", l.Lane)
		}
		if l.Turn == "" {
			t.Fatal("echo row has no turn id")
		}
		turn = l.Turn
	}
	if turn == "" {
		t.Fatalf("echo body row missing:\n%s", dump)
	}
	if strings.Index(dump, "first") > strings.Index(dump, "focus on the login form") {
		t.Fatalf("echo landed before its seq:\n%s", dump)
	}
	if strings.Index(dump, "focus on the login form") > strings.Index(dump, "second") {
		t.Fatalf("echo landed after a later message:\n%s", dump)
	}
}

// A key-shaped token never reaches the screen, whoever typed it.
func TestNoSecretInTranscript(t *testing.T) {
	key := "sk-abcdef1234567890abcd"
	snap := Snapshot{
		Status: events.StatusLive,
		Timeline: []TimelineItem{
			{Kind: ItemMessage, Key: "t0", Agent: "lead", Text: "using key " + key + " to call the API"},
			{Kind: ItemTool, Key: "t1", Agent: "lead", Tool: "exec_command", CallID: "c1"},
		},
		Complete: []CompletedCall{{
			ToolCall: ToolCall{CallID: "c1", Agent: "lead", Tool: "exec_command", Args: map[string]any{"command": "export KEY=" + key}},
			OK:       true, Summary: "exported " + key,
		}},
	}
	dump, _ := renderStr(t, snap, renderOpts{Echoes: []Echo{{Seq: 0, Text: "here is my key " + key}}, Expanded: map[string]bool{"t1": true}})
	if strings.Contains(dump, key) {
		t.Fatalf("transcript leaked the API key:\n%s", dump)
	}
	if !strings.Contains(dump, "sk-…cd") {
		t.Fatalf("key was not masked to its hinted form:\n%s", dump)
	}
}

// Agents keep their engine name, glyph, and family color. The rail row is one
// line: no role word (the glyph says the family), no per-agent meter (the
// footer owns totals), and no findings line while there are none.
func TestAgentIdentityRow(t *testing.T) {
	snap := Snapshot{
		Agents: []AgentState{
			{Name: "lead", Role: "lead", Kind: KindLead, Label: "orchestrator", State: AgentWorking, SpentUSD: 0.21, Turns: 3, LastTool: "exec_command"},
			{Name: "recon", Role: "recon", Kind: KindWorker, Label: "recon", State: AgentWorking},
			{Name: "reviewer", Role: "reviewer", Kind: KindReviewer, Label: "reviewer", State: AgentDone},
			{Name: "engine", Role: "engine", Kind: KindSystem, Label: "system", State: AgentWorking},
		},
		Status: events.StatusLive,
	}
	rail := ansi.Strip(strings.Join(renderRail(snap, newTheme(true), renderOpts{Frame: 3}), "\n"))
	for _, want := range []string{"◉ lead", "◷ recon", "⚖ reviewer", "✓"} {
		if !strings.Contains(rail, want) {
			t.Fatalf("rail missing %q:\n%s", want, rail)
		}
	}
	for _, gone := range []string{"· orchestrator", "· worker", "$0.21", "findings none yet", "turns"} {
		if strings.Contains(rail, gone) {
			t.Fatalf("rail still shows %q:\n%s", gone, rail)
		}
	}
	if strings.Contains(rail, "⌁ engine") {
		t.Fatalf("system agents must not take a rail row:\n%s", rail)
	}
}

// Cached input is already part of PromptTokens; adding it again would inflate
// the header from 129K to 209.0k tokens.
func TestHeaderDoesNotDoubleCountCachedTokens(t *testing.T) {
	snap := Snapshot{Agents: []AgentState{{
		Name: "lead", Kind: KindLead, InputTokens: 120_000,
		CachedInputTokens: 80_000, OutputTokens: 9_000,
	}}}
	header := stripANSI(strings.Join(renderHeader(snap, newTheme(true), renderOpts{Width: 120}), "\n"))
	if !strings.Contains(header, "129.0k") || strings.Contains(header, "209.0k") {
		t.Fatalf("cached input was double counted: %q", header)
	}
}

func TestFormatUSD(t *testing.T) {
	for v, want := range map[float64]string{0.42: "$0.42", 0.0031: "$0.0031", 0: "$0.00", 12.5: "$12.50"} {
		if got := formatUSD(v); got != want {
			t.Errorf("formatUSD(%v) = %q, want %q", v, got, want)
		}
	}
}

func TestHeaderAndCardShareFormats(t *testing.T) {
	snap := Snapshot{Cost: 0.0031, Agents: []AgentState{{Name: "lead", Kind: KindLead, InputTokens: 40_000, OutputTokens: 4_200}}}
	th := newTheme(true)
	header := stripANSI(strings.Join(renderHeader(snap, th, renderOpts{Width: 140, BudgetShown: 0.0031}), "\n"))
	var card []string
	for _, l := range renderFinishedCard(snap, th, renderOpts{Width: 100}, "/x") {
		card = append(card, l.Text)
	}
	c := stripANSI(strings.Join(card, "\n"))
	for _, want := range []string{"$0.0031", "4.2k"} {
		if !strings.Contains(header, want) || !strings.Contains(c, want) {
			t.Fatalf("want %q in both\nheader: %s\ncard: %s", want, header, c)
		}
	}
}

func TestTurnsCountLeadOnly(t *testing.T) {
	st := NewEventState()
	applyEvents(t, st, 1,
		events.NewBudget(0.1, 10, 1, 0, nil), events.NewBudget(0.2, 10, 1, 0, nil),
		events.NewUsage("lead", 0.1, 10, 1, 0, 0, 1), events.NewUsage("recon", 0.1, 10, 1, 0, 0, 1))
	snap := st.Snapshot()
	h := stripANSI(strings.Join(renderHeader(snap, newTheme(true), renderOpts{Width: 140, MaxTurns: 150}), "\n"))
	if !strings.Contains(h, "1/150t") {
		t.Fatalf("header: %s", h)
	}
}

func TestCardUsesRunFinishedTotals(t *testing.T) {
	snap := Snapshot{Totals: &events.Totals{InputTokens: 80000, CachedInputTokens: 30000, CacheHitPct: 37.5}}
	var card []string
	for _, l := range renderFinishedCard(snap, newTheme(true), renderOpts{Width: 100}, "/x") {
		card = append(card, l.Text)
	}
	c := stripANSI(strings.Join(card, "\n"))
	for _, want := range []string{"80.0k in", "30.0k cached (38%)"} {
		if !strings.Contains(c, want) {
			t.Fatalf("missing %q:\n%s", want, c)
		}
	}
}

func TestReplayTurnsPlural(t *testing.T) {
	evs := append([]string{}, finishedEvents(t)...)
	evs = append(evs[:6], append([]string{eventLine(t, 7, events.NewUsage("lead", 0.1, 10, 1, 0, 0, 1))}, evs[6:]...)...)
	r := replayScreen(t, replayDir(t, "completed", evs...))
	header := strings.Split(stripANSI(r.render()), "\n")[0]
	if !strings.Contains(header, "· 1t ·") || strings.Contains(header, "turns") {
		t.Fatalf("header %q", header)
	}
}

func TestThinkingClockUsesFormatDuration(t *testing.T) {
	if got := clock(125 * time.Second); got != "2m05s" {
		t.Fatalf("clock = %q", got)
	}
}

func TestRailFindingSuffix(t *testing.T) {
	if pluralFindings(1) != "1 finding" || pluralFindings(2) != "2 findings" {
		t.Fatal("pluralFindings")
	}
}

func TestTranscriptThinkingTailUsesClock(t *testing.T) {
	st := NewEventState()
	applyEvents(t, st, 1,
		events.NewRunStarted("run-x", "example.com", "m", "high", 0),
		events.NewAgentStarted("lead", "lead", "m"),
		events.NewAgentStarted("recon", "worker", "m"),
		events.NewAgentMessage("recon", "starting"),
	)
	snap := st.Snapshot()
	now := time.Now().Add(125 * time.Second)
	if d, ok := snap.Thinking("recon", now); !ok || d < 125*time.Second {
		t.Fatalf("Thinking = %v,%v", d, ok)
	}
	dump, _ := renderStr(t, snap, renderOpts{ViewAgent: "recon", Now: now})
	if strings.Contains(dump, "thinking") {
		t.Fatalf("transcript must not duplicate thinking row:\n%s", dump)
	}
	got := ansi.Strip(agentThinking(snap, newTheme(true), "recon", now))
	if !strings.Contains(got, "thinking 2m") || strings.Contains(got, "125s") {
		t.Fatalf("status activity not on clock(): %q", got)
	}
}

func TestCardTotalsViaApply(t *testing.T) {
	st := NewEventState()
	applyEvents(t, st, 1, events.NewRunFinished(events.FinishCompleted, "done", 1000,
		&events.Totals{SpentUSD: 1, InputTokens: 80000, CachedInputTokens: 30000, CacheHitPct: 37.5}))
	var card []string
	for _, l := range renderFinishedCard(st.Snapshot(), newTheme(true), renderOpts{Width: 100}, "/x") {
		card = append(card, l.Text)
	}
	c := stripANSI(strings.Join(card, "\n"))
	for _, want := range []string{"80.0k in", "30.0k cached (38%)"} {
		if !strings.Contains(c, want) {
			t.Fatalf("missing %q:\n%s", want, c)
		}
	}
}

// A running tool row is verb, two spaces, the argument cut with a single …,
// then the right-aligned clock with no second ellipsis after the cut.
func TestToolRowSpacing(t *testing.T) {
	st := NewEventState()
	applyEvents(t, st, 1,
		events.NewRunStarted("run-x", "example.com", "m", "high", 0),
		events.NewAgentStarted("lead", "lead", "m"),
		events.NewToolCall("lead", "exec_command", map[string]any{"command": "curl -s https://example.com/" + strings.Repeat("a", 300)}),
	)
	now := time.Now().Add(12 * time.Second)
	_, lines := renderStr(t, st.Snapshot(), renderOpts{Now: now})
	for _, l := range lines {
		if l.Lane != LaneTool {
			continue
		}
		row := ansi.Strip(l.Text)
		if ansi.StringWidth(row) != 98 || strings.Count(row, "…") != 1 || !regexp.MustCompile(`…  +\d+(\.\d)?s$`).MatchString(row) {
			t.Fatalf("tool row not on right-aligned grammar: %q", row)
		}
		return
	}
	t.Fatal("no tool row rendered")
}

// A thought and the answer after it are one turn: one speaker header.
func TestThoughtAndAnswerOneHeader(t *testing.T) {
	st := NewEventState()
	applyEvents(t, st, 1,
		events.NewRunStarted("run-x", "example.com", "m", "high", 0),
		events.NewAgentStarted("lead", "lead", "m"),
		events.NewAgentThought("lead", "weighing the options"),
		events.NewAgentMessage("lead", "going with recon"),
	)
	dump, _ := renderStr(t, st.Snapshot(), renderOpts{Now: time.Now()})
	if n := strings.Count(dump, "◉ lead"); n != 1 {
		t.Fatalf("header appears %d times:\n%s", n, dump)
	}
}

// Every activity row is `◷ <agent> thinking <clock>`: shown ONLY in the
// status line above the composer (never duplicated inside the transcript).
func TestActivityRowSingleFormat(t *testing.T) {
	st := NewEventState()
	applyEvents(t, st, 1,
		events.NewRunStarted("run-x", "example.com", "m", "high", 0),
		events.NewAgentStarted("lead", "lead", "m"),
		events.NewAgentStarted("recon", "worker", "m"),
		events.NewAgentMessage("recon", "starting"),
	)
	snap := st.Snapshot()
	now := time.Now().Add(12 * time.Second)
	dump, _ := renderStr(t, snap, renderOpts{ViewAgent: "recon", Now: now})
	if strings.Contains(dump, "thinking") {
		t.Fatalf("transcript must not carry a duplicate thinking line:\n%s", dump)
	}
	if got := ansi.Strip(agentThinking(snap, newTheme(true), "recon", now)); !regexp.MustCompile(`^◷ recon thinking 1\d(\.\d)?s$`).MatchString(got) {
		t.Fatalf("agent line = %q", got)
	}
	if got := ansi.Strip(thinkingStatus(snap, newTheme(true), now)); !regexp.MustCompile(`◷ recon thinking 1\d(\.\d)?s`).MatchString(got) {
		t.Fatalf("status line = %q", got)
	}
}

func TestHeaderLeftRightBalanceAndBudgetBarThresholds(t *testing.T) {
	th := newTheme(true)
	snap := Snapshot{
		Target: "https://api.example.com",
		Model:  "deepseek/deepseek-chat",
		Status: events.StatusLive,
		CapUSD: 10,
		Turns:  12,
		Agents: []AgentState{{Name: "lead", Kind: KindLead, InputTokens: 5000, OutputTokens: 1000}},
	}
	hdr := renderHeader(snap, th, renderOpts{
		Width: 160, BudgetShown: 2.0, MaxTurns: 50, Auto: true, CoverageProfile: "web-default", StopWhenDone: true,
	})
	if len(hdr) != 1 {
		t.Fatalf("header rows = %d, want 1", len(hdr))
	}
	plain := ansi.Strip(hdr[0])
	if got := ansi.StringWidth(plain); got != 160 {
		t.Fatalf("wide header width = %d, want 160 (right-aligned): %q", got, plain)
	}
	if !strings.HasPrefix(plain, "● https://api.example.com") {
		t.Fatalf("left identity group wrong: %q", plain)
	}
	if !strings.HasSuffix(plain, "6.0k") {
		t.Fatalf("right telemetry group not right-aligned: %q", plain)
	}
	if !strings.Contains(plain, "cov:web-default") {
		t.Fatalf("header missing cov badge: %q", plain)
	}
	if strings.Contains(plain, "full auto") || strings.Contains(plain, "stops when done") || strings.Contains(plain, "live") {
		t.Fatalf("header kept noisy badges: %q", plain)
	}

	// At 105 cols, tier 3 drops whole (cov + tokens) so turns stay right-aligned.
	midHdr := ansi.Strip(renderHeader(snap, th, renderOpts{
		Width: 105, BudgetShown: 2.0, MaxTurns: 50, Auto: true, CoverageProfile: "web-default", StopWhenDone: true,
	})[0])
	if ansi.StringWidth(midHdr) != 105 || !strings.HasSuffix(midHdr, "12/50t") || strings.Contains(midHdr, "cov:") {
		t.Fatalf("tier-3 drop header = %q", midHdr)
	}

	// Unbudgeted with $0.00 spent omits cost clutter completely and formats compact telemetry.
	freeSnap := Snapshot{
		Target: "android://owasp.mstg.uncrackable3",
		Model:  "anthropic/claude-haiku-5-5",
		Status: events.StatusLive,
		Turns:  4,
		Agents: []AgentState{{Name: "lead", Kind: KindLead, InputTokens: 300_000, OutputTokens: 31_800}},
	}
	freeHdr := ansi.Strip(renderHeader(freeSnap, th, renderOpts{Width: 120})[0])
	if strings.Contains(freeHdr, "unbudgeted") || strings.Contains(freeHdr, "$0.00") || strings.Contains(freeHdr, "live") {
		t.Fatalf("header kept clutter: %q", freeHdr)
	}
	if !strings.HasPrefix(freeHdr, "● android://owasp.mstg.uncrackable3") || !strings.HasSuffix(freeHdr, "claude-haiku-5-5 · 4t · 331.8k") {
		t.Fatalf("compact header format wrong: %q", freeHdr)
	}

	// Narrow header with a long target still keeps status dot and cost visible.
	longSnap := snap
	longSnap.Target = "https://" + strings.Repeat("sub.", 15) + "example.com"
	narrow := ansi.Strip(renderHeader(longSnap, th, renderOpts{Width: 64, BudgetShown: 2.0})[0])
	if !strings.HasPrefix(narrow, "● ") || !strings.Contains(narrow, "$2.00 / $10.00") {
		t.Fatalf("narrow header lost status or cost: %q", narrow)
	}

	// Budget bar spend pressure colors: <70% body, 70%-90% warn, >90% err.
	lowBar := renderBudgetBar(th, 5.0, 10.0)
	midBar := renderBudgetBar(th, 7.5, 10.0)
	highBar := renderBudgetBar(th, 9.5, 10.0)
	warnPrefix := strings.Split(th.styleWarn.Render("━"), "━")[0]
	errPrefix := strings.Split(th.styleErr.Render("━"), "━")[0]
	if strings.Contains(lowBar, warnPrefix) || strings.Contains(lowBar, errPrefix) {
		t.Fatalf("<70%% bar must use calm body fill, got %q", lowBar)
	}
	if !strings.Contains(midBar, warnPrefix) {
		t.Fatalf("70%%-90%% bar must use warn color, got %q", midBar)
	}
	if !strings.Contains(highBar, errPrefix) {
		t.Fatalf(">90%% bar must use err color, got %q", highBar)
	}
	if bg := backgroundSGR(hdr[0] + lowBar + midBar + highBar); len(bg) != 0 {
		t.Fatalf("header/budget bar emitted background SGR: %v", bg)
	}
}

func TestRailWidthForAndSelectedPreservesStatusColors(t *testing.T) {
	if railWidthFor(100) != 34 || railWidthFor(125) != 34 {
		t.Fatalf("railWidthFor(<126) = %d/%d, want 34", railWidthFor(100), railWidthFor(125))
	}
	if railWidthFor(126) != 40 || railWidthFor(160) != 40 {
		t.Fatalf("railWidthFor(>=126) = %d/%d, want 40", railWidthFor(126), railWidthFor(160))
	}

	th := newTheme(true)
	snap := Snapshot{
		Status: events.StatusLive,
		Agents: []AgentState{
			{Name: "lead", Kind: KindLead, State: AgentWorking},
			{Name: "recon", Kind: KindWorker, ParentID: "lead", State: AgentDone},
			{Name: "exploit", Kind: KindWorker, ParentID: "lead", State: AgentFailed},
		},
	}
	lines := railLines(snap, th, renderOpts{RailWidth: 34, RailSel: 1})
	if len(lines) < 4 {
		t.Fatalf("rail lines = %d, want agents + 3 agents", len(lines))
	}
	if ansi.Strip(lines[0].text) != "agents" || lines[0].agent != -1 || lines[0].disc != -1 {
		t.Fatalf("first rail row = %+v, want inert agents header", lines[0])
	}
	selRow := lines[2].text
	if !strings.HasPrefix(ansi.Strip(selRow), "› ") {
		t.Fatalf("selected rail row missing › marker: %q", ansi.Strip(selRow))
	}
	if !strings.Contains(selRow, th.styleOK.Render("✓")) {
		t.Fatalf("selected rail row stripped ✓ green color: %q", selRow)
	}
	if !strings.Contains(selRow, th.dim.Render("  ├ ")) {
		t.Fatalf("selected rail row stripped dim tree guide: %q", selRow)
	}
	if !strings.Contains(lines[3].text, th.styleErr.Render("✗")) {
		t.Fatalf("failed agent row missing red ✗: %q", lines[3].text)
	}
	for _, l := range lines {
		if w := ansi.StringWidth(l.text); w > 34 {
			t.Fatalf("rail line exceeds 34 cols (%d): %q", w, ansi.Strip(l.text))
		}
		if bg := backgroundSGR(l.text); len(bg) != 0 {
			t.Fatalf("rail line emitted background SGR %v: %q", bg, l.text)
		}
	}
}

func TestTranscriptRedesignFeatures(t *testing.T) {
	th := newTheme(true)

	// 1. Agent headers drop role suffixes in both comfortable and compact modes.
	snapHeaders := Snapshot{
		Status: events.StatusLive,
		Agents: []AgentState{
			{Name: "lead", Kind: KindLead, Label: "orchestrator"},
			{Name: "reviewer", Kind: KindReviewer, Label: "reviewer"},
			{Name: "recon", Kind: KindWorker, Label: "recon"},
		},
		Timeline: []TimelineItem{
			{Kind: ItemMessage, Key: "m0", Agent: "lead", Text: "plan"},
			{Kind: ItemMessage, Key: "m1", Agent: "reviewer", Text: "looks solid"},
			{Kind: ItemMessage, Key: "m2", Agent: "recon", Text: "found endpoints"},
		},
	}
	leadOut, _ := renderStr(t, snapHeaders, renderOpts{Width: 80})
	if !strings.Contains(leadOut, "◉ lead") || strings.Contains(leadOut, "orchestrator") {
		t.Fatalf("lead header wrong:\n%s", leadOut)
	}
	leadCompact, _ := renderStr(t, snapHeaders, renderOpts{Width: 80, Compact: true})
	if !strings.Contains(leadCompact, "◉ lead") || strings.Contains(leadCompact, "orchestrator") {
		t.Fatalf("compact lead header wrong:\n%s", leadCompact)
	}
	revOut, _ := renderStr(t, snapHeaders, renderOpts{Width: 80, ViewAgent: "reviewer"})
	if !strings.Contains(revOut, "⚖ reviewer") || strings.Contains(revOut, "· reviewer") {
		t.Fatalf("reviewer header wrong:\n%s", revOut)
	}
	workerOut, _ := renderStr(t, snapHeaders, renderOpts{Width: 80, ViewAgent: "recon"})
	if !strings.Contains(workerOut, "◷ recon") || strings.Contains(workerOut, "· worker") {
		t.Fatalf("worker header wrong:\n%s", workerOut)
	}

	// 2. Settled thoughts collapse by default (`  · <preview…>` + `<N>L ⌄`)
	//    on LaneTool (no ▎ gutter), expand to `  ▾ thought ... ⌃` with `  │ ` / `  ╰ `,
	//    and streaming thoughts keep live ` ┊ ` lines.
	thoughtSnap := Snapshot{
		Status: events.StatusLive,
		Timeline: []TimelineItem{
			{Kind: ItemThought, Key: "th0", Agent: "lead", Text: "first reasoning line that wraps across multiple rows on a narrow screen"},
			{Kind: ItemMessage, Key: "m0", Agent: "lead", Text: "final prose"},
		},
	}
	thoughtDump, thoughtLines := renderStr(t, thoughtSnap, renderOpts{Width: 34})
	if !strings.Contains(thoughtDump, "  · first reasoning") || !strings.Contains(thoughtDump, "L ⌄") || strings.Contains(thoughtDump, "◇ thought") {
		t.Fatalf("collapsed thought format wrong:\n%s", thoughtDump)
	}
	var collapsedThought Line
	for _, l := range thoughtLines {
		if l.Key == "th:th0" {
			collapsedThought = l
		}
		if w := ansi.StringWidth(l.Text); w > 32 {
			t.Fatalf("thought/chat line exceeded contentW 32 (%d): %q", w, ansi.Strip(l.Text))
		}
		if bg := backgroundSGR(l.Text); len(bg) != 0 {
			t.Fatalf("thought line emitted background SGR %v", bg)
		}
	}
	if collapsedThought.Lane != LaneTool || collapsedThought.Key != "th:th0" {
		t.Fatalf("collapsed thought metadata = %+v, want LaneTool + Key th:th0", collapsedThought)
	}
	if cell := railCell(th, thoughtLines, 1, false); cell != gutterBlank {
		t.Fatalf("collapsed thought drew gutter rail %q, want blank", cell)
	}

	expThoughtDump, expThoughtLines := renderStr(t, thoughtSnap, renderOpts{Width: 34, Expanded: map[string]bool{"th:th0": true}})
	for _, want := range []string{"  ▾ thought", "⌃", "  │ ", "  ╰ "} {
		if !strings.Contains(expThoughtDump, want) {
			t.Fatalf("expanded thought missing %q:\n%s", want, expThoughtDump)
		}
	}
	for _, l := range expThoughtLines {
		if strings.Contains(l.Text, "│") || strings.Contains(l.Text, "╰") || strings.Contains(l.Text, "▾ thought") {
			if l.Lane != LaneTool {
				t.Fatalf("expanded thought row %q got lane %q, want LaneTool", ansi.Strip(l.Text), l.Lane)
			}
		}
		if bg := backgroundSGR(l.Text); len(bg) != 0 {
			t.Fatalf("expanded thought emitted background SGR %v", bg)
		}
	}

	// Single-line thought omits `NL` while keeping `⌄` right-aligned.
	oneLineThought, _ := renderStr(t, Snapshot{
		Status:   events.StatusLive,
		Timeline: []TimelineItem{{Kind: ItemThought, Key: "th1", Agent: "lead", Text: "short thought"}},
	}, renderOpts{Width: 60})
	if !strings.Contains(oneLineThought, "  · short thought") || strings.Contains(oneLineThought, "L ⌄") || !strings.Contains(oneLineThought, "⌄") {
		t.Fatalf("single-line thought format wrong:\n%s", oneLineThought)
	}

	// 3. Operator echoes right-align delivery badge when wide, fall back cleanly when narrow,
	// and align body underneath `you`.
	echoWide := plainText(echoBlock(th, TimelineItem{Key: "e1", Agent: "recon", Text: "check /admin\nsecond line", Delivered: true}, 60))
	echoLines := strings.Split(echoWide, "\n")
	if len(echoLines) != 3 {
		t.Fatalf("echo lines = %d, want 3:\n%s", len(echoLines), echoWide)
	}
	if !strings.HasPrefix(echoLines[0], "❯ you → recon") || !strings.HasSuffix(echoLines[0], "● delivered") || ansi.StringWidth(echoLines[0]) != 60 {
		t.Fatalf("wide echo header = %q (w=%d)", echoLines[0], ansi.StringWidth(echoLines[0]))
	}
	if echoLines[1] != "  check /admin" || echoLines[2] != "  second line" {
		t.Fatalf("echo body alignment wrong: %q / %q", echoLines[1], echoLines[2])
	}
	echoNarrow := plainText(echoBlock(th, TimelineItem{Key: "e2", Agent: "recon", Text: "hi", Delivered: false}, 22))
	if !strings.Contains(echoNarrow, "❯ you → rec…  ○ queued") {
		t.Fatalf("narrow echo fallback = %q", echoNarrow)
	}

	// 4. Tool rows: tight fallback uses ` · `, compact active uses `…` without elapsed,
	// expanded group connects members with `│` and `╰` (and `   ` for expanded last member details).
	now := time.Now()
	groupSnap := Snapshot{
		Status: events.StatusLive,
		Timeline: []TimelineItem{
			{Kind: ItemTool, Key: "t0", Agent: "lead", Tool: "exec_command", CallID: "c0"},
			{Kind: ItemTool, Key: "t1", Agent: "lead", Tool: "exec_command", CallID: "c1"},
			{Kind: ItemTool, Key: "t2", Agent: "lead", Tool: "exec_command", CallID: "c2"},
			{Kind: ItemTool, Key: "t3", Agent: "lead", Tool: "exec_command", CallID: "c3"},
		},
		Complete: []CompletedCall{
			{ToolCall: ToolCall{CallID: "c0", Agent: "lead", Tool: "exec_command", Args: map[string]any{"command": "id"}}, OK: true, Duration: time.Second},
			{ToolCall: ToolCall{CallID: "c1", Agent: "lead", Tool: "exec_command", Args: map[string]any{"command": "whoami"}}, OK: true, Duration: 2 * time.Second},
			{ToolCall: ToolCall{CallID: "c2", Agent: "lead", Tool: "exec_command", Args: map[string]any{"command": "uname -a"}}, OK: true, Duration: 4200 * time.Millisecond, Summary: "Linux host"},
		},
		InFlight: []ToolCall{
			{CallID: "c3", Agent: "lead", Tool: "exec_command", Args: map[string]any{"command": "nmap -sV 10.0.0.1"}, StartedAt: now.Add(-7 * time.Second)},
		},
	}
	collapsedGrp, _ := renderStr(t, groupSnap, renderOpts{Width: 70, Now: now})
	if !strings.Contains(collapsedGrp, "▸ run ×3") || !strings.Contains(collapsedGrp, "last ✓ 4.2s ⌄") {
		t.Fatalf("collapsed group header wrong:\n%s", collapsedGrp)
	}
	compactActive, _ := renderStr(t, groupSnap, renderOpts{Width: 70, Now: now, Compact: true})
	if strings.Contains(compactActive, "7.0s") || !strings.Contains(compactActive, "…") {
		t.Fatalf("compact active tool leaked elapsed or lost ellipsis:\n%s", compactActive)
	}
	expandedGrp, grpLines := renderStr(t, groupSnap, renderOpts{
		Width: 70, Now: now, Expanded: map[string]bool{"g:t0": true, "t2": true},
	})
	for _, want := range []string{
		"▾ run ×3", "last ✓ 4.2s ⌃",
		"  │  ✓ run  id",
		"  │  ✓ run  whoami",
		"  ╰  ▾ run (exec_command) · lead",
		"     │ command → $ uname -a",
		"     ╰ raw ⌄",
	} {
		if !strings.Contains(expandedGrp, want) {
			t.Fatalf("expanded group tree missing %q:\n%s", want, expandedGrp)
		}
	}
	for _, l := range grpLines {
		if bg := backgroundSGR(l.Text); len(bg) != 0 {
			t.Fatalf("group line emitted background SGR %v: %q", bg, l.Text)
		}
	}

	tightExpanded := plainText(toolLines(th, groupSnap.Timeline[2], KindLead, map[string]CompletedCall{"c2": groupSnap.Complete[2]}, nil, renderOpts{Expanded: map[string]bool{"t2": true}}, "", true, 24))
	if !strings.Contains(tightExpanded, " · ✓ 4.2s") {
		t.Fatalf("tight expanded tool row did not use ` · ` fallback:\n%s", tightExpanded)
	}

	// 5. Finding cards: 2-line clickable comfortable card, 1-line compact card, flash foreground-only.
	fItem := TimelineItem{
		Kind: ItemFinding, Key: "f0", FindingID: "vuln-0001",
		Agent: "exploit", Severity: "high", Text: "Verificação client-side-only do segredo",
	}
	card := findingCard(th, fItem, KindWorker, 70, false, false)
	if len(card) != 2 {
		t.Fatalf("comfortable findingCard lines = %d, want 2", len(card))
	}
	for i, l := range card {
		if l.Key != findingKeyPrefix+"vuln-0001" {
			t.Fatalf("finding card line %d key = %q, want finding:vuln-0001", i, l.Key)
		}
		if bg := backgroundSGR(l.Text); len(bg) != 0 {
			t.Fatalf("finding card line %d emitted background SGR %v", i, bg)
		}
	}
	if got := ansi.Strip(card[0].Text); !strings.HasPrefix(got, "▌ ▲ HIGH · exploit") || !strings.HasSuffix(got, "↗ open") || ansi.StringWidth(got) != 70 {
		t.Fatalf("finding card line 1 = %q", got)
	}
	if got := ansi.Strip(card[1].Text); got != "▌ Verificação client-side-only do segredo" {
		t.Fatalf("finding card line 2 = %q", got)
	}

	// Narrow card omits `↗ open` when room does not permit, and wraps long title with keys on all lines.
	narrowCard := findingCard(th, fItem, KindWorker, 24, false, false)
	if strings.Contains(ansi.Strip(narrowCard[0].Text), "↗ open") {
		t.Fatalf("tight finding card kept `↗ open`:\n%s", plainText(narrowCard))
	}
	if len(narrowCard) < 3 {
		t.Fatalf("narrow long-title card should wrap title:\n%s", plainText(narrowCard))
	}
	for i, l := range narrowCard {
		if l.Key != findingKeyPrefix+"vuln-0001" {
			t.Fatalf("wrapped finding line %d lost click key", i)
		}
	}

	// Flash wears severity color on both lines, still zero background/reverse SGR.
	flashed := findingCard(th, fItem, KindWorker, 70, true, false)
	sevPrefix := strings.Split(severityStyle(th, "high").Render("▌"), "▌")[0]
	for i, l := range flashed {
		if !strings.Contains(l.Text, sevPrefix) {
			t.Fatalf("flashed line %d missing severity foreground %q: %q", i, sevPrefix, l.Text)
		}
		if bg := backgroundSGR(l.Text); len(bg) != 0 {
			t.Fatalf("flashed finding line %d emitted background SGR %v", i, bg)
		}
	}

	// Compact card: single line `▌ ▲ HIGH · Title  agent` with click key.
	compactCard := findingCard(th, fItem, KindWorker, 70, false, true)
	if len(compactCard) != 1 || compactCard[0].Key != findingKeyPrefix+"vuln-0001" {
		t.Fatalf("compact card = %+v", compactCard)
	}
	if got := ansi.Strip(compactCard[0].Text); got != "▌ ▲ HIGH · Verificação client-side-only do segredo  exploit" {
		t.Fatalf("compact card text = %q", got)
	}
}

// Transitioning between prose/thought and tool blocks always inserts a blank row,
// while consecutive tool rows stay tightly grouped.
func TestProseThoughtToolBlankSeparation(t *testing.T) {
	snap := Snapshot{
		Status: events.StatusLive,
		Timeline: []TimelineItem{
			{Kind: ItemThought, Key: "th0", Agent: "lead", Text: "Planning static analysis."},
			{Kind: ItemMessage, Key: "m0", Agent: "lead", Text: "Pulling and decompiling now."},
			{Kind: ItemTool, Key: "t0", Agent: "lead", Tool: "pull_apk", CallID: "c0"},
			{Kind: ItemTool, Key: "t1", Agent: "lead", Tool: "apk_decompile", CallID: "c1"},
		},
		Complete: []CompletedCall{
			{ToolCall: ToolCall{CallID: "c0", Agent: "lead", Tool: "pull_apk", Args: map[string]any{"package": "com.example"}}, OK: true, Duration: time.Second},
			{ToolCall: ToolCall{CallID: "c1", Agent: "lead", Tool: "apk_decompile", Args: map[string]any{"path": "/workspace/app.apk"}}, OK: true, Duration: 2 * time.Second},
		},
		Partials: map[string]Partial{
			"lead": {Thought: "Reviewing manifest now."},
		},
	}
	dump, lines := renderStr(t, snap, renderOpts{Width: 90})
	stripped := make([]string, len(lines))
	for i, l := range lines {
		stripped[i] = ansi.Strip(l.Text)
	}
	findLine := func(sub string) int {
		for i, s := range stripped {
			if strings.Contains(s, sub) {
				return i
			}
		}
		t.Fatalf("missing %q in:\n%s", sub, dump)
		return -1
	}
	msgIdx := findLine("Pulling and decompiling now.")
	t0Idx := findLine("pull APK")
	t1Idx := findLine("decompile APK")
	tailIdx := findLine("Reviewing manifest now.")
	if t0Idx != msgIdx+2 || stripped[msgIdx+1] != "" {
		t.Fatalf("expected blank line between prose and tool block:\n%s", dump)
	}
	if t1Idx != t0Idx+1 {
		t.Fatalf("consecutive tool rows should have no blank line between them:\n%s", dump)
	}
	if tailIdx != t1Idx+2 || stripped[t1Idx+1] != "" {
		t.Fatalf("expected blank line between tool block and trailing partial:\n%s", dump)
	}

	// Thought directly followed by tool also gets a blank separator.
	thToolDump, thToolLines := renderStr(t, Snapshot{
		Status: events.StatusLive,
		Timeline: []TimelineItem{
			{Kind: ItemThought, Key: "th0", Agent: "lead", Text: "Checking directory."},
			{Kind: ItemTool, Key: "t0", Agent: "lead", Tool: "exec_command", CallID: "c0"},
		},
		Complete: []CompletedCall{
			{ToolCall: ToolCall{CallID: "c0", Agent: "lead", Tool: "exec_command", Args: map[string]any{"command": "ls"}}, OK: true},
		},
	}, renderOpts{Width: 90})
	if len(thToolLines) < 4 || ansi.Strip(thToolLines[2].Text) != "" {
		t.Fatalf("expected blank line between thought and tool:\n%s", thToolDump)
	}
}

// Consecutive blocks by the same non-operator speaker skip the repeated header
// and separate turns with a subtle dim hairline; speaker switches or findings
// restore the header, and blockMemo stays identical to full renders.
func TestConsecutiveSameAgentHeaderDeduplication(t *testing.T) {
	st := NewEventState()
	applyEvents(t, st, 1,
		events.NewRunStarted("run-x", "example.com", "m", "high", 0),
		events.NewAgentStarted("lead", "lead", "m"),
		events.NewAgentStarted("recon", "recon", "m"),
		events.NewAgentMessage("recon", "first recon turn"),
		&events.Event{Type: "agent_message", Agent: "control", Text: "notice splits blocks"},
		events.NewAgentMessage("recon", "second recon turn"),
		events.NewAgentThought("recon", "third turn thought"),
		events.NewAgentMessage("recon", "third recon turn"),
		events.NewFinding(events.FindingRecorded{ID: "v1", Title: "IDOR", Severity: "high", AgentName: "recon"}),
		events.NewAgentMessage("recon", "post-finding recon turn"),
	)
	snap := st.Snapshot()
	th := newTheme(true)
	memo := &blockMemo{}
	opt := renderOpts{Width: 90, ViewAgent: "recon", Expanded: map[string]bool{}}

	full := renderTranscript(snap, th, opt)
	mo := opt
	mo.memo = memo
	memoized := renderTranscript(snap, th, mo)
	if len(full) != len(memoized) {
		t.Fatalf("memo lines %d != full %d", len(memoized), len(full))
	}
	for i := range full {
		if full[i] != memoized[i] {
			t.Fatalf("line %d differs between memo and full: %+v vs %+v", i, memoized[i], full[i])
		}
	}

	dump := plainText(full)
	// First block + post-finding block = 2 speaker headers (the 2nd and 3rd
	// consecutive turns suppress the repeated header and separate with whitespace).
	if n := strings.Count(dump, "◷ recon"); n != 2 {
		t.Fatalf("recon header count = %d, want 2 (initial + after finding card):\n%s", n, dump)
	}
	if strings.Contains(dump, strings.Repeat("─", 24)) {
		t.Fatalf("floating 24-cell hairline should be removed:\n%s", dump)
	}

	// Toggling a thought fold busts blockMemo cleanly via expandedKey.
	var thKey string
	for _, it := range snap.Timeline {
		if it.Kind == ItemThought {
			thKey = "th:" + it.Key
			break
		}
	}
	opt.Expanded[thKey] = true
	fullExp := renderTranscript(snap, th, opt)
	moExp := opt
	moExp.memo = memo
	memoExp := renderTranscript(snap, th, moExp)
	if len(fullExp) != len(memoExp) {
		t.Fatalf("expanded thought memo lines %d != full %d", len(memoExp), len(fullExp))
	}
	for i := range fullExp {
		if fullExp[i] != memoExp[i] {
			t.Fatalf("expanded line %d differs: %+v vs %+v", i, memoExp[i], fullExp[i])
		}
	}
}

// Rail rows omit the model name when it matches snap.Model and show it when an
// agent runs a different model.
func TestRailHidesDefaultModelAndShowsOverrides(t *testing.T) {
	snap := Snapshot{
		Model:  "anthropic/claude-haiku-5-5",
		Status: events.StatusLive,
		Agents: []AgentState{
			{Name: "lead", Kind: KindLead, Model: "anthropic/claude-haiku-5-5", ModelShort: "claude-haiku-5-5", State: AgentWorking},
			{Name: "recon", Kind: KindWorker, ParentID: "lead", Model: "anthropic/claude-haiku-5-5", ModelShort: "claude-haiku-5-5", State: AgentWorking},
			{Name: "exploit", Kind: KindWorker, ParentID: "lead", Model: "openai/gpt-5-mini", ModelShort: "gpt-5-mini", State: AgentWorking},
		},
	}
	rail := ansi.Strip(strings.Join(renderRail(snap, newTheme(true), renderOpts{RailWidth: 40}), "\n"))
	if strings.Contains(rail, "claude-haiku-5-5") {
		t.Fatalf("rail leaked run-default model name:\n%s", rail)
	}
	if !strings.Contains(rail, "exploit · gpt-5-mini") {
		t.Fatalf("rail dropped overriding model name:\n%s", rail)
	}
}

func TestHeaderMinimalistLiveAndNonLiveStates(t *testing.T) {
	th := newTheme(true)
	base := Snapshot{
		Target: "android://owasp.mstg.uncrackable3",
		Model:  "anthropic/claude-haiku-5-5",
		Status: events.StatusLive,
		Turns:  4,
		Agents: []AgentState{{Name: "lead", Kind: KindLead, InputTokens: 300_000, OutputTokens: 31_800}},
	}
	liveHdr := ansi.Strip(renderHeader(base, th, renderOpts{Width: 120})[0])
	if strings.Contains(liveHdr, "live") {
		t.Fatalf("live header must not display 'live': %q", liveHdr)
	}
	if !strings.HasPrefix(liveHdr, "● android://owasp.mstg.uncrackable3") {
		t.Fatalf("live header prefix = %q, want '● android://owasp.mstg.uncrackable3'", liveHdr)
	}
	if !strings.HasSuffix(liveHdr, "claude-haiku-5-5 · 4t · 331.8k") {
		t.Fatalf("live header telemetry = %q, want 'claude-haiku-5-5 · 4t · 331.8k'", liveHdr)
	}

	for _, tc := range []struct {
		status string
		want   string
	}{
		{events.StatusPaused, "● paused  android://owasp.mstg.uncrackable3"},
		{"interrupted", "● interrupted  android://owasp.mstg.uncrackable3"},
		{"seizing", "● seizing  android://owasp.mstg.uncrackable3"},
		{events.StatusStopped, "● stopped  android://owasp.mstg.uncrackable3"},
		{"completed", "● done  android://owasp.mstg.uncrackable3"},
		{events.StatusExitedErr, "● error  android://owasp.mstg.uncrackable3"},
	} {
		s := base
		s.Status = tc.status
		got := ansi.Strip(renderHeader(s, th, renderOpts{Width: 120})[0])
		if !strings.HasPrefix(got, tc.want) {
			t.Fatalf("status %q header = %q, want prefix %q", tc.status, got, tc.want)
		}
	}
}

func TestToolRowLeftAlignedStatusAndRightAlignedDuration(t *testing.T) {
	th := newTheme(true)
	snap := Snapshot{
		Status: events.StatusLive,
		Timeline: []TimelineItem{
			{Kind: ItemTool, Key: "t0", Agent: "lead", Tool: "apk_decompile", CallID: "c0"},
			{Kind: ItemTool, Key: "t1", Agent: "lead", Tool: "exec_command", CallID: "c1"},
		},
		Complete: []CompletedCall{
			{
				ToolCall: ToolCall{CallID: "c0", Agent: "lead", Tool: "apk_decompile", Args: map[string]any{"path": "base.apk"}},
				OK:       true, Duration: 23200 * time.Millisecond,
			},
			{
				ToolCall: ToolCall{CallID: "c1", Agent: "lead", Tool: "exec_command", Args: map[string]any{"command": "adb shell id"}},
				OK:       false, Duration: 1400 * time.Millisecond,
			},
		},
	}
	lines := renderTranscript(snap, th, renderOpts{Width: 80})
	var okRow, failRow Line
	for _, l := range lines {
		switch l.Key {
		case "t0":
			okRow = l
		case "t1":
			failRow = l
		}
	}
	okPlain := ansi.Strip(okRow.Text)
	if !strings.HasPrefix(okPlain, "  ✓ decompile APK  base.apk") || !strings.HasSuffix(okPlain, "23.2s") {
		t.Fatalf("settled OK tool row = %q", okPlain)
	}
	if !strings.Contains(okRow.Text, th.styleOK.Render("✓")) {
		t.Fatalf("settled OK tool row missing green ✓: %q", okRow.Text)
	}
	failPlain := ansi.Strip(failRow.Text)
	if !strings.HasPrefix(failPlain, "  ✗ run  adb shell id") || !strings.HasSuffix(failPlain, "1.4s") {
		t.Fatalf("settled fail tool row = %q", failPlain)
	}
	if !strings.Contains(failRow.Text, th.styleErr.Render("✗")) {
		t.Fatalf("settled fail tool row missing red ✗: %q", failRow.Text)
	}
}
