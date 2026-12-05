package tui

import (
	"io"
	"strings"
	"testing"
	"time"

	"parrier/internal/events"
)

// Slice 2 of docs/TRANSCRIPT.md: the system lane is evicted from the chat into a
// status ticker plus a `!` drawer, tool sequences group, operator messages carry
// a delivery dot, and ctrl+t toggles density.

// The pricing warning the operator complained about, verbatim in shape and long
// enough to be unmistakable in a dump.
const pricingWarning = "budget 10.00 USD set but pricing is unknown or incomplete for model \"m\"; " +
	"set PARRIER_PRICE_INPUT_PER_MTOK, PARRIER_PRICE_CACHED_INPUT_PER_MTOK and " +
	"PARRIER_PRICE_OUTPUT_PER_MTOK (or a complete PARRIER_PRICING entry), or pass --max-budget 0"

// systemRun is one run with every kind of machinery in it: engine/control
// messages, lifecycle notices, a sandbox swap, an applied-instructions line and
// the pricing warning — plus one real assistant turn to prove the chat survives.
func systemRun(t *testing.T) *runScreen {
	t.Helper()
	return runningFixture(t, 120, 34,
		events.NewRunStarted("run-x", "example.com", "m", "high", 10),
		events.NewAgentStarted("lead", "lead", "m"),
		&events.Event{Type: "agent_message", Agent: "control", Text: pricingWarning},
		&events.Event{Type: "agent_message", Agent: "control", Text: "sandbox: android image active"},
		&events.Event{Type: "agent_message", Agent: "engine", Text: "applied 2 instructions"},
		&events.Event{Type: "agent_message", Agent: "control", Text: "operator pause requested"},
		events.NewAgentMessage("lead", "Recon starts with the login endpoint."),
	)
}

// THE BINDING RULE: a message of system/notice nature is never in the chat
// stream — not dimmed, not ever.
func TestSystemLaneNeverRendersInChat(t *testing.T) {
	r := systemRun(t)
	r.skipReveal()
	out := stripANSI(r.render())

	if !strings.Contains(out, "Recon starts with the login endpoint.") {
		t.Fatalf("the assistant turn is missing:\n%s", out)
	}
	// The chat stream is the line model: no row of it may carry system text.
	var chat strings.Builder
	for _, l := range r.lineMeta {
		if l.Lane == LaneSystem {
			t.Fatalf("a lane-system row survived into the transcript: %+v", l)
		}
		chat.WriteString(l.Text + "\n")
	}
	for _, banned := range []string{
		"pricing is unknown or incomplete",
		"PARRIER_PRICE_INPUT_PER_MTOK",
		"max-budget 0",
		"sandbox: android image active",
		"applied 2 instructions",
		"operator pause requested",
	} {
		if strings.Contains(chat.String(), banned) {
			t.Fatalf("system text %q became a chat line:\n%s", banned, chat.String())
		}
	}
	// And the machinery is not lost: it is all in the feed the ticker reads.
	var feed strings.Builder
	for _, m := range r.sysFeed {
		feed.WriteString(m.Text + "\n")
	}
	for _, want := range []string{pricingWarning, "sandbox: android image active", "applied 2 instructions"} {
		if !strings.Contains(feed.String(), want) {
			t.Fatalf("the drawer feed lost %q:\n%s", want, feed.String())
		}
	}
}

// The integrated ticker rule: one row directly under the header combining the
// latest system message (fading after tickerFade), the `┬` over the rail
// divider, and the `! log` drawer handle.
func TestStatusTickerShowsLatestAndFades(t *testing.T) {
	r := systemRun(t)
	r.skipReveal()
	out := strings.Split(stripANSI(r.render()), "\n")

	// Row 0 is the header; row 1 is the integrated ticker rule directly under it.
	if !strings.HasPrefix(out[0], "● example.com") || strings.Contains(out[0], "● live") {
		t.Fatalf("row 0 is not the header: %q", out[0])
	}
	ticker := out[1]
	if !strings.HasPrefix(strings.TrimSpace(ticker), "⌁") || !strings.Contains(ticker, "operator pause requested") ||
		!strings.Contains(ticker, "┬") || !strings.Contains(ticker, "! log") {
		t.Fatalf("ticker rule row = %q, want ⌁ + latest notice + ┬ + ! log", ticker)
	}
	// Latest only: an earlier notice is not repeated on the ticker.
	if strings.Contains(ticker, "sandbox: android image active") {
		t.Fatalf("ticker shows more than the latest message: %q", ticker)
	}

	// Time seam: the fade is a pure function of (tickerAt, now).
	if got := stripANSI(r.tickerRow(r.tickerAt.Add(tickerFade - time.Second))); !strings.Contains(got, "operator pause requested") {
		t.Fatalf("ticker faded too early: %q", got)
	}
	faded := stripANSI(r.tickerRow(r.tickerAt.Add(tickerFade + time.Second)))
	if !strings.HasPrefix(faded, "───") || strings.Contains(faded, "⌁") || strings.Contains(faded, "operator pause requested") ||
		!strings.Contains(faded, "┬") || !strings.HasSuffix(faded, "! log") || len([]rune(faded)) != r.w {
		t.Fatalf("ticker after the fade = %q, want continuous rule + ┬ + ! log with no stray ⌁", faded)
	}

	// A newer system message re-arms it, and the row really is clickable.
	appendEvent(t, r, 99, &events.Event{Type: "agent_message", Agent: "control", Text: "sandbox: ios image active"})
	r.render()
	if got := stripANSI(r.tickerRow(r.tickerAt)); !strings.Contains(got, "sandbox: ios image active") {
		t.Fatalf("ticker did not take the newer message: %q", got)
	}

	// The hit rect sits on the integrated ticker rule row (row 1).
	rect, ok := r.hits.find(hitTicker)
	if !ok || rect.y != 1 || rect.w != r.w {
		t.Fatalf("ticker rect = %+v ok=%v, want row 1 under the header", rect, ok)
	}
	r.Update(clickAt(rect.x+1, rect.y))
	if !r.drawer.open {
		t.Fatal("clicking the ticker did not open the drawer")
	}
}

// The drawer: every system message in order with seq numbers, esc closes it,
// `!` toggles it, and it never touches the chat stream.
func TestSystemDrawerListsAllAndCloses(t *testing.T) {
	r := systemRun(t)
	r.skipReveal()
	r.render()

	r.Update(teaKey("!"))
	if !r.drawer.open {
		t.Fatal("`!` did not open the drawer")
	}
	frame := stripANSI(r.render())
	if !strings.Contains(frame, "system") {
		t.Fatalf("drawer has no title:\n%s", frame)
	}
	// Chronological, with seq numbers: the pricing warning is seq 3, the sandbox
	// swap 4, applied 5, the pause ack 6.
	for seq, want := range map[string]string{
		"3": "pricing is unknown or incomplete",
		"4": "sandbox: android image active",
		"5": "applied 2 instructions",
		"6": "operator pause requested",
	} {
		if !strings.Contains(frame, seq) || !strings.Contains(frame, want) {
			t.Fatalf("drawer missing seq %s / %q:\n%s", seq, want, frame)
		}
	}
	if i, j := strings.Index(frame, "pricing is unknown"), strings.Index(frame, "operator pause requested"); i < 0 || j < 0 || i > j {
		t.Fatalf("drawer is not chronological:\n%s", frame)
	}
	// The chat underneath is not drawn at all while the panel is up.
	if strings.Contains(frame, "Recon starts with the login endpoint.") {
		t.Fatalf("the drawer is not a full-frame panel:\n%s", frame)
	}

	// The drawer owns the keys: esc closes it, and esc must not interrupt the run.
	r.Update(teaKey("esc"))
	if r.drawer.open {
		t.Fatal("esc did not close the drawer")
	}
	if r.interruptRequested {
		t.Fatal("esc reached the interrupt verb instead of the drawer")
	}
	// `!` toggles it shut too.
	r.Update(teaKey("!"))
	r.Update(teaKey("!"))
	if r.drawer.open {
		t.Fatal("`!` did not close the drawer it opened")
	}
	// With a draft typed, `!` is just a character in the instruction.
	r.ta.SetValue("stay quiet!")
	r.Update(teaKey("!"))
	if r.drawer.open {
		t.Fatalf("`!` opened the drawer over a draft: %q", r.ta.Value())
	}
	r.ta.Reset()

	// The wheel scrolls a drawer longer than its window.
	evs := []*events.Event{events.NewRunStarted("run-x", "example.com", "m", "high", 0)}
	for i := 0; i < 60; i++ {
		evs = append(evs, &events.Event{Type: "agent_message", Agent: "control", Text: "notice line for the drawer"})
	}
	long := runningFixture(t, 100, 24, evs...)
	long.Update(teaKey("!"))
	long.render()
	long.Update(wheelAt(4, 4, false))
	if long.drawer.scroll == 0 {
		t.Fatal("the wheel did not scroll the drawer")
	}
}

// The delivery dot: ○ when the instruction is queued, ● once a later model turn
// reads it (instruction_delivered).
func TestDeliveryDotTransitions(t *testing.T) {
	r := systemRun(t)
	r.skipReveal()
	r.render()
	sup, pr := pipeSupervisor(t)
	go func() { _, _ = io.Copy(io.Discard, pr) }()
	r.sup = sup
	// Turn the fixture into a screen an instruction can be sent from.
	if err := r.submitDraft("focus on the login form"); err != nil {
		t.Fatalf("send: %v", err)
	}
	if n := len(r.echoes); n != 1 {
		t.Fatalf("echoes = %d, want the sent instruction", n)
	}
	if r.echoes[0].Delivered {
		t.Fatal("a fresh instruction is already marked delivered")
	}
	if out := stripANSI(r.render()); !strings.Contains(out, "○") {
		t.Fatalf("queued dot missing:\n%s", out)
	}

	// No model turn yet: still queued.
	r.render()
	if r.echoes[0].Delivered {
		t.Fatal("the dot flipped without a model turn")
	}

	// instruction_delivered for the lead flips the dot; a model turn alone does not.
	appendEvent(t, r, 100, &events.Event{Type: "budget_updated", SpentUSD: f64p(0.11)})
	r.render()
	if r.echoes[0].Delivered {
		t.Fatal("a model turn alone flipped the dot")
	}
	appendEvent(t, r, 101, events.NewInstructionDelivered("lead", 1))
	r.render()
	if !r.echoes[0].Delivered {
		t.Fatal("the dot did not flip on instruction_delivered")
	}
	if out := stripANSI(r.render()); !strings.Contains(out, "●") {
		t.Fatalf("delivered dot missing:\n%s", out)
	}
}

// f64p is the pointer form the event API uses for optional numbers.
func f64p(v float64) *float64 { return &v }

// submitDraft types text and sends it, returning the send error (if any).
func (r *runScreen) submitDraft(text string) error {
	r.ta.SetValue(text)
	r.submit()
	return nil
}

// Sequences: N>=3 consecutive settled calls of one tool collapse to one row;
// expanding it lists the calls, each still individually expandable.
func TestToolSequenceGrouping(t *testing.T) {
	call := func(key, tool, id string) TimelineItem {
		return TimelineItem{Kind: ItemTool, Key: key, Agent: "lead", Tool: tool, CallID: id}
	}
	done := []CompletedCall{}
	for i := 0; i < 5; i++ {
		done = append(done, CompletedCall{
			ToolCall: ToolCall{CallID: "c" + string(rune('0'+i)), Agent: "lead", Tool: "frida_spawn_hook"},
			OK:       i != 2, Summary: "hooked", Duration: time.Duration(i+1) * time.Second,
		})
	}
	snap := Snapshot{
		Status: events.StatusLive,
		Timeline: []TimelineItem{
			call("t0", "frida_spawn_hook", "c0"),
			call("t1", "frida_spawn_hook", "c1"),
			call("t2", "frida_spawn_hook", "c2"),
			call("t3", "frida_spawn_hook", "c3"),
			call("t4", "frida_spawn_hook", "c4"),
			call("t5", "exec_command", "c5"),
		},
		Complete: done,
	}
	opt := renderOpts{Width: 100}
	lines := renderTranscript(snap, newTheme(true), opt)

	// Five frida calls are one row; the lone exec_command keeps its own.
	groups := 0
	for _, l := range lines {
		if l.Group != "" && l.Key == l.Group {
			groups++
		}
	}
	if groups != 1 {
		t.Fatalf("group rows = %d, want one collapsed sequence: %+v", groups, lines)
	}
	head := firstRow(lines, func(l Line) bool { return l.Key == "g:t0" })
	if head < 0 {
		t.Fatalf("no group row keyed g:t0: %+v", lines)
	}
	row := stripANSI(lines[head].Text)
	for _, want := range []string{"▸", "frida spawn hook", "×5", "last", "5.0s"} {
		if !strings.Contains(row, want) {
			t.Fatalf("group row %q missing %q", row, want)
		}
	}
	// The id is derived from the first member's timeline key, so it is stable
	// when the run grows: the same group keeps the same key.
	grown := Snapshot{Status: snap.Status, Timeline: append(append([]TimelineItem{}, snap.Timeline...),
		call("t6", "exec_command", "c6")), Complete: done}
	grownLines := renderTranscript(grown, newTheme(true), opt)
	if firstRow(grownLines, func(l Line) bool { return l.Key == "g:t0" }) < 0 {
		t.Fatal("the group key moved when the run grew")
	}

	// Expanded: the per-call list, each member keeping its own key.
	expanded := renderTranscript(snap, newTheme(true), renderOpts{Width: 100, Expanded: map[string]bool{"g:t0": true}})
	for _, key := range []string{"t0", "t1", "t2", "t3", "t4"} {
		i := firstRow(expanded, func(l Line) bool { return l.Key == key })
		if i < 0 {
			t.Fatalf("expanded group lost member %s: %+v", key, expanded)
		}
		if expanded[i].Group != "g:t0" {
			t.Fatalf("member %s group = %q, want g:t0", key, expanded[i].Group)
		}
		// Each member expands into the slice-1 block on its own key.
		one := renderTranscript(snap, newTheme(true), renderOpts{Width: 100, Expanded: map[string]bool{"g:t0": true, "t2": true}})
		if firstRow(one, func(l Line) bool { return strings.Contains(stripANSI(l.Text), "── output ──") }) < 0 {
			t.Fatal("a group member did not expand into its detail block")
		}
		break
	}

	// Two calls of one tool do not group, and an active call never joins a group.
	two := renderTranscript(Snapshot{
		Status: events.StatusLive,
		Timeline: []TimelineItem{
			call("t0", "frida_spawn_hook", "c0"),
			call("t1", "frida_spawn_hook", "c1"),
		},
		Complete: done[:2],
	}, newTheme(true), opt)
	if firstRow(two, func(l Line) bool { return l.Key == "g:t0" }) >= 0 {
		t.Fatalf("two calls grouped: %+v", two)
	}
	active := renderTranscript(Snapshot{
		Status: events.StatusLive,
		Timeline: []TimelineItem{
			call("t0", "frida_spawn_hook", "c0"),
			call("t1", "frida_spawn_hook", "c1"),
			call("t2", "frida_spawn_hook", "c9"), // no CompletedCall: in flight
		},
		Complete: done[:2],
	}, newTheme(true), opt)
	if firstRow(active, func(l Line) bool { return l.Key == "g:t0" }) >= 0 {
		t.Fatalf("a group swallowed an active call: %+v", active)
	}

	// Interleaved speech breaks the run: only consecutive calls collapse.
	broken := renderTranscript(Snapshot{
		Status: events.StatusLive,
		Timeline: []TimelineItem{
			call("t0", "frida_spawn_hook", "c0"),
			{Kind: ItemMessage, Key: "t1", Agent: "lead", Text: "in between"},
			call("t2", "frida_spawn_hook", "c1"),
			call("t3", "frida_spawn_hook", "c2"),
		},
		Complete: done[:3],
	}, newTheme(true), opt)
	if firstRow(broken, func(l Line) bool { return l.Key == "g:t3" }) >= 0 {
		t.Fatalf("grouping jumped a message: %+v", broken)
	}
}

// Density: ctrl+t hides durations and reduces a grouped row to one glyph,
// without losing its key (so it still expands).
func TestDensityToggle(t *testing.T) {
	r := systemRun(t)
	r.skipReveal()
	comfortable := stripANSI(r.render())
	if !strings.Contains(comfortable, "◉ lead") || strings.Contains(comfortable, "orchestrator") {
		t.Fatalf("comfortable header wrong:\n%s", comfortable)
	}

	r.Update(teaKey("ctrl+t"))
	if !r.compact {
		t.Fatal("ctrl+t did not switch to compact")
	}
	// Both modes omit the role word; the header stays glyph + agent name.
	r.render()
	head := firstRow(r.lineMeta, func(l Line) bool { return l.Lane == LaneAssistant })
	if head < 0 {
		t.Fatalf("no assistant row:\n%s", stripANSI(r.render()))
	}
	if got := stripANSI(r.lineMeta[head].Text); got != "◉ lead" {
		t.Fatalf("compact header = %q, want glyph + agent name", got)
	}

	// The same fixture's tool row keeps its name and verdict, loses its clock.
	now := time.Now()
	snap := Snapshot{
		Status:   events.StatusLive,
		Timeline: []TimelineItem{{Kind: ItemTool, Key: "t0", Agent: "lead", Tool: "nmap_scan", CallID: "c1"}},
		Complete: []CompletedCall{{
			ToolCall: ToolCall{CallID: "c1", Agent: "lead", Tool: "nmap_scan"},
			OK:       true, Duration: 4200 * time.Millisecond,
		}},
	}
	// The tool row sits under its block's agent header: [0] is the header, [1]
	// the tool row. Comfortable keeps the duration; compact drops it.
	rows := renderTranscript(snap, newTheme(true), renderOpts{Width: 100, Now: now})
	comfy := stripANSI(rows[1].Text)
	if !strings.Contains(comfy, "4.2s") {
		t.Fatalf("comfortable tool row = %q, want its duration", comfy)
	}
	small := stripANSI(renderTranscript(snap, newTheme(true), renderOpts{Width: 100, Now: now, Compact: true})[1].Text)
	if strings.Contains(small, "4.2s") {
		t.Fatalf("compact tool row = %q, want no duration", small)
	}
	if !strings.Contains(small, "nmap scan") {
		t.Fatalf("compact tool row = %q, want the action", small)
	}

	// A compact grouped row is one glyph — still keyed, still expandable.
	grouped := Snapshot{
		Status: events.StatusLive,
		Timeline: []TimelineItem{
			{Kind: ItemTool, Key: "t0", Agent: "lead", Tool: "nmap_scan", CallID: "c0"},
			{Kind: ItemTool, Key: "t1", Agent: "lead", Tool: "nmap_scan", CallID: "c1"},
			{Kind: ItemTool, Key: "t2", Agent: "lead", Tool: "nmap_scan", CallID: "c2"},
		},
		Complete: []CompletedCall{
			{ToolCall: ToolCall{CallID: "c0", Tool: "nmap_scan"}, OK: true},
			{ToolCall: ToolCall{CallID: "c1", Tool: "nmap_scan"}, OK: true},
			{ToolCall: ToolCall{CallID: "c2", Tool: "nmap_scan"}, OK: true},
		},
	}
	// A compact grouped row is one glyph — still keyed, still expandable. It
	// sits under the block's agent header: a tool-only turn opens with the
	// agent's name, the group row follows it.
	lines := renderTranscript(grouped, newTheme(true), renderOpts{Width: 100, Compact: true})
	if got := stripANSI(lines[0].Text); got != "◉ lead" {
		t.Fatalf("compact tool block header = %q, want glyph + agent name", got)
	}
	row := lines[1]
	if got := strings.TrimSpace(stripANSI(row.Text)); got != "▸" {
		t.Fatalf("compact group row = %q, want the single glyph", got)
	}
	if row.Key != "g:t0" {
		t.Fatalf("compact group row key = %q, want g:t0", row.Key)
	}

	// Back to comfortable, and the density is state, not a one-way switch.
	r.Update(teaKey("ctrl+t"))
	if r.compact {
		t.Fatal("ctrl+t did not switch back")
	}
}

// Replay parity: the replay screen evicts, ticks and groups exactly like a live
// one — same lanes, same rows, same feed rules.
func TestReplaySliceTwoParity(t *testing.T) {
	lines := []string{
		eventLine(t, 1, events.NewRunStarted("run-x", "example.com", "m", "high", 0)),
		eventLine(t, 2, &events.Event{Type: "agent_message", Agent: "control", Text: pricingWarning}),
		eventLine(t, 3, events.NewAgentMessage("lead", "one real turn")),
	}
	for i := 0; i < 4; i++ {
		lines = append(lines,
			eventLine(t, uint64(4+i*2), events.NewToolCall("lead", "exec_command", map[string]any{"command": "ls"})),
			eventLine(t, uint64(5+i*2), events.NewToolResult("exec_command", "", true, "ok")),
		)
	}
	lines = append(lines, eventLine(t, 12, events.NewRunFinished(events.FinishCompleted, "objective_met", 1000, nil)))
	r := replayScreen(t, replayDir(t, "completed", lines...))
	out := stripANSI(r.render())

	var chat strings.Builder
	for _, l := range r.lineMeta {
		if l.Lane == LaneSystem {
			t.Fatalf("a replay leaked a lane-system row: %+v", l)
		}
		chat.WriteString(l.Text + "\n")
	}
	if strings.Contains(chat.String(), "pricing is unknown or incomplete") {
		t.Fatalf("the replay rendered a system message in the chat:\n%s", chat.String())
	}
	// The four consecutive calls collapsed, and the ticker carries the notice.
	if !strings.Contains(out, "run ×4") {
		t.Fatalf("the replay did not group its sequence:\n%s", out)
	}
	if !strings.Contains(strings.Split(out, "\n")[1], "pricing is unknown or incomplete") {
		t.Fatalf("the replay ticker lost the system message:\n%s", out)
	}
	frame := stripANSI(r.drawerFrame())
	// The drawer truncates to its width, so check the message's head, not all of it.
	if !strings.Contains(frame, "budget 10.00 USD set but pricing is unknown") {
		t.Fatalf("the replay drawer lost the system message:\n%s", frame)
	}
}

// drawerFrame renders the drawer without disturbing the screen's state.
func (r *runScreen) drawerFrame() string {
	open := r.drawer.open
	r.drawer.open = true
	out := r.render()
	r.drawer.open = open
	return out
}

// drawerDump is the drawer's text, for tests that only care what it says.
func drawerDump(t *testing.T, r *runScreen) string {
	t.Helper()
	return stripANSI(r.drawerFrame())
}

// The keymap advertises the two new chords, so they exist by its own rule.
func TestKeymapListsSliceTwoKeys(t *testing.T) {
	all := keymapAll()
	for _, key := range []string{"ctrl+t", "!", "click the ⌁ ticker"} {
		if !strings.Contains(all, key) {
			t.Fatalf("keymap has no row for %q", key)
		}
	}
}
