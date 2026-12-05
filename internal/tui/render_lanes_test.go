package tui

import (
	"regexp"
	"strings"
	"testing"

	"charm.land/bubbles/v2/viewport"
	"github.com/charmbracelet/x/ansi"

	"parrier/internal/events"
)

// The line model: every rendered row carries its lane, agent, turn and tool, so
// the viewport can present a row without parsing the string back into meaning.
func TestLaneModelFromEvents(t *testing.T) {
	st := NewEventState()
	applyEvents(t, st, 1,
		events.NewRunStarted("run-x", "example.com", "m", "high", 0),
		events.NewAgentStarted("lead", "lead", "m"),
		events.NewAgentStarted("recon", "recon", "m"),
		events.NewAgentMessage("lead", "turn one, line one"),
		events.NewAgentMessage("lead", "turn two"),
		events.NewToolCall("lead", "frida_spawn_hook", map[string]any{"package": "com.x"}),
		events.NewToolResult("frida_spawn_hook", "", true, "hooked"),
		events.NewToolResult("read_file", "", true, "an orphan result"),
		events.NewFinding(events.FindingRecorded{ID: "v1", Title: "IDOR", Severity: "high", AgentName: "recon"}),
		&events.Event{Type: "agent_message", Agent: "control", Text: "operator pause requested"},
	)
	snap := st.Snapshot()
	lines := renderTranscript(snap, newTheme(true), renderOpts{Width: 100, Echoes: []Echo{{Seq: 3, Text: "go on"}}})

	lanes := map[Lane]int{}
	turns := map[string][]Line{}
	var tools []Line
	for _, l := range lines {
		if l.Text != "" {
			lanes[l.Lane]++
		}
		if l.Lane == LaneAssistant || l.Lane == LaneOperator {
			if l.Turn == "" {
				t.Fatalf("chat row without a turn id: %+v", l)
			}
			turns[l.Turn] = append(turns[l.Turn], l)
		}
		if l.Lane == LaneTool {
			tools = append(tools, l)
		}
	}

	// One turn per message plus the operator echo: the rows of a message share
	// the header's turn id, and two turns never share one.
	if len(turns) != 3 {
		t.Fatalf("turns = %d, want 3 (two lead messages + the echo): %+v", len(turns), turns)
	}
	for id, rows := range turns {
		for _, r := range rows {
			if r.Lane != rows[0].Lane || r.Agent != rows[0].Agent {
				t.Fatalf("turn %q mixes lane/agent: %+v", id, rows)
			}
		}
	}

	// One assistant lane for the messages, the tools, the 2-line finding card
	// and the operator echo — and no system lane at all: the control notice is
	// machinery and is evicted from the chat into the ticker/drawer feed.
	if lanes[LaneAssistant] == 0 || lanes[LaneTool] < 1 || lanes[LaneFinding] != 2 ||
		lanes[LaneOperator] == 0 {
		t.Fatalf("lanes = %v, want assistant/tool/finding/operator rows", lanes)
	}
	if lanes[LaneSystem] != 0 {
		t.Fatalf("system rows reached the chat: %v", lanes)
	}
	if feed := systemFeed(snap, nil); len(feed) != 1 || feed[0].Text != "operator pause requested" {
		t.Fatalf("feed = %+v, want the control notice and nothing else", feed)
	}
	// The lead's chat renders the lead's own tools only; an orphan result
	// (no call, no agent) is machinery noise and stays out of the conversation.
	if len(tools) != 1 {
		t.Fatalf("tool rows = %d, want the lead's call only", len(tools))
	}
	if tools[0].Tool != "frida_spawn_hook" || tools[0].Agent != "lead" || tools[0].Kind != KindLead {
		t.Fatalf("tool row = %+v, want the frida call from lead", tools[0])
	}

	// The finding keeps the agent that raised it, in that agent's family color.
	for _, l := range lines {
		if l.Lane == LaneFinding && (l.Agent != "recon" || l.Kind != KindWorker) {
			t.Fatalf("finding row = %+v, want recon's worker row", l)
		}
	}
}

// firstRow is the index of the first row matching a predicate.
func firstRow(meta []Line, match func(Line) bool) int {
	for i, l := range meta {
		if match(l) {
			return i
		}
	}
	return -1
}

// The ▎ rail: bold on a turn's first row, dim on its continuations and on soft
// wraps, absent everywhere machinery lives.
func TestGutterRail(t *testing.T) {
	snap := Snapshot{
		Status: events.StatusLive,
		Timeline: []TimelineItem{
			{Kind: ItemMessage, Key: "t0", Agent: "lead", Text: "one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen"},
			{Kind: ItemTool, Key: "t1", Agent: "lead", Tool: "exec_command", CallID: "c1"},
			{Kind: ItemFinding, Key: "t2", Agent: "lead", Text: "IDOR", Severity: "high"},
			{Kind: ItemNotice, Key: "t3", Text: "run stopped"},
			{Kind: ItemMessage, Key: "t4", Agent: "recon", Text: "recon speaks"},
		},
	}
	th := newTheme(true)
	// Narrow enough that the long message really soft wraps.
	meta := renderTranscript(snap, th, renderOpts{Width: 40, Echoes: []Echo{{Seq: 0, Text: "steer this"}}})
	gutter := transcriptGutter(th, meta)

	leadBold := th.styleLead.Bold(true).Render(railGlyph) + " "
	leadDim := th.styleLead.Faint(true).Render(railGlyph) + " "

	head := firstRow(meta, func(l Line) bool { return l.Lane == LaneAssistant && l.Agent == "lead" })
	if head < 0 {
		t.Fatal("no lead turn")
	}
	if meta[head+1].Turn != meta[head].Turn {
		t.Fatalf("row %d does not continue the lead turn: %+v", head+1, meta[head+1])
	}

	// The turn's first row is bold in the agent's color...
	if got := gutter(viewport.GutterContext{Index: head}); got != leadBold {
		t.Fatalf("turn-first rail = %q, want the bold lead rail", got)
	}
	// ...its continuation rows are the same color, dimmed...
	if got := gutter(viewport.GutterContext{Index: head + 1}); got != leadDim {
		t.Fatalf("turn continuation rail = %q, want the dim lead rail", got)
	}
	// ...and a soft-wrapped continuation is dim even on the header row, which is
	// what the viewport reports for a line it had to split itself.
	if got := gutter(viewport.GutterContext{Index: head, Soft: true}); got != leadDim {
		t.Fatalf("soft-continuation rail = %q, want the dim lead rail", got)
	}
	// A worker turn never renders in the lead's conversation: no row, no rail.
	if recon := firstRow(meta, func(l Line) bool { return l.Agent == "recon" }); recon >= 0 {
		t.Fatalf("worker row leaked into the lead chat at %d", recon)
	}

	// The operator echo wears the accent rail, bold on its header.
	echo := firstRow(meta, func(l Line) bool { return l.Lane == LaneOperator })
	if echo < 0 {
		t.Fatal("no operator echo")
	}
	if got := gutter(viewport.GutterContext{Index: echo}); got != th.styleLead.Bold(true).Render(railGlyph)+" " {
		t.Fatalf("operator rail = %q, want the accent rail", got)
	}

	// Machinery: two blank cells, no rail.
	for _, lane := range []Lane{LaneTool, LaneFinding} {
		i := firstRow(meta, func(l Line) bool { return l.Lane == lane })
		if i < 0 {
			t.Fatalf("no %s row", lane)
		}
		if got := gutter(viewport.GutterContext{Index: i}); got != gutterBlank {
			t.Fatalf("%s row gutter = %q, want two blank cells", lane, got)
		}
	}

	// One fixed width on every row: the viewport measures the gutter once and
	// wraps against that, so a drifting width would shred every line.
	for i := -1; i <= len(meta); i++ {
		for _, soft := range []bool{false, true} {
			if got := ansi.StringWidth(gutter(viewport.GutterContext{Index: i, Soft: soft})); got != gutterCells {
				t.Fatalf("gutter at %d (soft=%v) is %d cells, want %d", i, soft, got, gutterCells)
			}
		}
	}
}

// A machinery lane draws no rail even when its agent is an assistant: tool and
// finding rows belong to the machinery, not to the thread.
func TestGutterIgnoresMachinery(t *testing.T) {
	th := newTheme(true)
	meta := []Line{
		{Lane: LaneAssistant, Agent: "lead", Kind: KindLead, Turn: "t0"},
		{Lane: LaneTool, Agent: "lead", Kind: KindLead},
		{Lane: LaneActivity},
	}
	g := transcriptGutter(th, meta)
	for i := 1; i < len(meta); i++ {
		if got := g(viewport.GutterContext{Index: i}); got != gutterBlank {
			t.Fatalf("row %d got a rail: %q", i, got)
		}
	}
	// Out of range (the viewport pads) is still two blank cells.
	if got := g(viewport.GutterContext{Index: 7}); got != gutterBlank {
		t.Fatalf("past-the-end gutter = %q", got)
	}
}

// sgrSeq matches one SGR sequence and captures its parameters.
var sgrSeq = regexp.MustCompile("\x1b\\[([0-9;]*)m")

// backgroundSGR reports the SGR sequences in s that fill a cell or reverse the
// video. Section 7 of the spec: color lives in foreground, borders and glyphs.
func backgroundSGR(s string) []string {
	var hits []string
	for _, m := range sgrSeq.FindAllStringSubmatch(s, -1) {
		parts := strings.Split(m[1], ";")
		// Walk with an index: a truecolor/256 payload (38;2;R;G;B, 38;5;N …)
		// must never be scanned as codes — the blue channel 107 of a
		// foreground #7C6BC4 is not a bright background.
		for i := 0; i < len(parts); i++ {
			p := parts[i]
			if p == "38" || p == "48" {
				if i+1 < len(parts) && parts[i+1] == "2" {
					if p == "48" {
						hits = append(hits, m[0])
					}
					i += 4 // ;2;R;G;B consumed
				} else if i+1 < len(parts) && parts[i+1] == "5" {
					if p == "48" {
						hits = append(hits, m[0])
					}
					i += 2 // ;5;N consumed
				} else if p == "48" {
					hits = append(hits, m[0])
				}
				continue
			}
			switch {
			case p == "", p == "0":
			case p == "7", p == "49":
				hits = append(hits, m[0])
			case len(p) == 2 && p[0] == '4' && p[1] != '9':
				hits = append(hits, m[0])
			case len(p) == 3 && p[0] == '1' && p[1] == '0' && p[2] >= '0' && p[2] <= '7':
				hits = append(hits, m[0])
			}
		}
	}
	return hits
}

func hasCellBackgroundSGR(s string) bool {
	for _, m := range sgrSeq.FindAllStringSubmatch(s, -1) {
		parts := strings.Split(m[1], ";")
		for i := 0; i < len(parts); i++ {
			p := parts[i]
			if p == "38" || p == "48" {
				if p == "48" {
					return true
				}
				if i+1 < len(parts) && parts[i+1] == "2" {
					i += 4
				} else if i+1 < len(parts) && parts[i+1] == "5" {
					i += 2
				}
				continue
			}
			if p == "49" || (len(p) == 2 && p[0] == '4' && p[1] != '9') ||
				(len(p) == 3 && p[0] == '1' && p[1] == '0' && p[2] >= '0' && p[2] <= '7') {
				return true
			}
		}
	}
	return false
}

// Foreground-only is a law, not a preference: no rendered frame may fill a cell
// or reverse video. The one exemption is the terminal caret, which bubbletea
// draws as a reverse cell inside the prompt box — the OS cursor, not our fill.
func TestForegroundOnly(t *testing.T) {
	if got := backgroundSGR("\x1b[41mred\x1b[0m\x1b[7mrev\x1b[m\x1b[48;2;1;2;3mx"); len(got) != 3 {
		t.Fatalf("the scanner is blind: %v", got)
	}

	// caretOnly splits a frame into "fills outside a prompt caret" (never allowed)
	// and "caret cells inside one" (the terminal caret).
	caretOnly := func(name, dump string, promptRect *hitRect) (violations, carets []string) {
		for y, line := range strings.Split(dump, "\n") {
			hits := backgroundSGR(line)
			if len(hits) == 0 {
				continue
			}
			// A logo raster row (nothing but bitmap glyph runes, ANSI, and
			// spaces) is the documented exemption from the foreground-only law.
			logoRow := stripANSI(strings.TrimRight(line, " "))
			logoRow = strings.ReplaceAll(logoRow, " ", "")
			bitmap := len(logoRow) > 0
			for _, r := range logoRow {
				if r != '▀' && r != '█' && r != '▌' && r != '▐' && (r < 0x1FB00 || r > 0x1FB3B) {
					bitmap = false
					break
				}
			}
			if bitmap {
				continue
			}
			if promptRect != nil {
				if y < promptRect.y || y >= promptRect.y+promptRect.h {
					violations = append(violations, name+": "+line)
					continue
				}
				// Borderless composer must emit ONLY the OS caret (SGR 7),
				// never a background color fill (40-49, 100-107, 48).
				for _, h := range hits {
					if hasCellBackgroundSGR(h) {
						violations = append(violations, name+" (non-caret bg): "+line)
					}
				}
				carets = append(carets, hits...)
				continue
			}
			if !strings.Contains(line, "│") && !strings.Contains(line, "╭") && !strings.Contains(line, "╰") {
				violations = append(violations, name+": "+line)
				continue
			}
			carets = append(carets, hits...)
		}
		return violations, carets
	}

	type frameCheck struct {
		dump   string
		prompt *hitRect
	}
	frames := map[string]frameCheck{}
	frames["welcome"] = frameCheck{dump: newModel(t.TempDir()).View().Content}

	r := runningFixture(t, 120, 34,
		events.NewRunStarted("run-x", "example.com", "m", "high", 0),
		events.NewAgentStarted("lead", "lead", "m"),
		events.NewAgentMessage("lead", "Recon starts with the login endpoint."),
		events.NewToolCall("lead", "frida_spawn_hook", map[string]any{"package": "com.x", "script": "a\nb"}),
		events.NewToolResult("frida_spawn_hook", "", true, "hooked at okhttp3.CertificatePinner"),
		events.NewFinding(events.FindingRecorded{ID: "v1", Title: "pinning bypassed", Severity: "critical", AgentName: "lead"}),
	)
	r.render()
	runningDump := r.render()
	pr1, ok := r.hits.find(hitPrompt)
	if !ok {
		t.Fatal("running frame missing hitPrompt")
	}
	frames["running"] = frameCheck{dump: runningDump, prompt: &pr1}
	for i, k := range r.lineKeys {
		if k != "" {
			r.focusLine = i
			r.toggleExpand()
			r.expanded[k+":raw"] = true
			break
		}
	}
	// The finding flash is the one row that repaints wholesale.
	r.flashKey = r.lastItemKey
	expDump := r.render()
	pr2, ok := r.hits.find(hitPrompt)
	if !ok {
		t.Fatal("running-expanded frame missing hitPrompt")
	}
	frames["running-expanded"] = frameCheck{dump: expDump, prompt: &pr2}

	keyed := runningFixture(t, 120, 30, liveEvents()...)
	keyed.Update(teaKey("?"))
	frames["keymap"] = frameCheck{dump: keyed.render()}

	// The two slice-2 panels are dim foreground + borders, never a fill.
	drawn := runningFixture(t, 120, 30, liveEvents()...)
	drawn.Update(teaKey("!"))
	frames["drawer"] = frameCheck{dump: drawn.render()}
	compact := runningFixture(t, 120, 30, liveEvents()...)
	compact.Update(teaKey("ctrl+t"))
	compDump := compact.render()
	pr3, ok := compact.hits.find(hitPrompt)
	if !ok {
		t.Fatal("compact frame missing hitPrompt")
	}
	frames["compact"] = frameCheck{dump: compDump, prompt: &pr3}

	var carets int
	for name, fc := range frames {
		violations, found := caretOnly(name, fc.dump, fc.prompt)
		if len(violations) > 0 {
			t.Fatalf("%s fills a cell:\n%s", name, strings.Join(violations, "\n"))
		}
		carets += len(found)
	}
	// The exemption is real, not a silent "nothing was scanned": the prompt box
	// caret is the one reverse cell in these frames.
	if carets == 0 {
		t.Fatal("no caret found: the prompt box stopped drawing one")
	}
}
