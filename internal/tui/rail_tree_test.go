package tui

import (
	"strconv"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"parrier/internal/events"
)

// treeEvents builds a two-level rail tree through the real event contract:
// lead → recon → recon-2, and lead → exploit. The parent field on
// agent_started is what the tree walk reads.
func treeEvents() []*events.Event {
	return []*events.Event{
		events.NewRunStarted("run-x", "example.com", "m", "high", 0),
		events.NewAgentStarted("lead", "lead", "m"),
		events.NewAgentStarted("recon", "recon", "m", "lead"),
		events.NewAgentStarted("recon-2", "recon", "m", "recon"),
		events.NewAgentStarted("exploit", "exploit", "m", "lead"),
	}
}

func railDump(snap Snapshot, collapsed map[string]bool) string {
	lines := railLines(snap, newTheme(true), renderOpts{RailCollapsed: collapsed})
	var b strings.Builder
	for _, l := range lines {
		b.WriteString(ansi.Strip(l.text))
		b.WriteString("\n")
	}
	return b.String()
}

func railIndex(snap Snapshot, name string) int {
	for i, a := range snap.Agents {
		if a.Name == name {
			return i
		}
	}
	return -1
}

// The rail tree: parent linkage survives the event contract, rows render
// depth-first with birth-ordered siblings, collapse hides exactly the
// subtree, and the disclosure/`x` interactions work on the live screen.
func TestRailTreeCollapseAndDisclosure(t *testing.T) {
	snap := snapshotFrom(t, treeEvents()...)

	// Parent emitted end-to-end through events.
	if got := snap.Agents[railIndex(snap, "recon")].ParentID; got != "lead" {
		t.Fatalf("recon parent = %q, want lead", got)
	}
	if got := snap.Agents[railIndex(snap, "recon-2")].ParentID; got != "recon" {
		t.Fatalf("recon-2 parent = %q, want recon", got)
	}
	if got := snap.Agents[railIndex(snap, "lead")].ParentID; got != "" {
		t.Fatalf("lead parent = %q, want empty", got)
	}

	// Depth-first order with birth-ordered siblings, guides and disclosures.
	expanded := railDump(snap, nil)
	pos := -1
	for _, name := range []string{"lead", "recon", "recon-2", "exploit"} {
		next := strings.Index(expanded, name)
		if next < 0 {
			t.Fatalf("expanded rail missing %q:\n%s", name, expanded)
		}
		if next < pos {
			t.Fatalf("%q rendered out of tree order:\n%s", name, expanded)
		}
		pos = next
	}
	if !strings.Contains(expanded, "▼") {
		t.Fatalf("no expanded disclosure rendered:\n%s", expanded)
	}

	// Collapsing a parent hides its descendants only, and flips its marker.
	foldRecon := railDump(snap, map[string]bool{"recon": true})
	if strings.Contains(foldRecon, "recon-2") {
		t.Fatalf("collapsed parent still shows its child:\n%s", foldRecon)
	}
	for _, keep := range []string{"lead", "recon", "exploit"} {
		if !strings.Contains(foldRecon, keep) {
			t.Fatalf("collapse hid more than the subtree (%q gone):\n%s", keep, foldRecon)
		}
	}
	if !strings.Contains(foldRecon, "▶") {
		t.Fatalf("no collapsed disclosure rendered:\n%s", foldRecon)
	}

	// Collapsing the root hides every descendant.
	foldLead := railDump(snap, map[string]bool{"lead": true})
	if strings.Contains(foldLead, "recon") || strings.Contains(foldLead, "exploit") {
		t.Fatalf("collapsed root still shows descendants:\n%s", foldLead)
	}

	// The live screen: space on the selected row folds, hidden rows lose
	// their rects, the disclosure click unfolds without switching chat, the
	// row click still opens the chat, and `x` confirms a per-agent stop.
	r := runningFixture(t, 120, 30, treeEvents()...)
	r.skipReveal()
	r.render()
	live := r.snapshot()
	reconIdx := railIndex(live, "recon")
	recon2Idx := railIndex(live, "recon-2")

	rect, ok := r.hits.find(hitRailDisc + strconv.Itoa(reconIdx))
	if !ok || rect.w != 2 {
		t.Fatalf("recon disclosure rect = %+v ok=%v, want a 2-cell rect", rect, ok)
	}
	if _, leaked := r.hits.find(hitRailDisc + strconv.Itoa(recon2Idx)); leaked {
		t.Fatal("leaf row carries a disclosure rect")
	}

	r.railSel = reconIdx
	r.focus = paneTranscript
	r.Update(tea.KeyPressMsg{Code: ' '}) // space: teaKey has no spelling for it
	if !r.collapsedAgents["recon"] {
		t.Fatal("space did not fold the selected row")
	}
	r.render()
	if _, still := r.hits.find(hitRailRow + strconv.Itoa(recon2Idx)); still {
		t.Fatal("hidden descendant kept its row rect")
	}
	if out := railDump(r.snapshot(), r.collapsedAgents); strings.Contains(out, "recon-2") {
		t.Fatalf("hidden descendant still drawn in the rail:\n%s", out)
	}

	// Clicking the disclosure unfolds in place: no chat switch.
	r.Update(clickAt(rect.x, rect.y))
	if r.collapsedAgents["recon"] {
		t.Fatal("disclosure click did not unfold")
	}
	if r.agentFilter != "" {
		t.Fatalf("disclosure click switched chat to %q", r.agentFilter)
	}

	// Clicking the row itself still opens that agent's chat.
	row, ok := r.hits.find(hitRailRow + strconv.Itoa(reconIdx))
	if !ok {
		t.Fatal("recon row rect missing")
	}
	r.Update(clickAt(row.x+8, row.y))
	if r.agentFilter != "recon" {
		t.Fatalf("row click did not open recon's chat: %q", r.agentFilter)
	}

	// `x` on a selected live agent asks first; y dispatches the pause verb
	// (the zero Supervisor answers with the typed not-running error, which is
	// the proof the verb was sent through r.sup.PauseAgent).
	r.sup = &Supervisor{} // a supervisorless screen must never arm the verb
	r.railSel = reconIdx
	r.Update(teaKey("esc")) // leave the chat filter, keep the selection
	r.Update(teaKey("x"))
	if r.armed == nil || r.armed.kind != "pause" || r.armed.target != "recon" {
		t.Fatalf("x did not arm the pause: %+v", r.armed)
	}
	if hint := r.hint(); hint != "pause recon · enter confirms" {
		t.Fatalf("stop hint = %q", hint)
	}
	r.Update(teaKey("enter"))
	if r.armed != nil {
		t.Fatal("enter did not clear the armed pause")
	}
	if n := r.notices[len(r.notices)-1].Text; !strings.Contains(n, "not running") {
		t.Fatalf("y did not dispatch the per-agent pause verb: %q", n)
	}
}

// The per-agent finding count: maintained on finding_recorded apply and
// rendered as a dim (n) suffix on exactly the agents with findings.
func TestRailShowsPerAgentFindingCount(t *testing.T) {
	snap := snapshotFrom(t,
		events.NewRunStarted("run-x", "example.com", "m", "high", 0),
		events.NewAgentStarted("lead", "lead", "m"),
		events.NewAgentStarted("recon", "recon", "m", "lead"),
		events.NewAgentStarted("exploit", "exploit", "m", "lead"),
		events.NewFinding(events.FindingRecorded{ID: "v1", Title: "IDOR", Severity: "high", AgentName: "recon"}),
		events.NewFinding(events.FindingRecorded{ID: "v2", Title: "Reflected XSS", Severity: "low", AgentName: "recon"}),
		events.NewFinding(events.FindingRecorded{ID: "v3", Title: "Weak cipher", Severity: "info", AgentName: "lead"}),
	)

	if got := snap.Agents[railIndex(snap, "recon")].Findings; got != 2 {
		t.Fatalf("recon findings = %d, want 2", got)
	}
	if got := snap.Agents[railIndex(snap, "exploit")].Findings; got != 0 {
		t.Fatalf("exploit findings = %d, want 0", got)
	}

	out := railDump(snap, nil)
	for _, want := range []string{"recon 2 findings", "lead 1 finding"} {
		if !strings.Contains(out, want) {
			t.Fatalf("rail missing count %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "· m") {
		t.Fatalf("rail repeated run-default model name:\n%s", out)
	}
	if strings.Contains(out, "exploit (") {
		t.Fatalf("zero-finding agent shows a count:\n%s", out)
	}
}
