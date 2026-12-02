package tui

import (
	"os"
	"strings"
	"testing"
	"time"

	"parrier/internal/events"
)

// Regression (the flicker bug): sortAgents' old comparator returned
// "equivalent" for any two non-lead kinds, so the stable sort inherited the
// random order of the state map — mixed-kind agents (workers, a reviewer, the
// control system agent) swapped places on every snapshot.
func TestRailOrderStableMixedKinds(t *testing.T) {
	r := runningFixture(t, 120, 34,
		events.NewAgentStarted("lead", "", ""),
		events.NewAgentStarted("control", "control", "m"),
		events.NewAgentStarted("worker-1", "recon", "m", "lead"),
		events.NewAgentStarted("reviewer", "reviewer", "m", "lead"),
		events.NewAgentStarted("worker-2", "exploit", "m", "lead"),
		events.NewAgentStarted("worker-3", "validate", "m", "lead"),
	)
	r.poll(true)

	snapOrder := func() string {
		var names []string
		for _, a := range r.snapshot().Agents {
			names = append(names, a.Name)
		}
		return strings.Join(names, ",")
	}
	first := snapOrder()
	for i := 0; i < 30; i++ {
		if got := snapOrder(); got != first {
			t.Fatalf("snapshot %d reordered:\n%s\n%s", i, first, got)
		}
	}
	// The rendered rail rows must hold still too.
	railRow := func() string {
		var names []string
		for _, l := range railLines(r.snapshot(), r.th, r.opts(r.snapshot(), time.Now())) {
			if l.agent >= 0 {
				names = append(names, r.snapshot().Agents[l.agent].Name)
			}
		}
		return strings.Join(names, ",")
	}
	rail := railRow()
	for i := 0; i < 30; i++ {
		r.frame++
		if got := railRow(); got != rail {
			t.Fatalf("render %d rail reordered:\n%s\n%s", i, rail, got)
		}
	}
}

// A real recorded run (mixed kinds, 600+ events) must render a stable rail
// frame after frame: only the spinner cell may change.
func TestRailStableOnRecordedRun(t *testing.T) {
	dir := "../.." + "/parrier_runs/recorded-demo"
	if _, err := os.Stat(dir); err != nil {
		t.Skip("recorded run not present")
	}
	r := newReplayScreen(dir, newTheme(true), 120, 34)
	rail := func() string {
		var rows []string
		for _, row := range strings.Split(stripANSI(r.render()), "\n") {
			if len(row) > 80 {
				rows = append(rows, strings.TrimRight(row[78:], " "))
			}
		}
		return strings.Join(rows, "|")
	}
	prev := rail()
	for frame := 0; frame < 20; frame++ {
		r.frame++
		if got := rail(); got != prev {
			t.Fatalf("frame %d rail changed:\n%s\n%s", frame, prev, got)
		}
	}
}
