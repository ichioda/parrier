package tui

import (
	"strconv"
	"testing"
	"time"

	"parrier/internal/events"
)

// The transcript cache must hit on idle frames (no state change, nothing
// animating) and miss as soon as the state it renders changes.
func TestTranscriptCacheHitsIdleFramesAndMissesOnChange(t *testing.T) {
	r := newRunScreen(RunConfig{RunsDir: t.TempDir(), RunName: "run-x"}, nil, newTheme(true))
	r.setSize(120, 30)
	r.state = NewEventState()

	lines := script(t, "r",
		events.NewAgentStarted("lead", "lead", "m/x"),
		events.NewFinding(events.FindingRecorded{ID: "f-1", Title: "open redirect", Severity: "low"}),
		events.NewFinding(events.FindingRecorded{ID: "f-2", Title: "weak cookie", Severity: "low"}),
	)
	frame := func(at time.Time) bool {
		snap := r.snapshot()
		opt := r.opts(snap, at)
		opt.ViewAgent = r.agentFilter
		_, fresh := r.renderTranscriptCached(snap, opt, at)
		return fresh
	}

	r.state.Apply(lines[0])
	now := time.Now()
	if !frame(now) {
		t.Fatal("first frame must build the transcript")
	}
	if frame(now.Add(time.Second)) {
		t.Fatal("idle frame rebuilt the transcript: the cache did not hit")
	}

	r.state.Apply(lines[1])
	if !frame(now.Add(2 * time.Second)) {
		t.Fatal("a new finding did not invalidate the transcript cache")
	}
	if frame(now.Add(3 * time.Second)) {
		t.Fatal("idle frame after the change rebuilt the transcript")
	}
}

// BenchmarkIdleFrameLongRun measures one idle frame on a long run. Before the
// cache every frame rebuilt all of it; now an idle frame is a key comparison.
func BenchmarkIdleFrameLongRun(b *testing.B) {
	r := newRunScreen(RunConfig{RunsDir: b.TempDir(), RunName: "run-x"}, nil, newTheme(true))
	r.setSize(120, 40)
	r.state = NewEventState()
	evs := []*events.Event{events.NewAgentStarted("lead", "lead", "m/x")}
	for i := 0; i < 2000; i++ {
		evs = append(evs, events.NewFinding(events.FindingRecorded{
			ID: "f-" + strconv.Itoa(i), Title: "finding number " + strconv.Itoa(i), Severity: "low",
		}))
	}
	for i, ev := range evs {
		line, err := ev.MarshalLine("r", uint64(i+1))
		if err != nil {
			b.Fatal(err)
		}
		r.state.Apply(line)
	}
	now := time.Now()
	snap := r.snapshot()
	opt := r.opts(snap, now)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r.renderTranscriptCached(snap, opt, now)
	}
}

// BenchmarkRebuildLongRun is the same frame with the cache forced cold: the
// per-frame cost the cache removes.
func BenchmarkRebuildLongRun(b *testing.B) {
	r := newRunScreen(RunConfig{RunsDir: b.TempDir(), RunName: "run-x"}, nil, newTheme(true))
	r.setSize(120, 40)
	r.state = NewEventState()
	evs := []*events.Event{events.NewAgentStarted("lead", "lead", "m/x")}
	for i := 0; i < 2000; i++ {
		evs = append(evs, events.NewFinding(events.FindingRecorded{
			ID: "f-" + strconv.Itoa(i), Title: "finding number " + strconv.Itoa(i), Severity: "low",
		}))
	}
	for i, ev := range evs {
		line, err := ev.MarshalLine("r", uint64(i+1))
		if err != nil {
			b.Fatal(err)
		}
		r.state.Apply(line)
	}
	now := time.Now()
	snap := r.snapshot()
	opt := r.opts(snap, now)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r.tcache.ok = false
		r.renderTranscriptCached(snap, opt, now)
	}
}
