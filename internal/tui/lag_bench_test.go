package tui

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"parrier/internal/events"
)

// longLiveRun builds a run screen fed `steps` realistic agent steps: a tool
// call, its result, a reasoning chunk and an agent message, with one tool call
// left in flight so the screen animates the way a live scan does.
func longLiveRun(b *testing.B, steps int) *runScreen {
	b.Helper()
	r := newRunScreen(RunConfig{RunsDir: b.TempDir(), RunName: "run-x"}, nil, newTheme(true))
	r.setSize(160, 50)
	r.state = NewEventState()
	seq := uint64(0)
	apply := func(ev *events.Event) {
		seq++
		line, err := ev.MarshalLine("r", seq)
		if err != nil {
			b.Fatal(err)
		}
		r.state.Apply(line)
	}
	apply(events.NewAgentStarted("lead", "lead", "m/x"))
	summary := strings.Repeat("HTTP/1.1 200 OK body bytes ", 15)
	thought := strings.Repeat("reasoning about the next probe and its evidence ", 30)
	msg := strings.Repeat("the endpoint reflects input; next I test encoding ", 15)
	for i := 0; i < steps; i++ {
		call := events.NewToolCall("lead", "http_request", map[string]any{"url": fmt.Sprintf("https://t.example/p/%d", i), "method": "GET"})
		call.CallID = fmt.Sprintf("c-%d", i)
		apply(call)
		apply(events.NewToolResult("http_request", call.CallID, true, summary))
		apply(events.NewAgentThought("lead", thought))
		apply(events.NewAgentMessage("lead", msg))
	}
	inflight := events.NewToolCall("lead", "http_request", map[string]any{"url": "https://t.example/live"})
	inflight.CallID = "c-live"
	apply(inflight)
	return r
}

// BenchmarkLiveFrame is one animation frame of a live run, as onTick + View
// produce it: snapshot, track, then a full render.
func BenchmarkLiveFrame(b *testing.B) {
	for _, steps := range []int{250, 1000, 4000} {
		b.Run(fmt.Sprintf("steps=%d", steps), func(b *testing.B) {
			r := longLiveRun(b, steps)
			at := time.Now()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				at = at.Add(50 * time.Millisecond)
				r.frame++
				snap := r.snapshot()
				r.track(snap, at)
				_ = r.render()
			}
		})
	}
}

// BenchmarkLiveFrameCacheHit is a live frame whose transcript did not change
// (same animation step): everything else on screen must stay cheap.
func BenchmarkLiveFrameCacheHit(b *testing.B) {
	for _, steps := range []int{250, 1000, 4000} {
		b.Run(fmt.Sprintf("steps=%d", steps), func(b *testing.B) {
			r := longLiveRun(b, steps)
			at := time.Now()
			_ = r.render()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				snap := r.snapshot()
				r.track(snap, at)
				_ = r.render()
			}
		})
	}
}

// BenchmarkLiveSnapshot isolates the per-frame snapshot copy.
func BenchmarkLiveSnapshot(b *testing.B) {
	for _, steps := range []int{250, 1000, 4000} {
		b.Run(fmt.Sprintf("steps=%d", steps), func(b *testing.B) {
			r := longLiveRun(b, steps)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_ = r.snapshot()
			}
		})
	}
}
