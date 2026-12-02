package tui

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"parrier/internal/events"
)

// The block memo must be invisible: a memoized render equals a full render
// after every kind of change a live run goes through.
func TestBlockMemoMatchesFullRender(t *testing.T) {
	state := NewEventState()
	seq := uint64(0)
	apply := func(evs ...*events.Event) {
		for _, ev := range evs {
			seq++
			line, err := ev.MarshalLine("r", seq)
			if err != nil {
				t.Fatal(err)
			}
			state.Apply(line)
		}
	}
	call := func(i int) *events.Event {
		ev := events.NewToolCall("lead", "http_request", map[string]any{"url": fmt.Sprintf("https://t.example/%d", i)})
		ev.CallID = fmt.Sprintf("c-%d", i)
		return ev
	}
	apply(events.NewAgentStarted("lead", "lead", "m/x"))
	for i := 0; i < 6; i++ {
		apply(events.NewAgentMessage("lead", strings.Repeat("probing the endpoint ", 12)), call(i),
			events.NewToolResult("http_request", fmt.Sprintf("c-%d", i), i%2 == 0, "status 200"))
	}
	apply(events.NewAgentMessage("lead", "next probe"), call(99)) // live block

	th := newTheme(true)
	memo := &blockMemo{}
	opt := renderOpts{Width: 100, Expanded: map[string]bool{}, Now: time.Now(), Frame: 3}
	check := func(step string) {
		t.Helper()
		snap := state.Snapshot()
		full := renderTranscript(snap, th, opt)
		mo := opt
		mo.memo = memo
		got := renderTranscript(snap, th, mo)
		if len(got) != len(full) {
			t.Fatalf("%s: memo render has %d lines, full render %d", step, len(got), len(full))
		}
		for i := range full {
			if got[i] != full[i] {
				t.Fatalf("%s: line %d differs:\nmemo: %q\nfull: %q", step, i, got[i].Text, full[i].Text)
			}
		}
	}

	check("first render")
	check("second render (all memo hits)")
	opt.Frame, opt.Now = 4, opt.Now.Add(300*time.Millisecond)
	check("spinner advanced")
	apply(events.NewToolResult("http_request", "c-99", true, "status 500"))
	check("live call settled")
	apply(events.NewAgentMessage("lead", "a new turn"))
	check("new block appended")

	snap := state.Snapshot()
	for _, it := range snap.Timeline {
		if it.CallID == "c-1" {
			opt.Expanded[it.Key] = true
		}
	}
	check("fold opened on an old block")
	opt.Width = 72
	check("width changed")
	opt.Compact = true
	check("compact density")
}
