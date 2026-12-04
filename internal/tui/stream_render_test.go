package tui

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"parrier/internal/events"
)

// feed applies evs after whatever st has already seen, numbering them on from
// its last sequence so a later batch is not dropped as a duplicate.
func feed(t *testing.T, st *EventState, evs ...*events.Event) {
	t.Helper()
	base := st.Snapshot().Seq
	for i, ev := range evs {
		line, err := ev.MarshalLine("r", base+uint64(i)+1)
		if err != nil {
			t.Fatalf("marshal %s: %v", ev.Type, err)
		}
		st.Apply(line)
	}
}

// revealAfter runs the event lines through a run screen's tracker and reports
// which message (if any) it started typing out.
func revealAfter(t *testing.T, evs ...*events.Event) string {
	t.Helper()
	r := newRunScreen(RunConfig{RunsDir: t.TempDir(), RunName: "run-x"}, nil, newTheme(true))
	r.setSize(120, 30)
	r.state = NewEventState()
	feed(t, r.state, evs...)
	r.track(r.snapshot(), time.Now())
	return r.revealKey
}

// Deltas accumulate into the agent's live tail; the thought sits above the
// answer, and neither is a timeline item yet.
func TestStreamedDeltasRenderAsLiveTail(t *testing.T) {
	st := NewEventState()
	feed(t, st,
		events.NewAgentStarted("lead", "lead", "m/x"),
		events.NewAgentThoughtDelta("lead", "Weighing the login flow first."),
		events.NewAgentMessageDelta("lead", "The login endpoint "),
		events.NewAgentMessageDelta("lead", "is reachable."),
	)
	snap := st.Snapshot()
	if len(snap.Timeline) != 0 {
		t.Fatalf("deltas leaked into the timeline: %+v", snap.Timeline)
	}
	if got := snap.Partials["lead"]; got.Message != "The login endpoint is reachable." || got.Thought != "Weighing the login flow first." {
		t.Fatalf("partial = %+v", got)
	}

	dump, lines := renderStr(t, snap, renderOpts{})
	ti, mi := strings.Index(dump, "Weighing the login flow first."), strings.Index(dump, "The login endpoint is reachable.")
	if ti < 0 || mi < 0 || ti > mi {
		t.Fatalf("want the thought above the answer, got thought@%d answer@%d:\n%s", ti, mi, dump)
	}
	// The thought row is styled as a final thought is: subtle border guide + dim-italic.
	th := newTheme(true)
	want := th.border.Render("┊ ") + th.dimItalic.Render("Weighing the login flow first.")
	found := false
	for _, l := range lines {
		if l.Text == want {
			found = true
		}
	}
	if !found {
		t.Fatalf("thought tail does not match ItemThought styling:\n%s", dump)
	}
}

// The partial answer renders exactly as the final message would: same rows,
// same styling. The complete message then replaces it, so the text appears once.
func TestFinalMessageReplacesPartial(t *testing.T) {
	const answer = "The login endpoint is reachable."
	st := NewEventState()
	feed(t, st,
		events.NewAgentStarted("lead", "lead", "m/x"),
		events.NewAgentMessageDelta("lead", "The login endpoint "),
		events.NewAgentMessageDelta("lead", "is reachable."),
	)
	partialDump, partialLines := renderStr(t, st.Snapshot(), renderOpts{})

	feed(t, st, events.NewAgentMessage("lead", answer))
	snap := st.Snapshot()
	if _, ok := snap.Partials["lead"]; ok {
		t.Fatalf("complete message left a partial behind: %+v", snap.Partials)
	}
	dump, lines := renderStr(t, snap, renderOpts{})
	if n := strings.Count(dump, answer); n != 1 {
		t.Fatalf("answer appears %d times, want 1:\n%s", n, dump)
	}
	if len(lines) != len(partialLines) {
		t.Fatalf("final has %d rows, partial %d:\n%s\n---\n%s", len(lines), len(partialLines), partialDump, dump)
	}
	for i := range lines {
		if lines[i].Text != partialLines[i].Text {
			t.Fatalf("row %d: partial %q, final %q", i, partialLines[i].Text, lines[i].Text)
		}
	}
	if it := snap.Timeline[len(snap.Timeline)-1]; !it.Streamed || it.Text != answer {
		t.Fatalf("final item = %+v, want Streamed", it)
	}
}

// A streamed message is never re-typed; a message that never streamed still is.
func TestStreamedMessageIsNotRetyped(t *testing.T) {
	const answer = "The login endpoint is reachable."
	streamed := revealAfter(t,
		events.NewAgentStarted("lead", "lead", "m/x"),
		events.NewAgentMessageDelta("lead", answer),
		events.NewAgentMessage("lead", answer),
	)
	if streamed != "" {
		t.Fatalf("streamed message started a reveal at %q", streamed)
	}
	plain := revealAfter(t,
		events.NewAgentStarted("lead", "lead", "m/x"),
		events.NewAgentMessage("lead", answer),
	)
	if plain == "" {
		t.Fatal("a message that never streamed lost its reveal")
	}
}

// A stream reset discards the partial answer and thought. A tool call ends the
// partial answer but keeps the reasoning.
func TestStreamResetAndToolCallClearPartials(t *testing.T) {
	st := NewEventState()
	feed(t, st,
		events.NewAgentStarted("lead", "lead", "m/x"),
		events.NewAgentThoughtDelta("lead", "reasoning one"),
		events.NewAgentMessageDelta("lead", "answer one"),
		events.NewAgentStreamReset("lead"),
	)
	snap := st.Snapshot()
	if len(snap.Partials) != 0 {
		t.Fatalf("reset left partials: %+v", snap.Partials)
	}
	if dump, _ := renderStr(t, snap, renderOpts{}); strings.Contains(dump, "answer one") || strings.Contains(dump, "reasoning one") {
		t.Fatalf("reset partial still on screen:\n%s", dump)
	}

	feed(t, st,
		events.NewAgentThoughtDelta("lead", "reasoning two"),
		events.NewAgentMessageDelta("lead", "answer two"),
		events.NewToolCall("lead", "http_request", map[string]any{"url": "https://t.example"}),
	)
	snap = st.Snapshot()
	if got := snap.Partials["lead"]; got.Message != "" || got.Thought != "reasoning two" {
		t.Fatalf("tool call partial = %+v, want thought kept and answer cleared", got)
	}
	if dump, _ := renderStr(t, snap, renderOpts{}); strings.Contains(dump, "answer two") || !strings.Contains(dump, "reasoning two") {
		t.Fatalf("tool call did not end the partial answer:\n%s", dump)
	}
}

// Each view shows only the partials its complete messages would show: the lead
// view never carries a worker's stream, and a worker chat shows only its own.
func TestPartialFollowsViewFiltering(t *testing.T) {
	st := NewEventState()
	feed(t, st,
		events.NewAgentStarted("lead", "lead", "m/x"),
		events.NewAgentStarted("recon", "recon", "m/x", "lead"),
		events.NewAgentMessageDelta("recon", "recon found a parameter"),
		events.NewAgentMessageDelta("lead", "lead is planning"),
	)
	snap := st.Snapshot()

	lead, _ := renderStr(t, snap, renderOpts{})
	if strings.Contains(lead, "recon found a parameter") {
		t.Fatalf("lead view shows a worker's partial:\n%s", lead)
	}
	if !strings.Contains(lead, "lead is planning") {
		t.Fatalf("lead view lost its own partial:\n%s", lead)
	}

	worker, _ := renderStr(t, snap, renderOpts{ViewAgent: "recon"})
	if !strings.Contains(worker, "recon found a parameter") {
		t.Fatalf("worker chat missing its partial:\n%s", worker)
	}
	if strings.Contains(worker, "lead is planning") {
		t.Fatalf("worker chat shows the lead's partial:\n%s", worker)
	}
}

// Memo correctness with a partial growing across renders: the memoized render
// equals the full render at every step, and no memo entry carries partial text.
func TestBlockMemoMatchesFullRenderWithStreamingPartial(t *testing.T) {
	const marker = "PARTIAL-MARK"
	evs := []*events.Event{events.NewAgentStarted("lead", "lead", "m/x")}
	for i := 0; i < 3; i++ {
		ev := events.NewToolCall("lead", "http_request", map[string]any{"url": fmt.Sprintf("https://t.example/%d", i)})
		ev.CallID = fmt.Sprintf("c-%d", i)
		evs = append(evs, events.NewAgentMessage("lead", strings.Repeat("settled answer text ", 8)), ev,
			events.NewToolResult("http_request", ev.CallID, true, "status 200"))
	}
	st := NewEventState()
	feed(t, st, evs...)

	th := newTheme(true)
	memo := &blockMemo{}
	opt := renderOpts{Width: 100, Expanded: map[string]bool{}, Now: time.Now(), Frame: 3}
	check := func(step string) {
		t.Helper()
		snap := st.Snapshot()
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
		for sig, bl := range memo.lines {
			for _, l := range bl {
				if strings.Contains(l.Text, marker) {
					t.Fatalf("%s: memo entry %q carries the live partial", step, sig)
				}
			}
		}
	}

	check("settled run")
	// Deltas arrive one coalesced chunk at a time: the live block grows.
	feed(t, st, events.NewAgentThoughtDelta("lead", "weighing "+marker))
	check("thought started")
	for i := 0; i < 6; i++ {
		feed(t, st, events.NewAgentMessageDelta("lead", fmt.Sprintf("%s piece %d ", marker, i)))
		check(fmt.Sprintf("partial grew to chunk %d", i))
	}
	opt.Frame, opt.Now = 4, opt.Now.Add(300*time.Millisecond)
	check("spinner advanced with a partial")
	feed(t, st, events.NewAgentMessage("lead", "final answer"))
	check("final replaces partial")
	if !strings.Contains(plainText(renderTranscript(st.Snapshot(), th, renderOpts{Width: 100})), "final answer") {
		t.Fatal("final message missing from the transcript")
	}
}

// A run that has finished, or a replay of one whose log stops mid-stream, shows
// no partials.
func TestFinishedRunShowsNoPartials(t *testing.T) {
	const partial = "still streaming when the run ended"
	st := NewEventState()
	feed(t, st,
		events.NewAgentStarted("lead", "lead", "m/x"),
		events.NewAgentMessageDelta("lead", partial),
		events.NewRunFinished(events.FinishCompleted, "", 1000, nil),
	)
	// Control: while the run is live the partial is on screen.
	live := NewEventState()
	feed(t, live, events.NewAgentStarted("lead", "lead", "m/x"), events.NewAgentMessageDelta("lead", partial))
	if dump, _ := renderStr(t, live.Snapshot(), renderOpts{}); !strings.Contains(dump, partial) {
		t.Fatalf("control: a live partial is not on screen:\n%s", dump)
	}
	snap := st.Snapshot()
	if len(snap.Partials) != 0 {
		t.Fatalf("finished run kept partials: %+v", snap.Partials)
	}
	if dump, _ := renderStr(t, snap, renderOpts{}); strings.Contains(dump, partial) {
		t.Fatalf("finished run shows a partial:\n%s", dump)
	}
}

func TestReplayEndingMidStreamShowsNoPartials(t *testing.T) {
	const partial = "cut off mid stream"
	dir := replayDir(t, "completed",
		eventLine(t, 1, events.NewAgentStarted("lead", "lead", "m/x")),
		eventLine(t, 2, events.NewAgentMessageDelta("lead", partial)),
	)
	r := replayScreen(t, dir)
	if _, ok := r.snapshot().Partials["lead"]; !ok {
		t.Fatal("the log's partial never reached the replay state; the test proves nothing")
	}
	if out := stripANSI(r.render()); strings.Contains(out, partial) {
		t.Fatalf("replay of a finished run shows a partial:\n%s", out)
	}
}

// Deltas must invalidate the transcript cache, and an idle frame after them
// must still hit it.
func TestTranscriptCacheMissesOnDelta(t *testing.T) {
	r := newRunScreen(RunConfig{RunsDir: t.TempDir(), RunName: "run-x"}, nil, newTheme(true))
	r.setSize(120, 30)
	r.state = NewEventState()
	lines := script(t, "r",
		events.NewAgentStarted("lead", "lead", "m/x"),
		events.NewAgentMessageDelta("lead", "first chunk"),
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
	frame(now)
	r.state.Apply(lines[1])
	if !frame(now.Add(time.Second)) {
		t.Fatal("a streamed delta did not invalidate the transcript cache")
	}
	if frame(now.Add(2 * time.Second)) {
		t.Fatal("idle frame after a delta rebuilt the transcript")
	}
}
