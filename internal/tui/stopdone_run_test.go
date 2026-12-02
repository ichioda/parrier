package tui

import (
	"strings"
	"testing"

	"parrier/internal/events"
)

func taskDoneEvent() *events.Event {
	return &events.Event{Type: "task_done", FindingID: "vuln-0003", Title: "SQL injection on /login",
		Severity: "high", Text: "the login form returns the admin row for ' OR 1=1"}
}

func TestTaskDoneNoticeAndSnapshot(t *testing.T) {
	state := NewEventState()
	for _, l := range script(t, "run-1",
		events.NewRunStarted("run-1", "t.example", "m", "high", 1),
		taskDoneEvent(),
	) {
		state.Apply(l)
	}
	snap := state.Snapshot()
	if !snap.TaskDone || snap.TaskDoneFinding != "vuln-0003" || snap.TaskDoneTitle != "SQL injection on /login" ||
		snap.TaskDoneReason != "the login form returns the admin row for ' OR 1=1" {
		t.Fatalf("snapshot = %+v", snap)
	}
	var note *TimelineItem
	for i, it := range snap.Timeline {
		if it.Kind == ItemNotice && strings.HasPrefix(it.Text, "done:") {
			note = &snap.Timeline[i]
		}
	}
	if note == nil || note.Text != "done: SQL injection on /login (vuln-0003, high) · ending run" || !note.OK {
		t.Fatalf("notice = %+v", note)
	}
	feed := systemFeed(snap, nil)
	if len(feed) == 0 || !feed[len(feed)-1].OK {
		t.Fatalf("task_done must reach the feed flagged OK: %#v", feed)
	}
}

func TestObjectiveMetStaysNeutral(t *testing.T) {
	state := NewEventState()
	for _, l := range script(t, "run-1", events.NewObjectiveMet("FLAG", "vuln-0003")) {
		state.Apply(l)
	}
	snap := state.Snapshot()
	if !snap.ObjectiveMet {
		t.Fatal("flag not set")
	}
	for _, it := range snap.Timeline {
		if it.Kind == ItemNotice && it.Text == "objective met by vuln-0003" && !it.OK {
			return
		}
	}
	t.Fatalf("no neutral notice: %#v", snap.Timeline)
}

func TestFinishedCardTaskDoneRows(t *testing.T) {
	snap := Snapshot{RunID: "r", Finished: true, FinishStatus: "completed", FinishReason: "task_done",
		TaskDone: true, TaskDoneFinding: "vuln-0003", TaskDoneTitle: "SQL injection on /login",
		TaskDoneReason: "the login form returns the admin row"}
	dump := plainText(renderFinishedCard(snap, newTheme(true), renderOpts{Width: 100}, "/tmp/run"))
	for _, want := range []string{"done      SQL injection on /login · vuln-0003", "why       the login form returns the admin row"} {
		if !strings.Contains(dump, want) {
			t.Fatalf("card missing %q:\n%s", want, dump)
		}
	}
	// Every row's value starts in the same column.
	col := -1
	for _, l := range strings.Split(dump, "\n") {
		if !strings.HasPrefix(l, "│ ") {
			continue
		}
		for _, label := range []string{"status", "reason", "cost", "done", "why", "artifacts"} {
			if strings.HasPrefix(l[len("│ "):], label+" ") {
				value := strings.TrimLeft(l[len("│ ")+len(label):], " ")
				at := len(l) - len(value)
				if col == -1 {
					col = at
				}
				if at != col {
					t.Errorf("row %q value starts at %d, want %d:\n%s", label, at, col, dump)
				}
			}
		}
	}
	// A long reason is cut to one line inside the card; narrow cards too.
	snap.TaskDoneReason = strings.Repeat("because ", 40)
	for _, w := range []int{100, 60, 40} {
		dump = plainText(renderFinishedCard(snap, newTheme(true), renderOpts{Width: w}, ""))
		if !strings.Contains(dump, "…") || strings.Count(dump, "because") > 20 {
			t.Fatalf("w=%d: reason not truncated:\n%s", w, dump)
		}
		for _, l := range strings.Split(dump, "\n") {
			if strings.HasPrefix(l, "│ why") && !strings.HasSuffix(strings.TrimRight(l, " │"), "…") {
				t.Fatalf("w=%d: why row wrapped or cut oddly: %q", w, l)
			}
		}
	}
	snap.TaskDone = false
	if dump := plainText(renderFinishedCard(snap, newTheme(true), renderOpts{Width: 100}, "")); strings.Contains(dump, "why") {
		t.Fatalf("no task_done must show no rows:\n%s", dump)
	}
}

func TestHeaderStopsWhenDoneBadge(t *testing.T) {
	hdr := func(o renderOpts) string {
		return stripANSI(strings.Join(renderHeader(Snapshot{Target: "t.example"}, newTheme(true), o), ""))
	}
	if out := hdr(renderOpts{Width: 140, StopWhenDone: true}); !strings.Contains(out, "stops when done") {
		t.Fatalf("missing badge:\n%s", out)
	}
	if out := hdr(renderOpts{Width: 140}); strings.Contains(out, "stops when done") {
		t.Fatalf("badge without the flag:\n%s", out)
	}
	// Narrow rows drop the whole badge, never cut it.
	for w := 30; w <= 140; w += 5 {
		out := hdr(renderOpts{Width: w, StopWhenDone: true})
		if strings.Contains(out, "stops") && !strings.Contains(out, "stops when done") {
			t.Errorf("w=%d: badge cut:\n%s", w, out)
		}
	}
}

func TestRunScreenArmedEcho(t *testing.T) {
	render := func(cfg func(*RunConfig)) (*runScreen, string) {
		r := runningFixture(t, 120, 30, liveEvents()...)
		cfg(&r.cfg)
		r.seedArmed()
		r.seedArmed() // a rebuilt screen must not duplicate it
		return r, stripANSI(r.render())
	}

	r, out := render(func(c *RunConfig) {
		c.Instruction = "check the login flow"
		c.StopWhenDone = true
	})
	if got := len(r.allEchoes()); got != 1 {
		t.Fatalf("echoes = %d, want 1", got)
	}
	if strings.Count(out, "task: check the login flow · stops when done") != 1 {
		t.Errorf("echo wrong:\n%s", out)
	}
	if strings.Index(out, "task: ") > strings.Index(out, "Recon starts") {
		t.Errorf("armed echo must sit above the first agent message:\n%s", out)
	}
	o := r.opts(r.snapshot(), r.snapshot().StartedAt)
	o.Width = 200
	if !strings.Contains(stripANSI(strings.Join(renderHeader(r.snapshot(), r.th, o), "")), "stops when done") {
		t.Error("run header lacks the badge")
	}

	_, out = render(func(c *RunConfig) { c.Instruction = "x" })
	if !strings.Contains(out, "task: x") || strings.Contains(out, "stops when done") {
		t.Errorf("off: echo or badge wrong:\n%s", out)
	}
	_, out = render(func(c *RunConfig) {})
	if !strings.Contains(out, "task: full scan") {
		t.Errorf("empty task echo wrong:\n%s", out)
	}

	// A replay (no supervisor, never seeded) shows nothing it cannot know.
	rep := runningFixture(t, 120, 30, liveEvents()...)
	if len(rep.allEchoes()) != 0 || strings.Contains(stripANSI(rep.render()), "task:") {
		t.Errorf("an unseeded screen must not echo a task")
	}
}

// /objective is gone from the run screen: it is just an unknown command.
func TestRunScreenHasNoObjectiveCommand(t *testing.T) {
	for _, c := range runCommands {
		if c.name == "objective" {
			t.Fatal("runCommands still lists objective")
		}
	}
}
