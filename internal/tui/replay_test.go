package tui

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"parrier/internal/events"
)

// replayDir writes a run directory holding run.json + events.ndjson and returns
// its path. Lines arrive pre-marshaled so a test can also hand in garbage or
// leave a sequence gap on purpose.
func replayDir(t *testing.T, status string, lines ...string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "run-x")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	manifest := `{"status":"` + status + `","llm_usage":{"cost":0.42}}`
	if err := os.WriteFile(filepath.Join(dir, "run.json"), []byte(manifest), 0o644); err != nil {
		t.Fatalf("write run.json: %v", err)
	}
	if len(lines) > 0 {
		if err := os.WriteFile(filepath.Join(dir, eventsFileName), []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
			t.Fatalf("write events: %v", err)
		}
	}
	return dir
}

func eventLine(t *testing.T, seq uint64, ev *events.Event) string {
	t.Helper()
	line, err := ev.MarshalLine("run-x", seq)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(line)
}

// replayScreen opens the read-only screen on dir at a size that fits the rail.
func replayScreen(t *testing.T, dir string) *runScreen {
	t.Helper()
	r := newReplayScreen(dir, newTheme(true), 120, 32)
	r.opener = func(string) error { return nil }
	return r
}

// finishedEvents is a complete, handcrafted 10-event run: start, status, agent,
// speech, tool call+result, budget (cost+cap+turns), finding, agent end, finish.
func finishedEvents(t *testing.T) []string {
	t.Helper()
	cost := true
	return []string{
		eventLine(t, 1, events.NewRunStarted("run-x", "https://shop.example", "deepseek/deepseek-chat", "high", 0)),
		eventLine(t, 2, events.NewStatus(events.StatusLive)),
		eventLine(t, 3, events.NewAgentStarted("lead", "lead", "deepseek/deepseek-chat")),
		eventLine(t, 4, events.NewAgentMessage("lead", "Recon starts with the login endpoint.")),
		eventLine(t, 5, events.NewToolCall("lead", "exec_command", map[string]any{"command": "curl -s https://shop.example/login"})),
		eventLine(t, 6, events.NewToolResult("exec_command", "", true, "HTTP/1.1 200 OK — 812 bytes")),
		eventLine(t, 7, events.NewBudget(0.42, 10, 1200, 900, &cost)),
		eventLine(t, 8, events.NewFinding(events.FindingRecorded{
			ID: "F-1", Title: "IDOR on /api/orders", AgentName: "lead", Severity: "critical",
			Description: "Order ids are not authorized against the session.",
		})),
		eventLine(t, 9, events.NewAgentFinished("lead", "completed")),
		eventLine(t, 10, events.NewRunFinished(events.FinishCompleted, "objective_met", 92_000,
			&events.Totals{SpentUSD: 0.42, CostComplete: &cost})),
	}
}

// Enter on a past run opens the same transcript a live run renders, built from
// the log on disk: speech, tool row, finding card, and the FINISHED card.
func TestReplayBuildsTranscriptFromDisk(t *testing.T) {
	r := replayScreen(t, replayDir(t, "completed", finishedEvents(t)...))
	out := stripANSI(r.render())

	for _, want := range []string{
		"◉ lead",
		"Recon starts with the login endpoint.",
		"▸ run", // exec_command, as an action
		// The collapsed row is action + duration + verdict; the summary and
		// the args live in the fold (TestReplayExpandToolRow).
		"IDOR on /api/orders",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("transcript missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "HTTP/1.1 200 OK") {
		t.Fatalf("the collapsed tool row still inlines its result:\n%s", out)
	}
	if !r.snapshot().Finished {
		t.Fatal("replay did not reach run_finished")
	}
	if r.liveTail {
		t.Fatal("a finished run must not live-tail")
	}
}

// durationCell matches a rendered duration cell (4.2s, 300ms, 1m02s).
var durationCell = regexp.MustCompile(`(?: | · )\d+(?:\.\d+)?(?:ms|s|m\d+s)`)

// A replay is not a second renderer: the same log feeds the same line model,
// so lanes, turns, tool identities and the rail come out identical. Only the
// header tag (and the finished card's wording) may differ.
func TestReplayLaneParity(t *testing.T) {
	dir := replayDir(t, "completed", finishedEvents(t)...)
	replay := replayScreen(t, dir)
	replay.render()

	// The same log through a live screen: a file the tailer reads, no child.
	var evs []*events.Event
	for _, line := range finishedEvents(t) {
		var env events.Envelope
		if err := json.Unmarshal([]byte(line), &env); err != nil || env.Event == nil {
			t.Fatalf("bad fixture line %q: %v", line, err)
		}
		evs = append(evs, env.Event)
	}
	live := runningFixture(t, 120, 32, evs...)
	live.skipReveal()
	live.render()      // let track() consume the "new item" state
	live.flashKey = "" // the arrival flash is an animation, not a rendering rule
	live.render()

	if len(replay.lineMeta) != len(live.lineMeta) {
		t.Fatalf("replay renders %d rows, live %d", len(replay.lineMeta), len(live.lineMeta))
	}
	for i := range replay.lineMeta {
		a, b := replay.lineMeta[i], live.lineMeta[i]
		// The FINISHED card is the boundary: its key hints differ on purpose
		// (a replay can attach nowhere) and it has its own parity test.
		if strings.Contains(a.Text, "╭") || strings.Contains(b.Text, "╭") {
			break
		}
		if a.Lane != b.Lane || a.Agent != b.Agent || a.Kind != b.Kind || a.Turn != b.Turn || a.Tool != b.Tool || a.Key != b.Key {
			t.Fatalf("row %d differs:%s replay %+v%s live   %+v", i, "\n", a, "\n", b)
		}
		// Same tier: the same text once the duration cell is taken out, which is
		// the only field a wall clock owns. The artifacts row names each screen's
		// own directory, so that one path is normalized.
		aText := strings.ReplaceAll(ansi.Strip(a.Text), replay.runDir, "<dir>")
		bText := strings.ReplaceAll(ansi.Strip(b.Text), live.runDir, "<dir>")
		if durationCell.ReplaceAllString(aText, "") != durationCell.ReplaceAllString(bText, "") {
			t.Fatalf("row %d text differs: replay %q live %q", i, a.Text, b.Text)
		}
	}

	// And the rail is really drawn on a replay, not just modelled.
	out := stripANSI(replay.render())
	if !strings.Contains(out, railGlyph+" ◉ lead · orchestrator") {
		t.Fatalf("the replay has no rail:%s%s", "\n", out)
	}
	// The pill and the prompt box stay out of a replay; the caret stays with the
	// terminal, not with us.
	if strings.Contains(out, "steer the run") {
		t.Fatalf("a replay drew a prompt box:%s%s", "\n", out)
	}
}

// The header carries the run's final status, cost, and turns, plus the replay
// tag that keeps it from reading as a live run.
func TestReplayHeaderTagged(t *testing.T) {
	r := replayScreen(t, replayDir(t, "completed", finishedEvents(t)...))
	header := strings.Split(stripANSI(r.render()), "\n")[0]
	for _, want := range []string{"completed", replayTag, "$0.42", "/ $10.00", "tok"} {
		if !strings.Contains(header, want) {
			t.Fatalf("header %q missing %q", header, want)
		}
	}
}

// The FINISHED card is the same one a live run gets: status, reason, cost,
// turns, findings, artifacts — with replay wording instead of the attach hint.
func TestReplayFinishedCardFields(t *testing.T) {
	// The card wraps long paths; macOS temp dirs are long. Keep the run path short.
	t.Setenv("TMPDIR", "/tmp")
	dir := replayDir(t, "completed", finishedEvents(t)...)
	// The artifacts line is the verbatim run path (~80 cells); the wider rail
	// leaves 78 transcript columns at 120, which would ellipsize it — the
	// assertion is about card content, so give the card room.
	r := newReplayScreen(dir, newTheme(true), 140, 32)
	r.opener = func(string) error { return nil }
	out := stripANSI(r.render())

	for _, want := range []string{
		"status    completed",
		"reason    objective_met",
		"cost      $0.42",
		"turns     0",
		"1 critical",
		dir,
		"[n] home · [v] artifacts · [q] quit",
		"read-only replay",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("finished card missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "parrier --attach") {
		t.Fatalf("a replay must not advertise attach:\n%s", out)
	}
}

// A log with a hole surfaces the gap EventState already flags, and the replay
// continues with what parsed.
func TestReplayGapLine(t *testing.T) {
	r := replayScreen(t, replayDir(t, "stopped",
		eventLine(t, 1, events.NewRunStarted("run-x", "example.com", "m", "high", 0)),
		eventLine(t, 2, events.NewAgentMessage("lead", "before the hole")),
		eventLine(t, 5, events.NewAgentMessage("lead", "after the hole")),
	))
	out := stripANSI(r.render())
	if strings.Contains(out, "events missing") {
		t.Fatalf("the gap line became a chat line:\n%s", out)
	}
	if !strings.Contains(drawerDump(t, r), "2 events missing after seq 3") {
		t.Fatalf("no gap row in the system drawer:\n%s", drawerDump(t, r))
	}
	if !strings.Contains(out, "after the hole") {
		t.Fatalf("the replay stopped at the gap:\n%s", out)
	}
	if snap := r.snapshot(); snap.GapAt != 3 || snap.GapEvents != 2 {
		t.Fatalf("gap = at %d events %d, want 3/2", snap.GapAt, snap.GapEvents)
	}
}

// A run that never reached run_finished: the replay says so instead of
// pretending the log ended on purpose, and a call left open reads as unsettled
// rather than spinning forever.
func TestReplayWithoutRunFinished(t *testing.T) {
	r := replayScreen(t, replayDir(t, "failed",
		eventLine(t, 1, events.NewRunStarted("run-x", "example.com", "m", "high", 0)),
		eventLine(t, 2, events.NewAgentMessage("lead", "half a story")),
		eventLine(t, 3, events.NewToolCall("lead", "nmap_scan", map[string]any{"target": "example.com"})),
	))
	if r.liveTail {
		t.Fatal("a failed run must not live-tail")
	}
	out := stripANSI(r.render())
	if !strings.Contains(out, "never reached run_finished") {
		t.Fatalf("no honest end-of-log note:\n%s", out)
	}
	if !strings.Contains(out, "end of log") {
		t.Fatalf("header claims a status the log does not have:\n%s", out)
	}
	if !strings.Contains(out, "nmap scan") || !strings.Contains(out, "no result") {
		t.Fatalf("the orphan call is not honest:\n%s", out)
	}
	if strings.Contains(out, "running") || strings.Contains(out, "is thinking") {
		t.Fatalf("a settled replay claims live activity:\n%s", out)
	}
}

// A missing event log is an inline error on the replay screen, not a crash and
// not a silent empty transcript.
func TestReplayMissingEventsFile(t *testing.T) {
	r := replayScreen(t, replayDir(t, "completed"))
	out := stripANSI(r.render())
	if !strings.Contains(out, "cannot read events.ndjson") {
		t.Fatalf("no inline error:\n%s", out)
	}
	// The whole message lives in the feed; both panels clip to their width.
	if n := len(r.sysFeed); n == 0 || !strings.Contains(r.sysFeed[n-1].Text, "nothing to replay") {
		t.Fatalf("feed = %+v, want the full replay error", r.sysFeed)
	}
	if !strings.Contains(out, "empty log") {
		t.Fatalf("an empty replay claims a status it does not have:\n%s", out)
	}
	if cmd := replayScreen(t, replayDir(t, "completed")).Init(); cmd != nil {
		t.Fatal("a log-less replay scheduled work")
	}
}

// Corrupt lines are counted, not fatal: everything that parses still replays.
func TestReplayCorruptLinesPartial(t *testing.T) {
	r := replayScreen(t, replayDir(t, "stopped",
		eventLine(t, 1, events.NewRunStarted("run-x", "example.com", "m", "high", 0)),
		`{"schema_version":2, "run_id":"run-x", "seq":2, "event": {`, // truncated write
		eventLine(t, 3, events.NewAgentMessage("lead", "survived the bad line")),
	))
	out := stripANSI(r.render())
	if strings.Contains(out, "unreadable lines") {
		t.Fatalf("the corrupt-line count became a chat line:\n%s", out)
	}
	if !strings.Contains(drawerDump(t, r), "1 unreadable line") {
		t.Fatalf("corrupt line not reported in the drawer:\n%s", drawerDump(t, r))
	}
	if !strings.Contains(out, "survived the bad line") {
		t.Fatalf("the rest of the log did not replay:\n%s", out)
	}
}

// Read-only means read-only: no prompt box is drawn and no control key reaches a
// verb. The exits and the artifact opener still work.
func TestReplayKeysInertAndExits(t *testing.T) {
	dir := replayDir(t, "completed", finishedEvents(t)...)
	r := replayScreen(t, dir)
	r.render()

	if strings.Contains(stripANSI(r.render()), "steer the run") {
		t.Fatal("a replay drew a prompt box")
	}
	if _, ok := r.hits.find(hitPrompt); ok {
		t.Fatal("a replay recorded a prompt click target")
	}

	for _, k := range []string{"ctrl+p", "ctrl+s", "tab"} {
		r.Update(teaKey(k))
	}
	for _, ch := range []rune{'x', 'y', 's'} {
		r.Update(typedKey(ch))
	}
	r.Update(tea.PasteMsg{Content: "C:\\tmp\\app.apk"}) // no inbox in a replay
	r.Update(teaKey("ctrl+s"))
	r.Update(typedKey('y')) // no seize to confirm, so nothing may fire
	for _, n := range r.notices {
		if strings.Contains(n.Text, "pause") || strings.Contains(n.Text, "stop") || strings.Contains(n.Text, "instruction") {
			t.Fatalf("control key reached a verb: %v", n)
		}
	}
	if r.confirmSeize || r.stopRequested || r.quitScreen {
		t.Fatalf("replay mutated: confirm=%v stop=%v quit=%v", r.confirmSeize, r.stopRequested, r.quitScreen)
	}
	if got := r.ta.Value(); got != "" {
		t.Fatalf("prompt box took %q", got)
	}
	if len(r.chips) != 0 {
		t.Fatalf("paste landed as attachments: %#v", r.chips)
	}
	if r.focus != paneTranscript {
		t.Fatalf("focus = %d, want the transcript", r.focus)
	}

	opened := ""
	r.opener = func(d string) error {
		opened = d
		return nil
	}
	r.Update(teaKey("v"))
	if opened != dir {
		t.Fatalf("v opened %q, want %q", opened, dir)
	}

	for _, k := range []string{"esc", "n"} {
		s := replayScreen(t, dir)
		s.Update(teaKey(k))
		if !s.quitScreen {
			t.Fatalf("%s did not return to the welcome screen", k)
		}
	}
	if cmd := replayScreen(t, dir).Update(teaKey("q")); cmd == nil || cmd() != tea.Quit() {
		t.Fatal("q did not quit the app")
	}
}

// A settled replay animates nothing: Init schedules no frame, so the transcript
// never re-rolls its typewriter.
func TestReplaySettledSchedulesNoTick(t *testing.T) {
	r := replayScreen(t, replayDir(t, "completed", finishedEvents(t)...))
	if cmd := r.Init(); cmd != nil {
		t.Fatal("settled replay scheduled a command")
	}
	r.Update(tickMsg{at: time.Now()})
	if r.revealKey != "" || r.flashKey != "" {
		t.Fatalf("settled replay animates: reveal=%q flash=%q", r.revealKey, r.flashKey)
	}
}

// Tool rows still expand, by key and by click, on the same hit table a live run
// builds; the wheel still scrolls the transcript.
func TestReplayExpandToolRow(t *testing.T) {
	r := replayScreen(t, replayDir(t, "completed", finishedEvents(t)...))
	r.render()

	idx := -1
	for i, k := range r.lineKeys {
		if k != "" {
			idx = i
			break
		}
	}
	if idx < 0 {
		t.Fatal("no expandable line in the replay")
	}
	key := r.lineKeys[idx]
	r.focusLine = idx
	r.Update(teaKey("enter"))
	if !r.expanded[key] {
		t.Fatal("enter did not expand the tool row")
	}
	out := stripANSI(r.render())
	if !strings.Contains(out, "── output ──") || !strings.Contains(out, "command → $ curl -s") {
		t.Fatalf("expanded args missing:\n%s", out)
	}
	if !strings.Contains(out, "HTTP/1.1 200 OK") {
		t.Fatalf("the result panel is missing:\n%s", out)
	}

	// The nested raw fold is the second tier: the full JSON, one click deeper.
	rawIdx := -1
	for i, k := range r.lineKeys {
		if k == key+":raw" {
			rawIdx = i
			break
		}
	}
	if rawIdx < 0 {
		t.Fatal("no raw fold line in the expanded block")
	}
	r.focusLine = rawIdx
	r.Update(teaKey("enter"))
	if !r.expanded[key+":raw"] {
		t.Fatal("enter on the raw line did not open the fold")
	}
	if raw := stripANSI(r.render()); !strings.Contains(raw, `"command":`) || !strings.Contains(raw, "raw ⌃") {
		t.Fatalf("raw fold did not render the full JSON:\n%s", raw)
	}

	// Same row, by click: home pins the top so the line index is the frame row.
	clicked := replayScreen(t, replayDir(t, "completed", finishedEvents(t)...))
	clicked.Update(tea.KeyPressMsg{Code: tea.KeyHome})
	clicked.render()
	cIdx := -1
	for i, k := range clicked.lineKeys {
		if k != "" {
			cIdx = i
			break
		}
	}
	rect, ok := clicked.hits.find(hitTxLine + strconv.Itoa(cIdx))
	if !ok {
		t.Fatalf("no click band for transcript line %d", cIdx)
	}
	clicked.Update(clickAt(rect.x+1, rect.y))
	if !clicked.expanded[clicked.lineKeys[cIdx]] {
		t.Fatal("click did not expand the tool row")
	}
}

// The wheel scrolls a transcript that actually overflows, and nothing re-arms a
// follow pill: a replay has no tail to return to.
func TestReplayWheelScrollsLongTranscript(t *testing.T) {
	lines := []string{eventLine(t, 1, events.NewRunStarted("run-x", "example.com", "m", "high", 0))}
	for i := uint64(2); i <= 60; i++ {
		lines = append(lines, eventLine(t, i, events.NewAgentMessage("lead", "finding a way in, step by step")))
	}
	r := replayScreen(t, replayDir(t, "stopped", lines...))
	r.Update(tea.KeyPressMsg{Code: tea.KeyHome})
	r.render()
	before := r.vp.YOffset()
	r.Update(wheelAt(2, 4, false))
	if r.vp.YOffset() <= before {
		t.Fatalf("wheel left the offset at %d", r.vp.YOffset())
	}
	if r.unread != 0 {
		t.Fatalf("unread = %d, a replay has no new events", r.unread)
	}
	if strings.Contains(stripANSI(r.render()), "new events") {
		t.Fatal("a replay drew the follow pill")
	}
}

// The live-tail half: run.json says running and the log has no run_finished, so
// the screen keeps tailing — labelled, and still without control.
func TestReplayLiveTailFollowsNewEvents(t *testing.T) {
	dir := replayDir(t, "running",
		eventLine(t, 1, events.NewRunStarted("run-x", "example.com", "m", "high", 0)),
		eventLine(t, 2, events.NewAgentMessage("lead", "first line")),
	)
	r := replayScreen(t, dir)
	if !r.liveTail {
		t.Fatal("a running run did not live-tail")
	}
	if cmd := r.Init(); cmd == nil {
		t.Fatal("live tail scheduled no frames")
	}
	header := strings.Split(stripANSI(r.render()), "\n")[0]
	if !strings.Contains(header, replayLiveTag) {
		t.Fatalf("header %q lacks the live-tail label", header)
	}
	if !strings.Contains(stripANSI(r.render()), "following events.ndjson") {
		t.Fatal("live tail footer does not say it follows the log")
	}

	line, err := events.NewAgentMessage("lead", "second line").MarshalLine("run-x", 3)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	f, err := os.OpenFile(filepath.Join(dir, eventsFileName), os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		t.Fatalf("append: %v", err)
	}
	f.Close()

	r.lastPoll = time.Time{}
	out := stripANSI(r.render())
	if !strings.Contains(out, "second line") {
		t.Fatalf("live tail missed the appended event:\n%s", out)
	}
	if r.quitScreen {
		t.Fatal("tailing changed the screen state")
	}

	// A run_finished ends the tail: no further frame is armed.
	fin, _ := events.NewRunFinished(events.FinishCompleted, "objective_met", 1000, nil).MarshalLine("run-x", 4)
	f, _ = os.OpenFile(filepath.Join(dir, eventsFileName), os.O_APPEND|os.O_WRONLY, 0o644)
	_, _ = f.Write(append(fin, '\n'))
	f.Close()
	r.lastPoll = time.Time{}
	if cmd := r.onTick(tickMsg{at: time.Now()}); cmd != nil {
		t.Fatal("the tail kept running past run_finished")
	}
}

// The replay transcript scrolls with the same grammar as a live one: pgup/pgdn
// page it, end returns to the last line. A replay never grows a follow pill.
func TestReplayTranscriptScrollKeys(t *testing.T) {
	body := strings.Repeat("authorization was checked against the session on every role ", 4)
	lines := []string{
		eventLine(t, 1, events.NewRunStarted("run-x", "https://shop.example", "deepseek/deepseek-chat", "high", 0)),
		eventLine(t, 2, events.NewAgentStarted("lead", "lead", "deepseek/deepseek-chat")),
	}
	for i := 0; i < 25; i++ {
		lines = append(lines, eventLine(t, uint64(3+i), events.NewAgentMessage("lead", body)))
	}
	lines = append(lines, eventLine(t, 99, events.NewRunFinished(events.FinishCompleted, "objective_met", 1000, nil)))

	r := replayScreen(t, replayDir(t, "completed", lines...))
	r.render()
	if got := len(r.lineKeys); got < 100 {
		t.Fatalf("replay renders %d transcript lines, want at least 100", got)
	}
	page := r.vp.Height()
	bottom := r.vp.YOffset()
	if bottom < 2*page {
		t.Fatalf("replay has %d rows of scrollback, want at least two pages of %d", bottom, page)
	}

	r.Update(teaKey("pgup"))
	r.Update(teaKey("pgup"))
	if got := r.vp.YOffset(); got != bottom-2*page {
		t.Fatalf("two pgup: offset %d, want %d", got, bottom-2*page)
	}
	if r.follow {
		t.Fatal("pgup kept following the tail in a replay")
	}
	r.render()
	if out := stripANSI(r.render()); strings.Contains(out, "new events") {
		t.Fatalf("a replay grew a follow pill:\n%s", out)
	}

	r.Update(teaKey("home"))
	if got := r.vp.YOffset(); got != 0 {
		t.Fatalf("home: offset %d, want the top", got)
	}
	r.Update(teaKey("end"))
	if !r.vp.AtBottom() || !r.follow {
		t.Fatalf("end left offset=%d atBottom=%v follow=%v, want the tail",
			r.vp.YOffset(), r.vp.AtBottom(), r.follow)
	}
}

// The replay footer is two keys plus the tag that says what this screen is: the
// rest of the key map lives in `?`, and n/q/v stay live there.
func TestReplayFooterStrings(t *testing.T) {
	r := replayScreen(t, replayDir(t, "completed", finishedEvents(t)...))
	out := stripANSI(r.render())
	if !strings.Contains(out, "esc back · ? keys · replay") {
		t.Fatalf("replay footer missing:\n%s", out)
	}
	if strings.Contains(out, "n/esc back") || strings.Contains(out, "ctrl+a rail") {
		t.Fatalf("the old full key list is still in the footer:\n%s", out)
	}
	// The keys are gone from the footer, not from the screen.
	for _, key := range []string{"q", "v", "esc / n"} {
		if !strings.Contains(keymapAll(), key) {
			t.Fatalf("key %q left the replay key map", key)
		}
	}
	r.Update(teaKey("q"))
	if r.quitScreen {
		t.Fatal("q still quits (it is the tea.Quit path), but must not reset the screen")
	}

	// A live tail says so in the footer too, next to the same two keys.
	live := replayScreen(t, replayDir(t, "running", finishedEvents(t)[:4]...))
	if got := live.replayHintLine(); !strings.Contains(got, "esc back · ? keys · replay (live tail)") {
		t.Fatalf("live-tail footer = %q", got)
	}
}

func TestReplayRailAdvertisesNoSwallowedKeys(t *testing.T) {
	dir := replayDir(t, "completed", finishedEvents(t)...)
	r := newReplayScreen(dir, newTheme(true), 140, 32)
	r.detailTab = detailVulns // has an item, so the hint row renders
	out := stripANSI(r.render())
	if !strings.Contains(out, "IDOR") {
		t.Fatalf("fixture has no item:\n%s", out)
	}
	for _, bad := range []string{"[ ] tabs", "o open"} {
		if strings.Contains(out, bad) {
			t.Fatalf("replay advertises %q:\n%s", bad, out)
		}
	}
}
