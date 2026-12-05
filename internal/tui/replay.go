package tui

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	tea "charm.land/bubbletea/v2"

	"parrier/internal/events"
)

// Phase 3, the cheap half of attach: READ-ONLY REPLAY of a past run. It is the
// same runScreen a live run uses — same EventState, same transcript/rail/header/
// FINISHED card — fed once from events.ndjson on disk instead of by a child this
// process spawned. Nothing here can steer, pause, or seize: there is no
// supervisor, the prompt box is not drawn, and every control key is inert.
//
// liveTail is the one concession: when run.json still says the run is alive, no
// supervisor of ours exists but another process may be appending, so the tick
// loop keeps poll() reading. That is tailing without control, not attach.

const (
	replayTag     = "replay"
	replayLiveTag = "replay (live tail)"
	// replayFooter is the read-only footer: where to go back and where the rest
	// of the key map lives. The n/q/v keys stay live, they just moved into `?`.
	replayFooterKeys = "esc back · ? keys"
)

// newReplayScreen builds the read-only screen for a run directory. The caller
// already owns m.width/m.height; the screen loads the whole log before it is
// ever rendered, so the first frame is the finished story, not a blank one.
func newReplayScreen(dir string, th theme, w, h int) *runScreen {
	r := newRunScreen(RunConfig{RunsDir: filepath.Dir(dir), RunName: filepath.Base(dir)}, nil, th)
	r.replay = true
	r.runDir = dir
	r.focus = paneTranscript // no prompt to type in: the transcript owns the keys
	r.ta.Blur()
	r.setSize(w, h)
	r.loadReplay()
	return r
}

// loadReplay is phase 2a's EventState.Apply loop run offline: one synchronous
// pass over the run's events.ndjson through tailPass, the same reader a live run
// uses, so a replay and a live screen interpret a log identically (partial
// trailing lines included). Sequence gaps are flagged by EventState itself.
func (r *runScreen) loadReplay() {
	path := filepath.Join(r.runDir, eventsFileName)
	f, err := os.Open(path)
	if err != nil {
		r.replayErr = fmt.Sprintf("cannot read %s in %s · nothing to replay", eventsFileName, r.runDir)
		return
	}
	f.Close()

	bad := 0
	apply := func(raw json.RawMessage) {
		var env events.Envelope
		if json.Unmarshal(raw, &env) != nil || env.Event == nil {
			bad++
		}
		r.state.Apply(raw)
	}
	// tailOff is where a live tail continues from: the end of what replayed.
	r.tailPrev, r.tailOff = tailPass(path, nil, 0, apply)

	if bad > 0 {
		r.notice(fmt.Sprintf("%s in %s · the rest of the run replayed", plural(bad, "unreadable line", "unreadable lines"), eventsFileName))
	}
	r.liveTail = !r.snapshot().Finished && runStatusIsLive(r.runDir)
	if !r.liveTail && !r.snapshot().Finished {
		r.notice("the event log never reached run_finished · this replay ends where the log does")
	}
}

// runStatusIsLive reports whether a run directory's manifest still says the run
// is alive, i.e. some other supervisor may be appending to its event log.
func runStatusIsLive(dir string) bool {
	raw, err := os.ReadFile(filepath.Join(dir, "run.json"))
	if err != nil {
		return false
	}
	var rj runJSON
	if json.Unmarshal(raw, &rj) != nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(rj.Status)) {
	case "live", "running":
		return true
	}
	return false
}

// replayLabel is the header tag that keeps a replay from reading as a live run.
func (r *runScreen) replayLabel() string {
	switch {
	case !r.replay:
		return ""
	case r.liveTail:
		return replayLiveTag
	}
	return replayTag
}

// replayHintLine is the footer: the two ways out, the keymap, and the tag that
// keeps a replay from reading as a live run.
func (r *runScreen) replayHintLine() string {
	line := replayFooterKeys + " · " + r.replayLabel()
	if r.liveTail {
		line += " · following events.ndjson"
	}
	return line
}

// onReplayKey is the read-only key map. done=false means "the live screen's
// navigation switch owns this key too"; every other key is swallowed, so a
// replay can never type into a prompt or send a verb to a child that is not
// there.
func (r *runScreen) onReplayKey(key string) (cmd tea.Cmd, done bool) {
	switch key {
	case "ctrl+c", "q":
		return tea.Quit, true
	case "esc", "n":
		r.quitScreen = true // the model drops this screen and resets the welcome
		return nil, true
	case "v":
		r.openArtifacts()
		return nil, true
	case "enter":
		if r.focus == paneTranscript {
			r.toggleExpand()
		}
		return nil, true
	case "ctrl+a", "ctrl+y", "m", "up", "down":
		return nil, false // rail/selection/yank/mouse: the same code a live run uses
	}
	return nil, true
}
