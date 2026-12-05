package tui

import (
	"sort"
	"strings"
	"time"
)

// transcriptCache memoizes the styled transcript between frames. A frame is
// about 60 renders a second while anything animates, and rebuilding every line
// of a long run each time was the cost that grew with run length. The cache
// rebuilds only when something the lines actually depend on changes.
type transcriptCache struct {
	ok    bool
	key   transcriptKey
	lines []Line
	text  []string
}

// transcriptKey lists every input renderTranscript and renderFinishedCard read.
// Hover and rail selection are deliberately absent: they style the rail and
// header only, so mouse movement must not bust the transcript.
type transcriptKey struct {
	stateID     uint64
	ver         uint64
	status      string
	finished    bool
	view        string
	width       int
	compact     bool
	settled     bool
	replay      string
	reveal      string
	revealChars int
	flash       string
	expanded    string
	echoes      int
	delivered   int
	selOn       bool
	selFrom     int
	selTo       int
	anim        bool
	frame       int
	nowTick     int64
}

// transcriptAnimMS is how often a live transcript (running-call spinner and
// clock, thinking tail) re-renders. The rest of the screen keeps tickSpin.
const transcriptAnimMS = 250

// renderTranscriptCached returns the viewport text for this frame. fresh is
// true when the text was rebuilt, so the caller pushes it into the viewport;
// on a hit the viewport already holds these exact lines.
func (r *runScreen) renderTranscriptCached(snap Snapshot, opt renderOpts, now time.Time) (text []string, fresh bool) {
	// Spinner glyphs and elapsed clocks inside the transcript move only while a
	// tool call is in flight (agent thinking lives in the status row above the
	// composer). Otherwise frame and time stay out of the key, so idle ticks
	// are cache hits.
	anim := len(snap.InFlight) > 0
	k := transcriptKey{
		stateID:     snap.StateID,
		ver:         snap.Ver,
		status:      snap.Status,
		finished:    snap.Finished,
		view:        opt.ViewAgent,
		width:       opt.Width,
		compact:     opt.Compact,
		settled:     opt.Settled,
		replay:      opt.Replay,
		reveal:      opt.Reveal,
		revealChars: opt.RevealChars,
		flash:       opt.Flash,
		expanded:    expandedKey(opt.Expanded),
		echoes:      len(opt.Echoes),
		selOn:       r.sel.active,
		selFrom:     r.sel.from,
		selTo:       r.sel.to,
		anim:        anim,
	}
	for _, e := range opt.Echoes {
		if e.Delivered {
			k.delivered++
		}
	}
	if anim {
		// The transcript animates at transcriptAnimMS, not every tick: each
		// rebuild pushes every line of the run into the viewport, which
		// measures them all. The spinner steps once per rebuild.
		opt.Frame /= transcriptAnimMS / int(tickSpin/time.Millisecond)
		k.frame = opt.Frame
		k.nowTick = now.UnixMilli() / transcriptAnimMS
	}
	if r.tcache.ok && r.tcache.key == k {
		return r.tcache.text, false
	}

	opt.memo = &r.bmemo
	lines := renderTranscript(snap, r.th, opt)
	if snap.Finished {
		lines = append(lines, renderFinishedCard(snap, r.th, opt, r.runDir)...)
	}
	text = make([]string, len(lines))
	keys := make([]string, len(lines))
	for i, l := range lines {
		keys[i] = l.Key
		text[i] = l.Text
	}
	r.underlineSelection(text) // tmux-style highlight (selection.go); keyed via sel above
	r.lineKeys = keys
	r.lineMeta = lines
	r.tcache = transcriptCache{ok: true, key: k, lines: lines, text: text}
	return text, true
}

// expandedKey is a stable fingerprint of the open folds. The map is mutated in
// place by the input handlers, so it cannot be compared by identity.
func expandedKey(m map[string]bool) string {
	keys := make([]string, 0, len(m))
	for k, open := range m {
		if open {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return ""
	}
	sort.Strings(keys)
	return strings.Join(keys, "\x00")
}
