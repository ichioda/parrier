package agent

import (
	"crypto/rand"
	"encoding/hex"
	"strings"
)

// Operator item kinds. These are the control-plane verbs the TurnLoop buffers
// and GenInput/GenResume coalesce into turns. "instruction" is kept as an alias
// of a lead steer for NDJSON v2 compatibility; it is normalized to KindSteer at
// parse time, so the loop only ever sees the canonical kinds below.
const (
	KindStart     = "start"
	KindSteer     = "steer"
	KindDecision  = "decision"
	KindPause     = "pause"
	KindResume    = "resume"
	KindSeize     = "seize"
	KindExtend    = "extend"
	KindStopAgent = "stop_agent"
)

// OperatorItem is one buffered control-plane message for the lead TurnLoop.
// It is gob-encodable (all exported, no funcs/pointers) because the TurnLoop
// persists unhandled/interrupted items into the checkpoint alongside the Eino
// runner bytes; a non-encodable field would make the whole checkpoint fail.
type OperatorItem struct {
	ID        string  // short uuid, for decision correlation
	Kind      string  // start|steer|decision|pause|resume|seize|extend|stop_agent
	Agent     string  // "" or "lead" = the lead; otherwise a worker name
	Text      string  // steer text / start query
	Decision  string  // approve|deny|<option id> for KindDecision
	Scope     string  // once|session for KindDecision
	Reason    string  // operator rationale (seize/decision/extend)
	Turns     int     // KindExtend: additional turns for a worker
	BudgetUSD float64 // KindExtend: additional budget for a worker
	At        int64   // unix-millis the operator issued it
}

// newItemID returns a short random id for an operator item / decision request.
func newItemID() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "op-0"
	}
	return "op-" + hex.EncodeToString(b[:])
}

// targetsLead reports whether an item is addressed to the lead (empty or the
// literal "lead"). Worker-addressed steer/stop/extend never drive a lead turn;
// GenInput keeps them as Remaining for the interactive router to deliver.
func (it OperatorItem) targetsLead() bool {
	a := strings.TrimSpace(it.Agent)
	return a == "" || a == "lead"
}

// coalesceLead splits buffered items into the ones consumed into the next lead
// turn and the ones that must wait. Lead-addressed start/steer/decision items
// are consumed and folded into one user message; everything else (worker steer,
// pause/resume/seize/extend/stop_agent — handled out of band by the interactive
// router) stays remaining. The folded text preserves operator order so a steer
// that follows a start reads as a refinement, not a replacement.
func coalesceLead(items []OperatorItem) (consumed, remaining []OperatorItem, text string) {
	var parts []string
	for _, it := range items {
		switch it.Kind {
		case KindStart, KindSteer, KindDecision:
			if !it.targetsLead() {
				remaining = append(remaining, it)
				continue
			}
			consumed = append(consumed, it)
			if t := strings.TrimSpace(it.Text); t != "" {
				parts = append(parts, t)
			}
		default:
			remaining = append(remaining, it)
		}
	}
	text = strings.Join(parts, "\n\n")
	return consumed, remaining, text
}
