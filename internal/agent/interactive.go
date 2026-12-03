package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"parrier/internal/events"
)

// controlLine is the on-the-wire NDJSON control command. It is a superset of
// the v2 contract (type/reason/text/agent) plus the interactive v3 fields
// (decision/scope/id/turns/budget_usd). Unknown fields are ignored by the JSON
// decoder, so a newer orchestrator talking to an older engine degrades cleanly.
type controlLine struct {
	Type      string  `json:"type"`
	Agent     string  `json:"agent"`
	Text      string  `json:"text"`
	Reason    string  `json:"reason"`
	ID        string  `json:"id"`
	Decision  string  `json:"decision"`
	Scope     string  `json:"scope"`
	Turns     int     `json:"turns"`
	BudgetUSD float64 `json:"budget_usd"`
	// Interrupt requests that a steer cancel the target agent's in-flight model
	// call so the message is read at its next call instead of after the current
	// one finishes. The text is still delivered through the controller queue
	// (lead) or the worker's inbox; interrupt only shortens the wait.
	Interrupt bool `json:"interrupt"`
}

// ParseControlLine turns one NDJSON control line into an OperatorItem for the
// lead TurnLoop. It returns (item, true, nil) for a recognized command,
// (zero, false, nil) for a blank line, and (zero, false, err) for malformed
// JSON or an unknown/invalid command — the caller reports the error via a
// notice and keeps serving, exactly like the v2 controller did.
//
// Command vocabulary (v3, additive over v2):
//
//	{"type":"instruction","text":"…","agent":"recon-2"}  // v2 alias of steer
//	{"type":"steer","agent":"lead","text":"…","interrupt":false}
//	{"type":"decision","id":"op-…","decision":"approve","scope":"once","reason":"…"}
//	{"type":"pause"}            {"type":"resume"}
//	{"type":"seize","reason":"…"}
//	{"type":"extend","agent":"exploit","turns":20,"budget_usd":2.5}
//	{"type":"stop_agent","agent":"recon-2"}
func ParseControlLine(line []byte) (OperatorItem, bool, error) {
	trimmed := strings.TrimSpace(string(line))
	if trimmed == "" {
		return OperatorItem{}, false, nil
	}
	var c controlLine
	if err := json.Unmarshal([]byte(trimmed), &c); err != nil {
		return OperatorItem{}, false, fmt.Errorf("malformed control line: %w", err)
	}
	item := OperatorItem{
		ID:        strings.TrimSpace(c.ID),
		Agent:     strings.TrimSpace(c.Agent),
		Text:      c.Text,
		Reason:    c.Reason,
		Decision:  strings.TrimSpace(c.Decision),
		Scope:     strings.TrimSpace(c.Scope),
		Turns:     c.Turns,
		BudgetUSD: c.BudgetUSD,
		At:        time.Now().UnixMilli(),
	}
	if item.ID == "" {
		item.ID = newItemID()
	}
	switch strings.TrimSpace(c.Type) {
	case "instruction":
		// v2 compat: a bare instruction is a lead steer; an agent-scoped one is a
		// worker steer. Preserve the exact old routing.
		item.Kind = KindSteer
	case KindSteer:
		item.Kind = KindSteer
	case KindDecision:
		if item.Decision == "" {
			return OperatorItem{}, false, fmt.Errorf("decision command needs a decision field")
		}
		if item.Scope == "" {
			item.Scope = "once"
		}
		item.Kind = KindDecision
	case KindPause:
		item.Kind = KindPause
	case KindResume:
		item.Kind = KindResume
	case KindSeize:
		item.Kind = KindSeize
	case KindExtend:
		if item.Agent == "" || item.Agent == "lead" {
			return OperatorItem{}, false, fmt.Errorf("extend command needs a worker agent")
		}
		if item.Turns <= 0 && item.BudgetUSD <= 0 {
			return OperatorItem{}, false, fmt.Errorf("extend command needs turns and/or budget_usd")
		}
		item.Kind = KindExtend
	case KindStopAgent:
		if item.Agent == "" || item.Agent == "lead" {
			return OperatorItem{}, false, fmt.Errorf("stop_agent command needs a worker agent")
		}
		item.Kind = KindStopAgent
	case "":
		return OperatorItem{}, false, fmt.Errorf("control line has no type")
	default:
		return OperatorItem{}, false, fmt.Errorf("unknown control command %q", c.Type)
	}
	return item, true, nil
}

// serveLeadControl reads NDJSON control commands from r until EOF or ctx
// cancellation and routes them: pause/resume/seize gate the model through the
// controller; a lead steer is pushed into the running TurnLoop (preempting when
// interrupt:true); a decision is forwarded to decisionCh so the run loop can
// push it and resume the checkpointed loop; a worker steer goes to that worker's
// inbox; stop_agent cancels that worker's in-flight invocation via the registry;
// extend raises that worker's live turn ceiling and/or per-agent budget cap.
// Malformed/unknown lines become a notice and never crash the run.
func serveLeadControl(ctx context.Context, r io.Reader, ctrl *events.Controller, lead *LeadLoop, workerReg *WorkerRegistry, decisionCh chan OperatorItem, notice func(string)) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		if ctx.Err() != nil {
			return
		}
		line := scanner.Bytes()
		item, ok, err := ParseControlLine(line)
		if err != nil {
			if notice != nil {
				notice("ignored control line: " + err.Error())
			}
			continue
		}
		if !ok {
			continue
		}
		switch item.Kind {
		case KindPause:
			if item.Agent != "" {
				ctrl.PauseAgent(item.Agent)
			} else {
				ctrl.Pause()
			}
		case KindResume:
			if item.Agent != "" {
				ctrl.ResumeAgent(item.Agent)
			} else {
				ctrl.Resume()
			}
		case KindSeize:
			ctrl.Seize(item.Reason)
		case KindDecision:
			// A background worker parked on this request takes the answer
			// directly; anything else is the lead's pending approval/decision.
			if workerReg != nil && workerReg.ResolveDecision(item) {
				if notice != nil {
					notice("decision delivered to worker")
				}
				continue
			}
			// Never block: the run loop only reads decisionCh while parked on
			// an interrupt, and a stuck send would starve pause/resume/seize.
			select {
			case decisionCh <- item:
			default:
				if notice != nil {
					notice("decision " + item.ID + " ignored · too many queued answers")
				}
			}
		case KindSteer:
			if item.targetsLead() {
				ctrl.QueueInstructionFor("lead", item.Text)
				if wantsPreempt(line) {
					ctrl.InterruptFor("lead")
				}
				if notice != nil {
					notice("steer queued for lead")
				}
			} else if workerReg != nil && workerReg.Steer(item.Agent, item.Text) {
				if wantsPreempt(line) {
					ctrl.InterruptFor(item.Agent)
				}
				if notice != nil {
					notice("steer delivered to worker " + item.Agent)
				}
			} else if notice != nil {
				notice("worker steer not delivered (not running): " + item.Agent)
			}
		case KindStopAgent:
			if workerReg != nil && workerReg.StopAgent(item.Agent) {
				if notice != nil {
					notice("stop sent · " + item.Agent + " cancelled")
				}
			} else if notice != nil {
				notice("stop_agent: " + item.Agent + " has no in-flight call")
			}
		case KindExtend:
			if workerReg == nil {
				if notice != nil {
					notice("extend: no worker registry")
				}
				continue
			}
			newTurns, newBudget, ok := workerReg.Extend(item.Agent, item.Turns, item.BudgetUSD)
			if !ok {
				if notice != nil {
					notice("extend: unknown worker " + item.Agent)
				}
				continue
			}
			if notice != nil {
				msg := "extend delivered to " + item.Agent
				if newTurns > 0 {
					msg += fmt.Sprintf(" · turn_limit=%d", newTurns)
				}
				if newBudget > 0 {
					msg += fmt.Sprintf(" · budget_cap=%.4f USD", newBudget)
				}
				notice(msg)
			}
		default:
			if notice != nil {
				notice("control command not yet handled: " + item.Kind)
			}
		}
	}
}

// wantsPreempt reports whether a lead steer asked to preempt the current turn.
// It is parsed off the raw line because OperatorItem is gob-persisted and the
// preempt intent is a transport concern, not durable state: a steer that
// preempts the live turn is simply pushed WithPreempt; once buffered it is an
// ordinary steer on resume.
func wantsPreempt(line []byte) bool {
	var c controlLine
	if json.Unmarshal(line, &c) != nil {
		return false
	}
	return c.Interrupt
}
