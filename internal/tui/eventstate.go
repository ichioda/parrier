package tui

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"parrier/internal/events"
)

// Phase 2a: the typed model of a live run, built only from the engine's v2
// NDJSON contract (internal/events/event.go). Phase 2b renders Snapshot values;
// nothing here formats a terminal cell.

// AgentKind is the render family of an agent row: lead, worker, reviewer, or
// system (engine/control notices).
type AgentKind string

const (
	KindLead     AgentKind = "lead"
	KindWorker   AgentKind = "worker"
	KindReviewer AgentKind = "reviewer"
	KindSystem   AgentKind = "system"
)

// Agent lifecycle words used in AgentState.State. "working" covers both a model
// call in flight and an unsettled tool call; the active tool is separate.
const (
	AgentCreated = "created"
	AgentWorking = "working"
	AgentDone    = "done"
	AgentFailed  = "failed"
	AgentExited  = "exited"
	AgentStale   = "stale"
)

// Bounds: the transcript is a viewport, not an audit log. The completed-call
// ring and the unknown-line buffer are capped so a long run cannot grow the UI
// process without limit.
const (
	maxCompletedCalls = 200
	maxUnknownLines   = 200
	// ponytail: 4000 items is roughly a 6-hour deep run; raise it (or page the
	// timeline to disk) if a run ever scrolls past the top of its own story.
	maxTimelineItems = 4000
)

// Timeline item kinds. The transcript renders these in order; nothing else
// invents a row.
const (
	ItemMessage = "message" // agent_message (or a control/engine notice)
	ItemThought = "thought" // agent_thought: the model's reasoning trace
	ItemTool    = "tool"    // tool_call, or an orphan tool_result with no call
	ItemFinding = "finding" // finding_recorded
	ItemNotice  = "notice"  // run/agent lifecycle and lost-event lines
)

// AgentState is one rail row.
type AgentState struct {
	Name string
	Role string
	// ParentID is the spawning agent's name ("" = root: the lead, or an agent
	// whose old log predates the field). The rail draws its tree from it.
	ParentID string
	// FirstSeq is the event sequence the agent first appeared at: the rail
	// orders rows by birth, so an existing row NEVER moves — new agents
	// append below instead of name-sorting into the middle of the list.
	FirstSeq          uint64
	Kind              AgentKind
	Label             string
	Model             string
	ModelShort        string
	State             string
	SpentUSD          float64
	Turns             int
	InputTokens       int64
	OutputTokens      int64
	CachedInputTokens int64
	LastTool          string
	LastToolAt        time.Time
	LastMessageAt     time.Time
	// Findings counts this agent's recorded findings; the rail renders it as
	// a dim (n) suffix on the row.
	Findings int
}

// ToolCall is an in-flight tool call, keyed by call_id when the engine sends
// one and by sequence otherwise (the engine currently omits call_id on
// tool_call, so results pair by tool name FIFO — same rule the transcript
// itself uses).
type ToolCall struct {
	CallID    string
	Seq       uint64
	Agent     string
	Tool      string
	Args      map[string]any
	StartedAt time.Time
}

// CompletedCall is a settled tool call.
type CompletedCall struct {
	ToolCall
	OK       bool
	Summary  string
	EndedAt  time.Time
	Duration time.Duration
}

// Finding is one recorded vulnerability.
type Finding struct {
	ID                       string
	Title                    string
	Severity                 string
	Agent                    string
	Description              string
	Evidence                 string
	POC                      string
	CVSSScore                *float64
	CVSSVector               string
	Endpoints                []string
	Remediation              string
	Counterevidence          string
	SeverityChangeConditions string
	ConfidenceRationale      string
	DetectedAt               string
	Seq                      uint64
}

// Coverage is one coverage_recorded row (surface/risk_area/outcome).
type Coverage struct {
	Surface       string
	RiskArea      string
	Outcome       string
	NeedsFollowUp bool
}

// PendingDecision is one open approval/request_decision interrupt: the lead
// TurnLoop is blocked on it until the operator answers (y/n or a numbered
// option — see runScreen's decision gate in running.go). Options is empty
// for an approval (always yes/no); Risk is empty for a request_decision
// (request_decision carries no risk classification).
type PendingDecision struct {
	ID         string
	Agent      string
	Tool       string
	Text       string
	Options    []string
	Default    string
	Risk       string
	DeadlineMS int64
	ReceivedAt time.Time
}

// Partial is one agent's answer and reasoning still streaming from the model:
// the text the agent_message_delta / agent_thought_delta events have carried so
// far. It is NOT a timeline item (the timeline stays append-only of complete
// items); the complete agent_message / agent_thought supersedes it.
type Partial struct {
	Message string
	Thought string
}

// TimelineItem is one ordered transcript entry. Key is index-based, so it
// stays identical across snapshots and the render layer can remember expansion,
// reveal progress, and flash state without a second id space.
type TimelineItem struct {
	Kind      string
	Key       string
	Seq       uint64
	At        time.Time
	Agent     string
	Text      string
	Tool      string
	CallID    string
	Severity  string
	FindingID string // finding rows: the durable id the detail modal opens
	Settled   bool   // orphan tool result: no tool_call row to merge into
	OK        bool
	Summary   string
	Duration  time.Duration
	Echo      bool // operator instruction carried in the transcript from the TUI
	Delivered bool // echo delivery dot (see Echo)
	// Streamed marks a final message whose answer streamed as deltas first: it
	// was already on screen as a partial, so it is shown whole, never re-typed.
	Streamed bool
	ord      int // push order, the per-agent view watermark counts in this space
}

// RawLine is an event this build does not type. 2b shows it dimmed rather than
// pretending nothing happened.
type RawLine struct {
	Type string
	Seq  uint64
	Raw  json.RawMessage
}

// Snapshot is an immutable copy of the live state.
type Snapshot struct {
	// StateID identifies the EventState this snapshot came from: caches keyed
	// on snapshot content must never alias two different states whose streams
	// happen to share a shape.
	StateID uint64
	// Ver is the EventState mutation counter this copy was built at. Render
	// caches key on it: any change to the state bumps it, even when Seq does not.
	Ver uint64

	RunID       string
	Target      string
	Model       string
	Effort      string
	Status      string
	StartedAt   time.Time
	LastEventAt time.Time
	Elapsed     time.Duration

	Seq       uint64 // highest applied sequence number
	GapAt     uint64 // first sequence number missing after a gap; 0 = no gap
	GapEvents int    // how many events are known to be missing

	Cost         float64
	CapUSD       float64
	CostComplete bool
	Turns        int // the lead's model turns (one lead usage_updated each)
	// run_finished totals, preferred by the finished card when present.
	Totals *events.Totals
	// Delivered is the cumulative instruction_delivered count per agent.
	Delivered map[string]int

	Finished     bool
	FinishStatus string
	FinishReason string
	ScanDone     bool
	ObjectiveMet bool
	// TaskDone: the agent judged the instruction accomplished (task_done); the
	// finding that proves it and the agent's one-line reason.
	TaskDone        bool
	TaskDoneFinding string
	TaskDoneTitle   string
	TaskDoneReason  string

	Agents   []AgentState
	InFlight []ToolCall
	Complete []CompletedCall
	Findings []Finding
	Coverage []Coverage
	Unknown  []RawLine
	Timeline []TimelineItem

	// Unread names the agents whose stream grew since it was last viewed
	// (EventState.MarkViewed). Agents missing from the map have zero.
	Unread map[string]int

	// Partials is each agent's live streamed text, present only while it has
	// some (see Partial). A finished run, a stream reset, a tool call, or the
	// complete message clears the entry.
	Partials map[string]Partial
}

// EventState evolves run state from raw event lines. Every method is safe for
// concurrent use: the tailer applies, the render loop snapshots.
type EventState struct {
	id uint64

	mu       sync.Mutex
	snap     Snapshot
	agents   map[string]*AgentState
	inFlight map[string]*ToolCall
	perTool  map[string][]string // tool name -> queued call ids, for call_id-less results
	order    []string            // insertion order of in-flight call ids
	complete []CompletedCall
	timeline []TimelineItem
	itemSeq  int            // monotonic key counter, stable across snapshot copies
	viewed   map[string]int // agent -> next unseen item ordinal (view watermark)
	budget   *float64       // last budget_updated spent_usd (authoritative run total)
	seqSeen  bool

	// pending holds the open decision_requested interrupts, keyed by request
	// id; pendingOrder is their arrival order (PendingDecisions returns this
	// order — the first entry is the one the running screen's y/n/1..9 keys
	// act on). A decision_resolved — from the engine, or ResolveDecision's
	// optimistic clear on send — removes both. An unknown id removes nothing:
	// a duplicate resolve, or one for an id this process never saw, is a no-op.
	pending map[string]*PendingDecision
	// engineResolved holds ids the engine itself reported resolved; the
	// console's optimistic ResolveDecision never writes it.
	engineResolved map[string]bool
	pendingOrder   []string

	// partials holds each agent's streamed text (absent = none). streaming marks
	// agents whose answer has streamed since its last complete message: that
	// message arrives already shown and is flagged TimelineItem.Streamed.
	partials  map[string]Partial
	streaming map[string]bool

	// ver counts mutations; Snapshot memoizes its copy per ver so a quiet
	// frame (spinner, hover, key) costs nothing instead of O(history).
	ver      uint64
	cache    *Snapshot
	cacheVer uint64
}

// NewEventState builds an empty state ready to Apply event lines.
var eventStateIDs atomic.Uint64

func NewEventState() *EventState {
	return &EventState{
		id:        eventStateIDs.Add(1),
		agents:    map[string]*AgentState{},
		inFlight:  map[string]*ToolCall{},
		perTool:   map[string][]string{},
		pending:   map[string]*PendingDecision{},
		partials:  map[string]Partial{},
		streaming: map[string]bool{},
	}
}

// Apply folds one raw envelope line into the state. Malformed input is kept as
// an unknown line instead of being dropped or crashing the UI.
func (s *EventState) Apply(raw json.RawMessage) {
	var env events.Envelope
	if err := json.Unmarshal(raw, &env); err != nil || env.Event == nil {
		s.mu.Lock()
		s.ver++
		s.pushUnknown(RawLine{Raw: append(json.RawMessage(nil), raw...)})
		s.mu.Unlock()
		return
	}
	ev := env.Event

	s.mu.Lock()
	defer s.mu.Unlock()
	s.ver++

	now := time.Now()
	if env.Seq != 0 {
		if s.seqSeen && env.Seq <= s.snap.Seq {
			return // duplicate or resume replay: already applied
		}
		if s.seqSeen && env.Seq != s.snap.Seq+1 {
			from := s.snap.Seq + 1
			if s.snap.GapAt == 0 {
				s.snap.GapAt = from
			}
			missing := int(env.Seq - s.snap.Seq - 1)
			s.snap.GapEvents += missing
			s.pushItem(TimelineItem{
				Kind: ItemNotice, Seq: env.Seq, At: now,
				Text: fmt.Sprintf("%s missing after seq %d", plural(missing, "event", "events"), from),
			})
		}
		s.snap.Seq = env.Seq
		s.seqSeen = true
	}
	if env.RunID != "" {
		s.snap.RunID = env.RunID
	}
	if s.snap.StartedAt.IsZero() {
		s.snap.StartedAt = now
	}
	s.snap.LastEventAt = now

	switch ev.Type {
	case "run_started":
		s.snap.Target = ev.Target
		s.snap.Model = ev.Model
		s.snap.Effort = ev.Effort
		if ev.StartedAt != nil && *ev.StartedAt > 0 {
			s.snap.StartedAt = time.UnixMilli(*ev.StartedAt)
		}

	case "run_status_changed":
		s.snap.Status = ev.Status
		switch ev.Status {
		case events.StatusStopped, events.StatusExitedErr, events.StatusStale:
			s.clearAllPartials() // the run ended: nothing is still streaming
			s.pushItem(TimelineItem{Kind: ItemNotice, Seq: env.Seq, At: now, Text: "run " + statusLabel(ev.Status)})
		}

	case "agent_started":
		a := s.agent(ev.Name, now)
		if ev.Role != "" {
			a.Role = ev.Role
		}
		a.ParentID = ev.Parent
		if ev.Model != "" {
			a.Model = ev.Model
			a.ModelShort = shortModel(ev.Model)
		}
		a.State = AgentCreated

	case "agent_finished":
		a := s.agent(ev.Name, now)
		a.State = agentStateFromStatus(ev.Status)
		s.dropPartial(ev.Name)
		s.pushItem(TimelineItem{
			Kind: ItemNotice, Seq: env.Seq, At: now, Agent: ev.Name,
			Text: fmt.Sprintf("%s finished (%s)", displayName(ev.Name), a.State),
		})

	case "agent_message":
		a := s.agent(ev.Agent, now)
		a.LastMessageAt = now
		if a.State == AgentCreated {
			a.State = AgentWorking
		}
		// The complete answer supersedes the streamed partial of the same kind.
		streamed := s.streaming[ev.Agent]
		delete(s.streaming, ev.Agent)
		s.setPartial(ev.Agent, func(p *Partial) { p.Message = "" })
		s.pushItem(TimelineItem{Kind: ItemMessage, Seq: env.Seq, At: now, Agent: ev.Agent, Text: ev.Text, Streamed: streamed})

	case "agent_thought":
		a := s.agent(ev.Agent, now)
		a.LastMessageAt = now
		if a.State == AgentCreated {
			a.State = AgentWorking
		}
		s.setPartial(ev.Agent, func(p *Partial) { p.Thought = "" })
		s.pushItem(TimelineItem{Kind: ItemThought, Seq: env.Seq, At: now, Agent: ev.Agent, Text: ev.Text})

	case "agent_message_delta", "agent_thought_delta":
		a := s.agent(ev.Agent, now)
		a.LastMessageAt = now
		if a.State == AgentCreated {
			a.State = AgentWorking
		}
		if ev.Type == "agent_message_delta" {
			s.streaming[ev.Agent] = true
			s.setPartial(ev.Agent, func(p *Partial) { p.Message += ev.Text })
		} else {
			s.setPartial(ev.Agent, func(p *Partial) { p.Thought += ev.Text })
		}

	case "agent_stream_reset":
		// The partial answer and thought are discarded: the call is retried or
		// the response was never shown as a message.
		s.dropPartial(ev.Agent)

	case "tool_call":
		a := s.agent(ev.Agent, now)
		a.LastTool = ev.Tool
		a.LastToolAt = now
		if a.State == AgentCreated {
			a.State = AgentWorking
		}
		// A tool call ends the agent's partial answer; its reasoning stays.
		s.setPartial(ev.Agent, func(p *Partial) { p.Message = "" })
		call := &ToolCall{
			CallID:    ev.CallID,
			Seq:       env.Seq,
			Agent:     ev.Agent,
			Tool:      ev.Tool,
			Args:      copyArgs(ev.Args),
			StartedAt: now,
		}
		if call.CallID == "" {
			call.CallID = fmt.Sprintf("s%d", env.Seq)
		}
		s.inFlight[call.CallID] = call
		s.order = append(s.order, call.CallID)
		s.perTool[ev.Tool] = append(s.perTool[ev.Tool], call.CallID)
		s.pushItem(TimelineItem{Kind: ItemTool, Seq: env.Seq, At: now, Agent: ev.Agent, Tool: ev.Tool, CallID: call.CallID})

	case "tool_result":
		s.settleTool(ev, env.Seq, now)

	case "usage_updated":
		a := s.agent(ev.Agent, now)
		a.Turns++
		if ev.Agent == "" || ev.Agent == "lead" {
			s.snap.Turns++
		}
		a.State = AgentWorking
		if ev.SpentUSD != nil {
			a.SpentUSD = *ev.SpentUSD
		}
		if ev.InputTokens != nil {
			a.InputTokens = *ev.InputTokens
		}
		if ev.OutputTokens != nil {
			a.OutputTokens = *ev.OutputTokens
		}
		if ev.CachedInputTokens != nil {
			a.CachedInputTokens = *ev.CachedInputTokens
		}

	case "instruction_delivered":
		if ev.Count != nil {
			if s.snap.Delivered == nil {
				s.snap.Delivered = map[string]int{}
			}
			s.snap.Delivered[ev.Agent] += *ev.Count
		}

	case "budget_updated":
		if ev.SpentUSD != nil {
			v := *ev.SpentUSD
			s.budget = &v
		}
		if ev.CapUSD != nil {
			s.snap.CapUSD = *ev.CapUSD
		}
		if ev.CostComplete != nil {
			s.snap.CostComplete = *ev.CostComplete
		}

	case "finding_recorded":
		f := Finding{
			ID:                       ev.ID,
			Title:                    ev.Title,
			Severity:                 strings.ToLower(strings.TrimSpace(ev.Severity)),
			Agent:                    ev.AgentName,
			Description:              ev.Description,
			Evidence:                 ev.Evidence,
			POC:                      ev.POC,
			CVSSScore:                ev.CVSSScore,
			CVSSVector:               ev.CVSSVector,
			Endpoints:                append([]string(nil), ev.Endpoints...),
			Remediation:              ev.Remediation,
			Counterevidence:          ev.Counterevidence,
			SeverityChangeConditions: ev.SeverityChangeConditions,
			ConfidenceRationale:      ev.ConfidenceRationale,
			DetectedAt:               ev.DetectedAt,
			Seq:                      env.Seq,
		}
		if f.Severity == "" {
			f.Severity = "unknown"
		}
		// An update or a merge re-emits the same durable id. Replace the card
		// instead of appending a second one; the owner stays the agent that
		// first filed it, matching the persisted artifact.
		replaced := false
		if f.ID != "" {
			for i := range s.snap.Findings {
				if s.snap.Findings[i].ID != f.ID {
					continue
				}
				if s.snap.Findings[i].Agent != "" {
					f.Agent = s.snap.Findings[i].Agent
				}
				s.snap.Findings[i] = f
				replaced = true
				break
			}
		}
		if !replaced {
			s.snap.Findings = append(s.snap.Findings, f)
			if a := s.agents[f.Agent]; a != nil {
				a.Findings++
			}
		}
		s.pushItem(TimelineItem{
			Kind: ItemFinding, Seq: env.Seq, At: now, Agent: ev.AgentName,
			Text: f.Title, Severity: f.Severity, FindingID: f.ID,
		})

	case "decision_requested":
		question := ev.Question
		if strings.TrimSpace(question) == "" {
			question = ev.Text // the lead loop also rides it on Text
		}
		if ev.ID != "" {
			if _, exists := s.pending[ev.ID]; !exists {
				s.pendingOrder = append(s.pendingOrder, ev.ID)
			}
			s.pending[ev.ID] = &PendingDecision{
				ID: ev.ID, Agent: ev.Agent, Tool: ev.Tool, Text: question,
				Options: append([]string(nil), ev.Options...), Default: ev.Default,
				Risk: ev.Risk, DeadlineMS: ev.DeadlineMS, ReceivedAt: now,
			}
		}
		s.pushItem(TimelineItem{
			Kind: ItemNotice, Seq: env.Seq, At: now, Agent: ev.Agent,
			Text: fmt.Sprintf("decision requested (%s): %s", displayName(ev.Agent), question),
		})

	case "decision_resolved":
		if s.engineResolved == nil {
			s.engineResolved = map[string]bool{}
		}
		s.engineResolved[ev.ID] = true
		s.removePending(ev.ID)
		s.pushItem(TimelineItem{
			Kind: ItemNotice, Seq: env.Seq, At: now,
			Text: fmt.Sprintf("decision resolved: %s (%s)", ev.Decision, ev.Agent),
		})

	case "coverage_recorded":
		s.snap.Coverage = append(s.snap.Coverage, Coverage{
			Surface:       ev.Surface,
			RiskArea:      ev.RiskArea,
			Outcome:       ev.Outcome,
			NeedsFollowUp: ev.NeedsFollowUp != nil && *ev.NeedsFollowUp,
		})

	case "objective_met":
		// Set by a CLI --objective run viewed here; the TUI never arms one.
		s.snap.ObjectiveMet = true
		text := "objective met"
		if ev.FindingID != "" {
			text += " by " + ev.FindingID
		}
		s.pushItem(TimelineItem{Kind: ItemNotice, Seq: env.Seq, At: now, Text: text})

	case "task_done":
		s.snap.TaskDone = true
		s.snap.TaskDoneFinding, s.snap.TaskDoneTitle, s.snap.TaskDoneReason = ev.FindingID, ev.Title, ev.Text
		s.pushItem(TimelineItem{Kind: ItemNotice, Seq: env.Seq, At: now, OK: true,
			Text: fmt.Sprintf("done: %s (%s, %s) · ending run", ev.Title, ev.FindingID, ev.Severity)})

	case "scan_completed":
		s.snap.ScanDone = true

	case "run_finished":
		s.snap.Finished = true
		// A decision still open at the end is moot: nothing will answer it.
		s.pending, s.pendingOrder = map[string]*PendingDecision{}, nil
		s.clearAllPartials()
		s.snap.FinishStatus = ev.Status
		s.snap.FinishReason = ev.Reason
		if ev.Status != "" {
			s.snap.Status = ev.Status
		}
		if ev.Totals != nil {
			t := *ev.Totals
			s.snap.Totals = &t
			v := ev.Totals.SpentUSD
			s.budget = &v
			if ev.Totals.CostComplete != nil {
				s.snap.CostComplete = *ev.Totals.CostComplete
			}
		}
		if ev.ElapsedMS != nil && *ev.ElapsedMS > 0 {
			s.snap.Elapsed = time.Duration(*ev.ElapsedMS) * time.Millisecond
		}
		// Any call still open at the end is orphaned, not running: keep it
		// visible as unsettled so the rail is honest.

	default:
		s.pushUnknown(RawLine{Type: ev.Type, Seq: env.Seq, Raw: append(json.RawMessage(nil), raw...)})
	}
}

// settleTool pairs a tool_result with its call. call_id wins; otherwise the
// oldest call for that tool name (the engine does not emit call_id on
// tool_call), otherwise the result is recorded as an orphan row.
func (s *EventState) settleTool(ev *events.Event, seq uint64, now time.Time) {
	ok := ev.OK != nil && *ev.OK

	callID := ""
	if ev.CallID != "" {
		if _, found := s.inFlight[ev.CallID]; found {
			callID = ev.CallID
		}
	}
	if callID == "" {
		if q := s.perTool[ev.Tool]; len(q) > 0 {
			callID = q[0]
			s.perTool[ev.Tool] = q[1:]
			if len(s.perTool[ev.Tool]) == 0 {
				delete(s.perTool, ev.Tool)
			}
		}
	}

	done := CompletedCall{OK: ok, Summary: ev.Summary, EndedAt: now}
	if callID != "" {
		call := s.inFlight[callID]
		if call == nil {
			// Raced with a truncation reset; treat as orphan.
			done.ToolCall = ToolCall{CallID: callID, Seq: seq, Tool: ev.Tool}
		} else {
			done.ToolCall = *call
			delete(s.inFlight, callID)
			s.removeOrder(callID)
			// Drop the id from the per-tool queue if it is still queued.
			if q := s.perTool[call.Tool]; len(q) > 0 {
				kept := q[:0]
				for _, id := range q {
					if id != callID {
						kept = append(kept, id)
					}
				}
				if len(kept) == 0 {
					delete(s.perTool, call.Tool)
				} else {
					s.perTool[call.Tool] = kept
				}
			}
			if a := s.agents[call.Agent]; a != nil {
				a.LastTool = call.Tool
				a.LastToolAt = now
			}
		}
		if done.Duration == 0 && !done.StartedAt.IsZero() {
			done.Duration = now.Sub(done.StartedAt)
		}
	} else {
		done.ToolCall = ToolCall{Seq: seq, Tool: ev.Tool}
	}

	s.complete = append(s.complete, done)
	if len(s.complete) > maxCompletedCalls {
		s.complete = s.complete[len(s.complete)-maxCompletedCalls:]
	}
	if done.CallID == "" {
		// No call row to merge into (missed call, resumed log): the transcript
		// still shows the result, as its own settled line.
		s.pushItem(TimelineItem{
			Kind: ItemTool, Seq: seq, At: now, Tool: ev.Tool, Settled: true,
			OK: ok, Summary: ev.Summary, Duration: done.Duration,
		})
	}
}

// pushItem appends one transcript entry, keeping the buffer bounded.
func (s *EventState) pushItem(it TimelineItem) {
	it.ord = s.itemSeq
	it.Key = fmt.Sprintf("t%d", s.itemSeq)
	s.itemSeq++
	s.timeline = append(s.timeline, it)
	if len(s.timeline) > maxTimelineItems {
		s.timeline = s.timeline[len(s.timeline)-maxTimelineItems:]
	}
}

func (s *EventState) removeOrder(callID string) {
	for i, id := range s.order {
		if id == callID {
			s.order = append(s.order[:i], s.order[i+1:]...)
			return
		}
	}
}

// setPartial edits agent's partial in place and drops the entry once both
// texts are empty, so the map holds only agents with something on screen.
func (s *EventState) setPartial(agent string, edit func(*Partial)) {
	p := s.partials[agent]
	edit(&p)
	if p.Message == "" && p.Thought == "" {
		delete(s.partials, agent)
		return
	}
	s.partials[agent] = p
}

// dropPartial forgets an agent's partial answer and thought, and its streamed
// flag: the next complete message is not an already-shown answer.
func (s *EventState) dropPartial(agent string) {
	delete(s.partials, agent)
	delete(s.streaming, agent)
}

// clearAllPartials ends every live partial: the run is over, so nothing is
// still streaming.
func (s *EventState) clearAllPartials() {
	clear(s.partials)
	clear(s.streaming)
}

// agent returns (creating on demand) the state for name. Agents can show up in
// events before their agent_started line on a resumed log.
func (s *EventState) agent(name string, now time.Time) *AgentState {
	if name == "" {
		name = "engine"
	}
	if a, ok := s.agents[name]; ok {
		return a
	}
	kind, label := agentIdentity(name, "")
	a := &AgentState{
		Name:       name,
		Kind:       kind,
		Label:      label,
		State:      AgentCreated,
		LastToolAt: now,
		FirstSeq:   s.snap.Seq,
	}
	s.agents[name] = a
	return a
}

// removePending drops a pending decision from both the map and the arrival
// order. An id this process never saw (unknown, or already resolved) is a
// silent no-op — a duplicate decision_resolved, or one racing an optimistic
// ResolveDecision, must never panic or double-remove.
func (s *EventState) removePending(id string) {
	if id == "" {
		return
	}
	if _, ok := s.pending[id]; !ok {
		return
	}
	delete(s.pending, id)
	for i, pid := range s.pendingOrder {
		if pid == id {
			s.pendingOrder = append(s.pendingOrder[:i], s.pendingOrder[i+1:]...)
			break
		}
	}
}

// PendingDecisions returns the open approval/decision requests in arrival
// order: index 0 is the one the running screen's y/n/1..9 keys act on when
// more than one is open at once.
func (s *EventState) PendingDecisions() []PendingDecision {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]PendingDecision, 0, len(s.pendingOrder))
	for _, id := range s.pendingOrder {
		if p := s.pending[id]; p != nil {
			cp := *p
			cp.Options = append([]string(nil), p.Options...)
			out = append(out, cp)
		}
	}
	return out
}

// EngineResolved reports whether the engine's own decision_resolved event for
// id has been applied.
func (s *EventState) EngineResolved(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.engineResolved[id]
}

// ResolveDecision optimistically clears a pending decision the operator just
// answered, ahead of the engine's own decision_resolved event. The later
// event's removePending then finds nothing to remove — idempotent by
// construction, never a second notice for the same answer.
func (s *EventState) ResolveDecision(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.pending[id]; !ok {
		return
	}
	s.removePending(id)
	s.ver++
}

func (s *EventState) pushUnknown(line RawLine) {
	s.snap.Unknown = append(s.snap.Unknown, line)
	if len(s.snap.Unknown) > maxUnknownLines {
		s.snap.Unknown = s.snap.Unknown[len(s.snap.Unknown)-maxUnknownLines:]
	}
}

// MarkViewed records that agent's chat is on screen: everything appended to
// its stream so far is read. The running screen calls it while that chat is
// the viewed one, so Unread falls back to zero as the frames go by.
func (s *EventState) MarkViewed(agent string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.viewed == nil {
		s.viewed = map[string]int{}
	}
	if v, ok := s.viewed[agent]; ok && v == s.itemSeq {
		return // called every frame: an unchanged watermark must not bust the cache
	}
	s.viewed[agent] = s.itemSeq
	s.ver++
}

// Unread counts the items appended to agent's stream since it was last viewed.
func (s *EventState) Unread(agent string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.unread(agent)
}

func (s *EventState) unread(agent string) int {
	mark := s.viewed[agent]
	n := 0
	for _, it := range s.timeline {
		if it.ord >= mark && it.Agent == agent {
			n++
		}
	}
	return n
}

// Snapshot returns a copy detached from live state. It is memoized per
// mutation, so successive calls between two Applies share slices and maps:
// treat them as read-only.
func (s *EventState) Snapshot() Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.cache == nil || s.cacheVer != s.ver {
		c := s.buildSnapshot()
		s.cache, s.cacheVer = &c, s.ver
	}
	// Clone what the cache holds, so a caller mutating its copy never reaches
	// live state or the cached value. Copying slices is a memmove; the cache
	// is what skips the rebuild.
	c := s.cache
	out := *c
	out.Unread = make(map[string]int, len(c.Unread))
	for k, v := range c.Unread {
		out.Unread[k] = v
	}
	if c.Partials != nil { // nil while no agent streams: a quiet frame allocates nothing
		out.Partials = make(map[string]Partial, len(c.Partials))
		for k, v := range c.Partials {
			out.Partials[k] = v
		}
	}
	if c.Delivered != nil {
		out.Delivered = make(map[string]int, len(c.Delivered))
		for k, v := range c.Delivered {
			out.Delivered[k] = v
		}
	}
	out.Agents = append([]AgentState(nil), c.Agents...)
	out.InFlight = make([]ToolCall, len(c.InFlight))
	for i, call := range c.InFlight {
		call.Args = copyArgs(call.Args)
		out.InFlight[i] = call
	}
	out.Complete = append([]CompletedCall(nil), c.Complete...)
	out.Timeline = append([]TimelineItem(nil), c.Timeline...)
	out.Findings = append([]Finding(nil), c.Findings...)
	out.Coverage = append([]Coverage(nil), c.Coverage...)
	out.Unknown = append([]RawLine(nil), c.Unknown...)
	if !out.Finished && !out.StartedAt.IsZero() {
		out.Elapsed = time.Since(out.StartedAt) // the one time-dependent field
	}
	return out
}

func (s *EventState) buildSnapshot() Snapshot {
	out := s.snap
	out.StateID = s.id
	out.Ver = s.ver
	out.Unread = map[string]int{}
	if len(s.partials) > 0 {
		out.Partials = make(map[string]Partial, len(s.partials))
		for name, p := range s.partials {
			out.Partials[name] = p
		}
	}
	for name := range s.agents {
		if n := s.unread(name); n > 0 {
			out.Unread[name] = n
		}
	}
	out.Agents = make([]AgentState, 0, len(s.agents))
	for _, a := range s.agents {
		cp := *a
		cp.Kind, cp.Label = agentIdentity(cp.Name, cp.Role)
		out.Agents = append(out.Agents, cp)
	}
	sortAgents(out.Agents)

	out.InFlight = make([]ToolCall, 0, len(s.order))
	for _, id := range s.order {
		if call := s.inFlight[id]; call != nil {
			cp := *call
			cp.Args = copyArgs(call.Args)
			out.InFlight = append(out.InFlight, cp)
		}
	}

	out.Complete = append([]CompletedCall(nil), s.complete...)
	out.Timeline = append([]TimelineItem(nil), s.timeline...)
	out.Findings = append([]Finding(nil), s.snap.Findings...)
	out.Coverage = append([]Coverage(nil), s.snap.Coverage...)
	out.Unknown = append([]RawLine(nil), s.snap.Unknown...)

	if s.budget != nil {
		out.Cost = *s.budget
	} else {
		out.Cost = 0
		for _, a := range s.agents {
			out.Cost += a.SpentUSD
		}
	}
	if !out.Finished && !out.StartedAt.IsZero() {
		out.Elapsed = time.Since(out.StartedAt)
	}
	return out
}

// Stream returns one agent's chat stream in seq order: its messages, tool
// calls and findings, the echoes aimed at it, and the system notices that
// concern it. Derived, never stored: the timeline stays the source of truth.
func (s Snapshot) Stream(agent string, echoes []Echo) []TimelineItem {
	out := make([]TimelineItem, 0, 16)
	for _, it := range s.Timeline {
		if it.Agent == agent {
			out = append(out, it)
			continue
		}
		// Findings are run-level signal, not chatter: whatever agent filed
		// one, it surfaces in the conversation owner's chat.
		if agent == "lead" && it.Kind == ItemFinding {
			out = append(out, it)
		}
	}
	for _, e := range echoes {
		// A global echo (Agent "") is the operator addressing the run — it
		// lands in the conversation owner's stream; aimed ones in theirs.
		if e.Agent == agent || (e.Agent == "" && agent == "lead") {
			out = append(out, echoItem(e))
		}
	}
	sortSeq(out)
	return out
}

// GlobalStream returns every agent's stream merged by seq: the whole timeline
// with the operator's echoes dropped into their sequence positions.
func (s Snapshot) GlobalStream(echoes []Echo) []TimelineItem {
	out := make([]TimelineItem, 0, len(s.Timeline)+len(echoes))
	out = append(out, s.Timeline...)
	for _, e := range echoes {
		out = append(out, echoItem(e))
	}
	sortSeq(out)
	return out
}

// sortSeq orders a stream by sequence number; the stable sort keeps the
// timeline's own order for equal seqs (resumed logs, echo ties).
func sortSeq(items []TimelineItem) {
	sort.SliceStable(items, func(i, j int) bool { return items[i].Seq < items[j].Seq })
}

// Thinking is one agent's model-call gap, derived from events alone: the agent
// is active, none of ITS tools is in flight, and the elapsed clock started
// when its last settled item landed. The engine emits no model-call event, so
// this gap is the signal — a live agent with no tool executing is waiting on
// the model. Paused and finished runs hold or ended that call, so neither
// thinks.
func (s Snapshot) Thinking(agent string, now time.Time) (time.Duration, bool) {
	if s.Finished || s.Status == events.StatusPaused {
		return 0, false
	}
	var a *AgentState
	for i := range s.Agents {
		if s.Agents[i].Name == agent {
			a = &s.Agents[i]
			break
		}
	}
	if a == nil || (a.State != AgentWorking && a.State != AgentCreated) {
		return 0, false
	}
	for _, c := range s.InFlight {
		if c.Agent == agent {
			return 0, false
		}
	}
	since := a.LastMessageAt
	if since.IsZero() {
		since = a.LastToolAt
	}
	if since.IsZero() {
		since = s.StartedAt
	}
	if since.IsZero() {
		return 0, false
	}
	d := now.Sub(since)
	if d < 0 {
		d = 0
	}
	return d, true
}

// FindingCounts returns findings grouped by severity, highest first. Severity
// words come from the engine as-is; unknown words sort last rather than being
// hidden.
func (s Snapshot) FindingCounts() []SeverityCount {
	counts := map[string]int{}
	for _, f := range s.Findings {
		counts[f.Severity]++
	}
	return sortSevCounts(counts)
}

// sortSevCounts orders severity buckets worst-first (critical, high, medium,
// low, info, unknown last, then alphabetical) — the one order the rail footer
// and the runs rows share.
func sortSevCounts(counts map[string]int) []SeverityCount {
	rank := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
	out := make([]SeverityCount, 0, len(counts))
	for sev, n := range counts {
		out = append(out, SeverityCount{Severity: sev, Count: n})
	}
	sort.SliceStable(out, func(i, j int) bool {
		ri, oki := rank[out[i].Severity]
		rj, okj := rank[out[j].Severity]
		if oki != okj {
			return oki
		}
		if ri != rj {
			return ri < rj
		}
		return out[i].Severity < out[j].Severity
	})
	return out
}

// SeverityCount is one row of the findings footer.
type SeverityCount struct {
	Severity string
	Count    int
}

// agentIdentity maps an engine role (lead/reviewer/recon/exploit/validate/
// report/cleanup) plus engine/control pseudo-agents onto the render family and
// the phase 2 label map.
func agentIdentity(name, role string) (AgentKind, string) {
	key := strings.ToLower(strings.TrimSpace(role))
	if key == "" {
		key = strings.ToLower(strings.TrimSpace(name))
	}
	switch key {
	case "lead":
		return KindLead, "orchestrator"
	case "reviewer":
		return KindReviewer, "reviewer"
	case "engine", "control":
		return KindSystem, "system"
	case "recon", "exploit", "validate", "report", "cleanup":
		return KindWorker, key
	case "worker":
		return KindWorker, "worker"
	}
	if key == "" {
		return KindWorker, "worker"
	}
	return KindWorker, key
}

// agentStateFromStatus maps agent_finished.status from the engine onto the rail
// word the render layer colors.
func agentStateFromStatus(status string) string {
	switch status {
	case events.AgentCompleted:
		return AgentDone
	case events.AgentFailed:
		return AgentFailed
	case events.AgentExited:
		return AgentExited
	case events.AgentStale:
		return AgentStale
	case "":
		return AgentDone
	}
	return status
}

// shortModel is the last path segment of a model ref ("deepseek/deepseek-chat"
// -> "deepseek-chat"), which is what fits in a header.
func shortModel(model string) string {
	if i := strings.LastIndex(model, "/"); i >= 0 && i < len(model)-1 {
		return model[i+1:]
	}
	return model
}

func copyArgs(args map[string]any) map[string]any {
	if args == nil {
		return nil
	}
	out := make(map[string]any, len(args))
	for k, v := range args {
		out[k] = v
	}
	return out
}
