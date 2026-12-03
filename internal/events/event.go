// Package events implements the versioned NDJSON event contract (schema
// version 2) and the stdin control channel.
//
// stdout carries one WireEvent JSON object per line; logs do not go here.
// Control commands arrive on stdin as one JSON object per line. Unknown or
// malformed lines are reported as notices and ignored: they never crash a run.
package events

import "encoding/json"

// SchemaVersion is the contract version. Additive changes stay within v2;
// breaking changes bump it.
const SchemaVersion = 2

// Run statuses (run_status_changed.status and run.json lifecycle).
const (
	StatusLive      = "live"
	StatusPaused    = "paused"
	StatusStopped   = "stopped"
	StatusExitedErr = "exited_error"
	StatusStale     = "stale"
)

// Agent statuses (agent_finished.status).
const (
	AgentCompleted = "completed"
	AgentExited    = "exited"
	AgentStale     = "stale"
	AgentFailed    = "failed"
)

// RunFinished statuses. The contract whitelist is fixed; a no-model run is an
// exited_error with an explicit reason rather than a fake "completed".
const (
	FinishCompleted   = "completed"
	FinishMaxTurns    = "max_turns"
	FinishSeized      = "seized"
	FinishBudgetCap   = "budget_cap"
	FinishTextOnly    = "text_only_stop"
	FinishExitedError = "exited_error"
)

// Event is the nested payload of a WireEvent. One struct covers every event
// type: optional fields are skipped when unset, exactly as the v2 contract
// requires. Numeric fields are pointers so a meaningful zero (spent_usd: 0,
// needs_follow_up: false, ok: false) is not dropped by omitempty.
type Event struct {
	Type string `json:"type"`

	// run_started
	RunID     string `json:"run_id,omitempty"`
	Target    string `json:"target,omitempty"`
	Model     string `json:"model,omitempty"`
	Effort    string `json:"effort,omitempty"`
	StartedAt *int64 `json:"started_at,omitempty"`

	// run_status_changed, agent_finished, run_finished
	Status string `json:"status,omitempty"`
	Reason string `json:"reason,omitempty"`

	// agent_started / agent_finished / agent_message. Parent is the spawning
	// agent's name on agent_started ("" = root): additive in v2, absent in old
	// logs.
	Name   string `json:"name,omitempty"`
	Role   string `json:"role,omitempty"`
	Parent string `json:"parent,omitempty"`
	Agent  string `json:"agent,omitempty"`
	Text   string `json:"text,omitempty"`

	// tool_call / tool_result
	Tool    string         `json:"tool,omitempty"`
	Args    map[string]any `json:"args,omitempty"`
	CallID  string         `json:"call_id,omitempty"`
	OK      *bool          `json:"ok,omitempty"`
	Summary string         `json:"summary,omitempty"`

	// finding_recorded
	ID                       string   `json:"id,omitempty"`
	Title                    string   `json:"title,omitempty"`
	AgentName                string   `json:"agent_name,omitempty"`
	Severity                 string   `json:"severity,omitempty"`
	Description              string   `json:"description,omitempty"`
	Evidence                 string   `json:"evidence,omitempty"`
	POC                      string   `json:"poc,omitempty"`
	CVSSScore                *float64 `json:"cvss_score,omitempty"`
	CVSSVector               string   `json:"cvss_vector,omitempty"`
	Endpoints                []string `json:"endpoints,omitempty"`
	Remediation              string   `json:"remediation,omitempty"`
	Counterevidence          string   `json:"counterevidence,omitempty"`
	SeverityChangeConditions string   `json:"severity_change_conditions,omitempty"`
	ConfidenceRationale      string   `json:"confidence_rationale,omitempty"`
	DetectedAt               string   `json:"detected_at,omitempty"`

	// objective_met (task_done reuses FindingID, Title, Severity and Text)
	Pattern   string `json:"pattern,omitempty"`
	FindingID string `json:"finding_id,omitempty"`

	// finding_status_changed (additive v2: status lifecycle — lead/confirmed/
	// rejected, or an impact_status transition prefixed "impact:"). pursuit_started
	// and impact_proven reuse ID (finding) and Name (the worker pursuing it).
	FromStatus string `json:"from_status,omitempty"`
	ToStatus   string `json:"to_status,omitempty"`

	// scan_completed
	ExecutiveSummary  string `json:"executive_summary,omitempty"`
	Methodology       string `json:"methodology,omitempty"`
	TechnicalAnalysis string `json:"technical_analysis,omitempty"`

	// coverage_recorded
	Surface       string `json:"surface,omitempty"`
	RiskArea      string `json:"risk_area,omitempty"`
	Outcome       string `json:"outcome,omitempty"`
	NeedsFollowUp *bool  `json:"needs_follow_up,omitempty"`

	// decision_requested / decision_resolved (additive v3 operator channel: the
	// lead TurnLoop's approval/request_decision interrupt and its answer).
	// Question/Options/Default/Risk/DeadlineMS describe the open request (an
	// approval has no Options/Default; a request_decision has no Risk);
	// Decision/Scope carry the operator's answer on decision_resolved, whose
	// Agent field is who answered ("operator").
	Question   string   `json:"question,omitempty"`
	Options    []string `json:"options,omitempty"`
	Default    string   `json:"default,omitempty"`
	Risk       string   `json:"risk,omitempty"`
	DeadlineMS int64    `json:"deadline_ms,omitempty"`
	Decision   string   `json:"decision,omitempty"`
	Scope      string   `json:"scope,omitempty"`

	// instruction_delivered
	Count *int `json:"count,omitempty"`

	// usage_updated / budget_updated
	SpentUSD          *float64 `json:"spent_usd,omitempty"`
	CapUSD            *float64 `json:"cap_usd,omitempty"`
	InputTokens       *int64   `json:"input_tokens,omitempty"`
	OutputTokens      *int64   `json:"output_tokens,omitempty"`
	CachedInputTokens *int64   `json:"cached_input_tokens,omitempty"`
	CacheHitPct       *float64 `json:"cache_hit_pct,omitempty"`
	ElapsedMS         *int64   `json:"elapsed_ms,omitempty"`
	CostComplete      *bool    `json:"cost_complete,omitempty"`

	// run_finished
	Totals *Totals `json:"totals,omitempty"`
}

// Totals is the run-wide summary carried by run_finished.
type Totals struct {
	SpentUSD          float64 `json:"spent_usd"`
	InputTokens       uint64  `json:"input_tokens"`
	CachedInputTokens uint64  `json:"cached_input_tokens"`
	CacheHitPct       float64 `json:"cache_hit_pct"`
	CostComplete      *bool   `json:"cost_complete,omitempty"`
}

// Envelope is one stdout line: self-describing run + ordering around the
// event payload.
type Envelope struct {
	SchemaVersion int    `json:"schema_version"`
	RunID         string `json:"run_id"`
	Seq           uint64 `json:"seq"`
	Event         *Event `json:"event"`
}

// MarshalLine renders the envelope as one NDJSON line (no trailing newline).
func (e *Event) MarshalLine(runID string, seq uint64) ([]byte, error) {
	return json.Marshal(&Envelope{SchemaVersion: SchemaVersion, RunID: runID, Seq: seq, Event: e})
}

func f64(v float64) *float64 { return &v }
func i64(v int64) *int64     { return &v }
func boolp(v bool) *bool     { return &v }

// NewRunStarted builds the first event of a run.
func NewRunStarted(runID, target, model, effort string, startedAtMS int64) *Event {
	return &Event{Type: "run_started", RunID: runID, Target: target, Model: model, Effort: effort, StartedAt: i64(startedAtMS)}
}

// NewStatus builds run_status_changed.
func NewStatus(status string) *Event { return &Event{Type: "run_status_changed", Status: status} }

// NewAgentStarted builds agent_started. The trailing parent is optional and
// names the spawning agent ("" or absent = root); old callers and old logs
// keep working without it.
func NewAgentStarted(name, role, model string, parent ...string) *Event {
	e := &Event{Type: "agent_started", Name: name, Role: role, Model: model}
	if len(parent) > 0 {
		e.Parent = parent[0]
	}
	return e
}

// NewAgentFinished builds agent_finished.
func NewAgentFinished(name, status string) *Event {
	return &Event{Type: "agent_finished", Name: name, Status: status}
}

// NewInstructionDelivered builds instruction_delivered: a model call just read
// count queued operator messages for agent.
func NewInstructionDelivered(agent string, count int) *Event {
	return &Event{Type: "instruction_delivered", Agent: agent, Count: &count}
}

// NewAgentMessage builds agent_message.
func NewAgentMessage(agent, text string) *Event {
	return &Event{Type: "agent_message", Agent: agent, Text: text}
}

// NewAgentThought builds agent_thought: the model's reasoning trace
// (ReasoningContent) of one assistant turn, before its visible answer.
func NewAgentThought(agent, text string) *Event {
	return &Event{Type: "agent_thought", Agent: agent, Text: text}
}

// NewAgentMessageDelta builds agent_message_delta: the next piece of an
// assistant answer still streaming from the model. Text is appended to the
// agent's partial answer; the full agent_message still follows when the
// answer is complete and supersedes the partial.
func NewAgentMessageDelta(agent, text string) *Event {
	return &Event{Type: "agent_message_delta", Agent: agent, Text: text}
}

// NewAgentThoughtDelta builds agent_thought_delta: the reasoning-trace
// counterpart of agent_message_delta, superseded by agent_thought.
func NewAgentThoughtDelta(agent, text string) *Event {
	return &Event{Type: "agent_thought_delta", Agent: agent, Text: text}
}

// NewAgentStreamReset builds agent_stream_reset: discard the agent's partial
// answer and thought (the stream failed and the call is being retried, or the
// response was not shown as a message).
func NewAgentStreamReset(agent string) *Event {
	return &Event{Type: "agent_stream_reset", Agent: agent}
}

// NewToolCall builds tool_call.
func NewToolCall(agent, tool string, args map[string]any) *Event {
	return &Event{Type: "tool_call", Agent: agent, Tool: tool, Args: args}
}

// NewToolResult builds tool_result.
func NewToolResult(tool, callID string, ok bool, summary string) *Event {
	return &Event{Type: "tool_result", Tool: tool, CallID: callID, OK: boolp(ok), Summary: summary}
}

// FindingRecorded carries the fields finding_recorded needs.
type FindingRecorded struct {
	ID                       string
	Title                    string
	AgentName                string
	Severity                 string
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
}

// NewFinding builds finding_recorded.
func NewFinding(f FindingRecorded) *Event {
	return &Event{
		Type: "finding_recorded", ID: f.ID, Title: f.Title, AgentName: f.AgentName,
		Severity: f.Severity, Description: f.Description, Evidence: f.Evidence, POC: f.POC,
		CVSSScore: f.CVSSScore, CVSSVector: f.CVSSVector, Endpoints: f.Endpoints,
		Remediation: f.Remediation, Counterevidence: f.Counterevidence,
		SeverityChangeConditions: f.SeverityChangeConditions,
		ConfidenceRationale:      f.ConfidenceRationale, DetectedAt: f.DetectedAt,
	}
}

// NewObjectiveMet builds objective_met.
func NewObjectiveMet(pattern, findingID string) *Event {
	return &Event{Type: "objective_met", Pattern: pattern, FindingID: findingID}
}

// NewTaskDone builds task_done: the lead declared the operator's task
// accomplished, citing a confirmed finding (FindingID/Title/Severity) as proof;
// Text is its one-line reason.
func NewTaskDone(findingID, title, severity, reason string) *Event {
	return &Event{Type: "task_done", FindingID: findingID, Title: title, Severity: severity, Text: reason}
}

// NewFindingLeadRecorded builds finding_lead_recorded: a lead (Status=lead),
// same shape as finding_recorded, kept out of the customer-facing report
// until confirm_finding promotes it.
func NewFindingLeadRecorded(f FindingRecorded) *Event {
	e := NewFinding(f)
	e.Type = "finding_lead_recorded"
	return e
}

// NewFindingStatusChanged builds finding_status_changed: a finding's Status
// (lead/confirmed/rejected) or ImpactStatus (prefixed "impact:") transition.
func NewFindingStatusChanged(findingID, from, to string) *Event {
	return &Event{Type: "finding_status_changed", ID: findingID, FromStatus: from, ToStatus: to}
}

// NewPursuitStarted builds pursuit_started: pursue_finding handed a finding to
// a worker (ID: finding id, Name: worker name).
func NewPursuitStarted(findingID, worker string) *Event {
	return &Event{Type: "pursuit_started", ID: findingID, Name: worker}
}

// NewImpactProven builds impact_proven: pursue_finding's completion recorded
// impact_status=proven (ID: finding id, Name: worker name).
func NewImpactProven(findingID, worker string) *Event {
	return &Event{Type: "impact_proven", ID: findingID, Name: worker}
}

// NewScanCompleted builds scan_completed.
func NewScanCompleted(exec, methodology, technical string) *Event {
	return &Event{Type: "scan_completed", ExecutiveSummary: exec, Methodology: methodology, TechnicalAnalysis: technical}
}

// NewCoverage builds coverage_recorded.
func NewCoverage(surface, riskArea, outcome, evidence string, needsFollowUp bool) *Event {
	return &Event{Type: "coverage_recorded", Surface: surface, RiskArea: riskArea, Outcome: outcome, Evidence: evidence, NeedsFollowUp: boolp(needsFollowUp)}
}

// NewUsage builds usage_updated.
func NewUsage(agent string, spentUSD float64, input, output, cachedInput int64, cacheHitPct float64, elapsedMS int64) *Event {
	return &Event{
		Type: "usage_updated", Agent: agent, SpentUSD: f64(spentUSD),
		InputTokens: i64(input), OutputTokens: i64(output), CachedInputTokens: i64(cachedInput),
		CacheHitPct: f64(cacheHitPct), ElapsedMS: i64(elapsedMS),
	}
}

// NewBudget builds budget_updated.
func NewBudget(spentUSD, capUSD float64, input, cachedInput int64, costComplete *bool) *Event {
	return &Event{
		Type: "budget_updated", SpentUSD: f64(spentUSD), CapUSD: f64(capUSD),
		InputTokens: i64(input), CachedInputTokens: i64(cachedInput), CostComplete: costComplete,
	}
}

// NewDecisionResolved builds decision_resolved: a pending approval/decision
// request_id was answered. by names who answered ("operator" for the TUI).
func NewDecisionResolved(id, decision, scope, by string) *Event {
	return &Event{Type: "decision_resolved", ID: id, Decision: decision, Scope: scope, Agent: by}
}

// NewRunFinished builds the last event of a run.
func NewRunFinished(status, reason string, elapsedMS int64, totals *Totals) *Event {
	return &Event{Type: "run_finished", Status: status, Reason: reason, ElapsedMS: i64(elapsedMS), Totals: totals}
}
