package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"parrier/internal/events"
	"parrier/internal/report"
)

// lifecycle is the engine-owned run state behind the lifecycle tools. Tools
// mutate it; every mutation is persisted before it is acknowledged, and the
// same state produces the terminal artifacts.
type lifecycle struct {
	mu sync.Mutex

	record  *report.RunRecord
	target  string
	now     func() time.Time
	emit    func(*events.Event)
	persist func(findings []report.Finding, entries []report.CoverageEntry, nextFinding int) error

	// activeChildren reports workers finish_scan must refuse to run alongside;
	// the lead wires it to WorkerRegistry.InFlight. Defaults to nil (no active
	// children) when unset.
	activeChildren func() []string
	// uncollected reports finished background worker results the lead has not
	// collected with wait_for_workers yet; finish_scan refuses while any remain.
	// nil (the default) means none.
	uncollected func() int

	objectivePattern string
	objective        *regexp.Regexp
	objectiveEmitted bool
	// objectiveFindingID is the finding that satisfied the objective, kept so
	// the convergence reminder can name it.
	objectiveFindingID string
	// stopOnObjective ends the run the moment a finding matches the objective,
	// synthesizing a report and skipping the coverage/follow-up/review gates.
	stopOnObjective bool
	// stopWhenDone enables the task_done tool (set only when the run has an
	// operator instruction).
	stopWhenDone bool

	findings    []report.Finding
	nextFinding int
	coverage    []report.CoverageEntry
	// touched maps an agent to every finding id it recorded or revised. The
	// persisted finding keeps its original owner, so filtering findings by
	// AgentName misses a worker whose duplicate merged into someone else's
	// finding; this map is what the worker completion reports.
	touched map[string]map[string]bool
	// pursuits maps a finding id to the worker pursue_finding routed it to. It
	// is written after Spawn and before Invoke, so a pursuit that an interrupt
	// left open resolves to the same worker when Eino re-runs the call.
	pursuits map[string]pursuit

	// requireReview gates Finish on a passing review_scan. mutations counts
	// finding records/deletes; reviewedAt is its value when the last passing
	// review ran, so any later finding change invalidates the review.
	requireReview bool
	mutations     int
	reviewedAt    int
	reviewPassed  bool
	// coverageProfile is the opt-in class-aware coverage gate (PARRIER_COVERAGE_PROFILE).
	// Empty and "light" both mean no gate — the default stays byte-identical
	// to pre-WS6 behavior.
	coverageProfile string
	// reviewRejects counts needs_changes verdicts; after maxReviewRejects the
	// gate stops demanding a pass (the issues are already follow-up rows), so
	// a reviewer that never passes cannot hold the run until max_turns.
	reviewRejects int

	finished bool
	report   scanReport
}

type scanReport struct {
	ExecutiveSummary  string
	Methodology       string
	TechnicalAnalysis string
}

func newLifecycle(record *report.RunRecord, target string, now func() time.Time, emit func(*events.Event), persist func([]report.Finding, []report.CoverageEntry, int) error, objectivePattern string) (*lifecycle, error) {
	l := &lifecycle{
		record: record, target: target, now: now, emit: emit, persist: persist,
		activeChildren:   func() []string { return nil },
		objectivePattern: objectivePattern,
		findings:         []report.Finding{}, coverage: []report.CoverageEntry{},
		touched: map[string]map[string]bool{},
	}
	if objectivePattern != "" {
		re, err := regexp.Compile(objectivePattern)
		if err != nil {
			return nil, fmt.Errorf("invalid objective regex %q: %w", objectivePattern, err)
		}
		l.objective = re
	}
	return l, nil
}

func (l *lifecycle) stamp() string { return report.Stamp(l.now().UTC()) }

func (l *lifecycle) rfc3339() string { return l.now().UTC().Format(time.RFC3339) }

func (l *lifecycle) persistLocked() error {
	if l.persist == nil {
		return nil
	}
	findings := append([]report.Finding(nil), l.findings...)
	entries := append([]report.CoverageEntry(nil), l.coverage...)
	return l.persist(findings, entries, l.nextFinding)
}

// RestoreState rehydrates a resumed run's findings/coverage and durable next
// id. Objective satisfaction is recomputed from the restored findings; a
// previously emitted objective_met is not replayed.
func (l *lifecycle) RestoreState(findings []report.Finding, entries []report.CoverageEntry, nextFinding int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.findings = append([]report.Finding(nil), findings...)
	l.coverage = append([]report.CoverageEntry(nil), entries...)
	for i := range l.coverage {
		if l.coverage[i].OutcomeLabel == "" {
			l.coverage[i].OutcomeLabel = report.OutcomeLabel(l.coverage[i].Outcome)
		}
	}
	for _, f := range l.findings {
		if n := findingNumber(f.ID); n >= l.nextFinding {
			l.nextFinding = n
		}
	}
	if nextFinding > l.nextFinding {
		l.nextFinding = nextFinding
	}
	if l.objective != nil {
		if f, ok := l.matchLocked(); ok {
			l.objectiveEmitted = true
			l.objectiveFindingID = f.ID
		}
	}
}

// NextFinding is the next durable vuln id number (already allocated ids are
// never reused after a resume).
func (l *lifecycle) NextFinding() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.nextFinding
}

func findingNumber(id string) int {
	const prefix = "vuln-"
	if !strings.HasPrefix(id, prefix) {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimPrefix(id, prefix))
	if err != nil {
		return 0
	}
	return n
}

func (l *lifecycle) Finished() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.finished
}

// ObjectiveMatch reports the finding that satisfied the configured objective.
// It is false when no objective is configured or none has matched yet.
func (l *lifecycle) ObjectiveMatch() (string, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.objectiveEmitted || l.objectiveFindingID == "" {
		return "", false
	}
	return l.objectiveFindingID, true
}

func (l *lifecycle) Findings() []report.Finding {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]report.Finding(nil), l.findings...)
}

func (l *lifecycle) CoverageEntries() []report.CoverageEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := append([]report.CoverageEntry(nil), l.coverage...)
	for i := range out {
		out[i].PreviousOutcomes = append([]string(nil), out[i].PreviousOutcomes...)
		out[i].PreviousEvidence = append([]string(nil), out[i].PreviousEvidence...)
	}
	return out
}

// ReportBody renders the three finish_scan sections under the report-owned
// "##" headings, with model headings demoted below them.
func (l *lifecycle) ReportBody() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return report.ComposeBody(l.report.ExecutiveSummary, l.report.Methodology, l.report.TechnicalAnalysis)
}

type recordFindingArgs struct {
	ID                       string            `json:"id,omitempty" jsonschema:"description=Existing finding id to update (e.g. vuln-0001); omit to allocate a new durable id"`
	Title                    string            `json:"title,omitempty" jsonschema:"description=One-line finding title"`
	Severity                 string            `json:"severity,omitempty" jsonschema:"description=One of: informational, low, medium, high, critical"`
	Description              string            `json:"description,omitempty" jsonschema:"description=What is vulnerable; where (endpoint and parameter); root cause. 1-3 short paragraphs; lead with impact. Markdown; use ### or deeper for headings only; no emojis"`
	Evidence                 string            `json:"evidence,omitempty" jsonschema:"description=Exact request/response or command output that proves it. Put each in a fenced code block with a language tag (http; bash; json; python; text) preceded by one sentence saying what it shows. Trim to the relevant lines; redact secrets and tokens"`
	POC                      string            `json:"poc,omitempty" jsonschema:"description=Numbered reproduction steps with exact endpoints; parameters and payloads. Payloads and commands go in fenced code blocks with a language tag"`
	CVSSScore                *float64          `json:"cvss_score,omitempty" jsonschema:"description=CVSS base score, 0.0 to 10.0"`
	CVSSVector               string            `json:"cvss_vector,omitempty" jsonschema:"description=CVSS vector string"`
	CVSSBreakdown            map[string]string `json:"cvss_breakdown,omitempty" jsonschema:"description=CVSS metric breakdown"`
	Endpoint                 string            `json:"endpoint,omitempty" jsonschema:"description=Primary endpoint affected"`
	Endpoints                []string          `json:"endpoints,omitempty" jsonschema:"description=URLs or endpoints affected"`
	Remediation              string            `json:"remediation,omitempty" jsonschema:"description=Specific developer-actionable fix first; then defence-in-depth. Say how to verify the fix when useful"`
	Counterevidence          string            `json:"counterevidence,omitempty" jsonschema:"description=Evidence against exploitability, if any"`
	SeverityChangeConditions string            `json:"severity_change_conditions,omitempty" jsonschema:"description=What would change the severity"`
	ConfidenceRationale      string            `json:"confidence_rationale,omitempty" jsonschema:"description=Why the confidence level is justified"`
	DetectedAt               string            `json:"detected_at,omitempty" jsonschema:"description=RFC 3339 detection time; defaults to now"`
	Impact                   string            `json:"impact,omitempty" jsonschema:"description=Concrete attacker outcome (An attacker can ...); quantified where possible"`
	Assumptions              string            `json:"assumptions,omitempty" jsonschema:"description=Assumptions behind the finding"`
	Confidence               string            `json:"confidence,omitempty" jsonschema:"description=low | medium | high"`
	CVE                      string            `json:"cve,omitempty" jsonschema:"description=CVE id when known"`
	CWE                      string            `json:"cwe,omitempty" jsonschema:"description=CWE id or label"`
	Method                   string            `json:"method,omitempty" jsonschema:"description=HTTP method"`
	POCScriptCode            string            `json:"poc_script_code,omitempty" jsonschema:"description=Runnable code only; no prose and no code fences (the report adds them)"`
	HTTPExchangeIDs          []string          `json:"http_exchange_ids,omitempty" jsonschema:"description=Proxy exchange ids backing the evidence"`
	UpdateReason             string            `json:"update_reason,omitempty" jsonschema:"description=Why an existing finding is being revised"`
	FindingClass             string            `json:"finding_class,omitempty" jsonschema:"description=dynamic (reproduced against a live target) or static (APK artifact analysis)"`
}

var validSeverities = map[string]bool{
	"informational": true, "low": true, "medium": true, "high": true, "critical": true,
}

// RecordFinding creates or updates a confirmed finding and persists the
// artifacts before returning. Existing behavior and tests are unchanged: the
// created finding's Status stays empty, which report.Finding.EffectiveStatus
// reads as confirmed.
func (l *lifecycle) RecordFinding(agentName string, args recordFindingArgs) (string, error) {
	return l.recordFinding(agentName, args, "")
}

// RecordLead creates or updates a lead: an unconfirmed finding kept out of
// the customer-facing report (vulnerabilities.json/csv, markdown)
// until confirm_finding promotes it, or drop_lead closes it as rejected. A
// new lead that duplicates an existing finding's deterministic identity
// merges into it regardless of that finding's status, same as record_finding.
func (l *lifecycle) RecordLead(agentName string, args recordFindingArgs) (string, error) {
	return l.recordFinding(agentName, args, "lead")
}

// recordFinding is the shared create/update path for record_finding and
// record_lead. newStatus is the Status a brand-new finding is created with
// ("" for record_finding, "lead" for record_lead); it never changes the
// status of an existing finding being updated by id or merged into.
func (l *lifecycle) recordFinding(agentName string, args recordFindingArgs, newStatus string) (string, error) {
	if strings.TrimSpace(agentName) == "" {
		agentName = "lead"
	}
	severity := strings.ToLower(strings.TrimSpace(args.Severity))
	if severity != "" && !validSeverities[severity] {
		return "", fmt.Errorf("severity must be one of: informational, low, medium, high, critical")
	}
	findingClass := strings.ToLower(strings.TrimSpace(args.FindingClass))
	if findingClass != "" && findingClass != "static" && findingClass != "dynamic" {
		return "", fmt.Errorf("finding_class must be static or dynamic")
	}
	if findingClass == "" {
		findingClass = "dynamic"
	}
	if args.CVSSScore != nil {
		v := *args.CVSSScore
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > 10 {
			return "", fmt.Errorf("cvss_score must be within 0.0..10.0, got %v", v)
		}
	}
	detectedAt := ""
	if strings.TrimSpace(args.DetectedAt) != "" {
		parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(args.DetectedAt))
		if err != nil {
			return "", fmt.Errorf("detected_at must be RFC 3339: %w", err)
		}
		detectedAt = parsed.UTC().Format(time.RFC3339)
	}

	l.mu.Lock()
	oldFindings := append([]report.Finding(nil), l.findings...)
	oldNext := l.nextFinding
	var id string
	var matchedID string
	merged := false
	verb := "recorded"
	if strings.TrimSpace(args.ID) != "" {
		id = strings.TrimSpace(args.ID)
		idx := l.findingIndexLocked(id)
		if idx < 0 {
			l.mu.Unlock()
			return "", fmt.Errorf("unknown finding %q; omit id to create a new finding", id)
		}
		before := l.findings[idx]
		f := &l.findings[idx]
		if title := cleanTitle(args.Title); title != "" {
			f.Title = title
		}
		if severity != "" {
			f.Severity = severity
		}
		applyFindingFields(f, args, detectedAt)
		if f.AgentID == "" {
			f.AgentID = agentName
		}
		recordUpdateHistory(f, before, args, agentName, l.stamp())
		verb = "updated"
	} else {
		title := cleanTitle(args.Title)
		if title == "" {
			l.mu.Unlock()
			return "", fmt.Errorf("title is required for a new finding")
		}
		if severity == "" {
			l.mu.Unlock()
			return "", fmt.Errorf("severity is required for a new finding")
		}
		if detectedAt == "" {
			detectedAt = l.rfc3339()
		}
		candidate := report.Finding{
			Title: title, Severity: severity, Timestamp: report.Stamp(mustParseRFC3339(detectedAt)),
			DetectedAt: detectedAt, FindingClass: findingClass, AgentID: agentName, AgentName: agentName,
			Status: newStatus,
		}
		applyFindingFields(&candidate, args, detectedAt)
		if report.FindingDedupeKey(candidate) != "" {
			for i := range l.findings {
				if report.FindingsMatch(l.findings[i], candidate) {
					report.MergeFinding(&l.findings[i], candidate, l.stamp())
					id = l.findings[i].ID
					merged = true
					break
				}
			}
		}
		if !merged {
			l.nextFinding++
			id = fmt.Sprintf("vuln-%04d", l.nextFinding)
			candidate.ID = id
			l.findings = append(l.findings, candidate)
		} else {
			verb = "merged"
		}
	}
	if l.objective != nil && !l.objectiveEmitted {
		if f, ok := l.matchLocked(); ok {
			l.objectiveEmitted = true
			l.objectiveFindingID = f.ID
			matchedID = f.ID
		}
	}
	l.mutations++
	l.touchLocked(agentName, id)
	if i := l.findingIndexLocked(id); i >= 0 {
		l.findings[i].Reviewed = false // revised since any review
	}
	if err := l.persistLocked(); err != nil {
		l.findings, l.nextFinding = oldFindings, oldNext
		l.mu.Unlock()
		return "", err
	}
	stored := l.findByIDLocked(id)
	l.mu.Unlock()

	if stored != nil {
		if stored.EffectiveStatus() == "lead" {
			l.emitLead(*stored)
		} else {
			l.emitFinding(*stored)
		}
	}
	if matchedID != "" {
		l.emit(events.NewObjectiveMet(l.objectivePattern, matchedID))
		l.stopForObjective(matchedID)
	}
	if merged {
		return fmt.Sprintf("merged duplicate into finding %s", id), nil
	}
	return fmt.Sprintf("%s finding %s", verb, id), nil
}

var findingFieldNames = []string{
	"title", "severity", "description", "impact", "target", "technical_analysis",
	"poc_description", "poc_script_code", "evidence", "assumptions", "counterevidence",
	"confidence", "confidence_rationale", "severity_change_conditions", "cvss",
	"cvss_vector", "cvss_breakdown", "endpoint", "endpoints", "method", "cve", "cwe",
	"remediation", "http_exchange_ids",
}

func changedFindingFields(before, after report.Finding) []string {
	checks := map[string][2]any{
		"title": {before.Title, after.Title}, "severity": {before.Severity, after.Severity},
		"description": {before.Description, after.Description}, "impact": {before.Impact, after.Impact},
		"target": {before.Target, after.Target}, "technical_analysis": {before.TechnicalAnalysis, after.TechnicalAnalysis},
		"poc_description": {before.POCDescription, after.POCDescription}, "poc_script_code": {before.POCScriptCode, after.POCScriptCode},
		"evidence": {before.Evidence, after.Evidence}, "assumptions": {before.Assumptions, after.Assumptions},
		"counterevidence": {before.Counterevidence, after.Counterevidence}, "confidence": {before.Confidence, after.Confidence},
		"confidence_rationale":       {before.ConfidenceRationale, after.ConfidenceRationale},
		"severity_change_conditions": {before.SeverityChangeConditions, after.SeverityChangeConditions},
		"cvss":                       {before.CVSS, after.CVSS}, "cvss_vector": {before.CVSSVector, after.CVSSVector},
		"cvss_breakdown": {before.CVSSBreakdown, after.CVSSBreakdown}, "endpoint": {before.Endpoint, after.Endpoint},
		"endpoints": {before.Endpoints, after.Endpoints}, "method": {before.Method, after.Method},
		"cve": {before.CVE, after.CVE}, "cwe": {before.CWE, after.CWE},
		"remediation":       {before.Remediation, after.Remediation},
		"http_exchange_ids": {before.HTTPExchangeIDs, after.HTTPExchangeIDs},
	}
	var out []string
	for _, name := range findingFieldNames {
		if pair, ok := checks[name]; ok && !reflect.DeepEqual(pair[0], pair[1]) {
			out = append(out, name)
		}
	}
	return out
}

func recordUpdateHistory(f *report.Finding, before report.Finding, args recordFindingArgs, agentName, stamp string) {
	changed := changedFindingFields(before, *f)
	var dropped []string
	dropIfUnsupplied := func(primary, dependent, supplied string, clear func()) {
		if containsString(changed, primary) && supplied == "" && dependent != "" {
			clear()
			dropped = append(dropped, dependent)
		}
	}
	dropIfUnsupplied("severity", "severity_change_conditions", args.SeverityChangeConditions, func() { f.SeverityChangeConditions = "" })
	if containsString(changed, "cvss") && args.CVSSBreakdown == nil && before.CVSSBreakdown != nil {
		f.CVSSBreakdown = nil
		dropped = append(dropped, "cvss_breakdown")
	}
	dropIfUnsupplied("confidence", "confidence_rationale", args.ConfidenceRationale, func() { f.ConfidenceRationale = "" })
	if len(changed) == 0 && len(dropped) == 0 {
		return
	}
	sort.Strings(changed)
	sort.Strings(dropped)
	reason := strings.TrimSpace(args.UpdateReason)
	if len(reason) > 500 {
		reason = reason[:500]
	}
	entry := report.UpdateEntry{
		Timestamp: stamp, Fields: changed, DroppedFields: dropped,
		Reason: reason, AgentName: agentName,
	}
	if before.Severity != "" && containsString(changed, "severity") {
		entry.PreviousSeverity = before.Severity
	}
	if before.CVSS != nil && containsString(changed, "cvss") {
		entry.PreviousCVSS = *before.CVSS
	}
	if before.Confidence != "" && containsString(changed, "confidence") {
		entry.PreviousConfidence = before.Confidence
	}
	f.UpdateHistory = append(f.UpdateHistory, entry)
	f.UpdatedAt = stamp
}

func containsString(items []string, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}

func applyFindingFields(f *report.Finding, args recordFindingArgs, detectedAt string) {
	if detectedAt != "" {
		f.DetectedAt = detectedAt
		f.Timestamp = report.Stamp(mustParseRFC3339(detectedAt))
	}
	if v := strings.TrimSpace(args.Description); v != "" {
		f.Description = v
	}
	if v := strings.TrimSpace(args.Evidence); v != "" {
		f.Evidence = v
	}
	if v := strings.TrimSpace(args.POC); v != "" {
		f.POCDescription = v
	}
	if args.CVSSScore != nil {
		v := *args.CVSSScore
		f.CVSS = &v
	}
	if v := strings.TrimSpace(args.CVSSVector); v != "" {
		f.CVSSVector = v
	}
	if v := strings.TrimSpace(args.Endpoint); v != "" {
		f.Endpoint = v
	}
	if len(args.Endpoints) > 0 {
		f.Endpoints = append([]string(nil), args.Endpoints...)
		if f.Endpoint == "" {
			f.Endpoint = args.Endpoints[0]
		}
	}
	if v := strings.TrimSpace(args.Remediation); v != "" {
		f.Remediation = v
	}
	if v := strings.TrimSpace(args.Counterevidence); v != "" {
		f.Counterevidence = v
	}
	if v := strings.TrimSpace(args.SeverityChangeConditions); v != "" {
		f.SeverityChangeConditions = v
	}
	if v := strings.TrimSpace(args.ConfidenceRationale); v != "" {
		f.ConfidenceRationale = v
	}
	if v := strings.TrimSpace(args.Impact); v != "" {
		f.Impact = v
	}
	if v := strings.TrimSpace(args.Assumptions); v != "" {
		f.Assumptions = v
	}
	if v := strings.TrimSpace(args.Confidence); v != "" {
		f.Confidence = strings.ToLower(v)
	}
	if v := strings.TrimSpace(args.CVE); v != "" {
		f.CVE = v
	}
	if v := strings.TrimSpace(args.CWE); v != "" {
		f.CWE = v
	}
	if v := strings.TrimSpace(args.Method); v != "" {
		f.Method = v
	}
	if v := strings.TrimSpace(args.POCScriptCode); v != "" {
		f.POCScriptCode = v
	}
	if v := strings.ToLower(strings.TrimSpace(args.FindingClass)); v == "static" || v == "dynamic" {
		f.FindingClass = v
	}
	if args.CVSSBreakdown != nil {
		f.CVSSBreakdown = args.CVSSBreakdown
	}
	if len(args.HTTPExchangeIDs) > 0 {
		f.HTTPExchangeIDs = append([]string(nil), args.HTTPExchangeIDs...)
	}
}

func mustParseRFC3339(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Now().UTC()
	}
	return t
}

func (l *lifecycle) touchLocked(agent, id string) {
	if agent == "" || id == "" {
		return
	}
	if l.touched[agent] == nil {
		l.touched[agent] = map[string]bool{}
	}
	l.touched[agent][id] = true
}

// FindingIDsForAgent returns the still-existing findings this agent recorded
// or revised, including duplicates it merged into another agent's finding.
func (l *lifecycle) FindingIDsForAgent(agent string) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]string, 0, len(l.touched[agent]))
	for id := range l.touched[agent] {
		if l.findingIndexLocked(id) >= 0 {
			out = append(out, id)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := findingNumber(out[i]), findingNumber(out[j])
		if a != b {
			return a < b
		}
		return out[i] < out[j]
	})
	return out
}

func (l *lifecycle) findingIndexLocked(id string) int {
	for i := range l.findings {
		if l.findings[i].ID == id {
			return i
		}
	}
	return -1
}

func (l *lifecycle) findByIDLocked(id string) *report.Finding {
	if i := l.findingIndexLocked(id); i >= 0 {
		f := l.findings[i]
		return &f
	}
	return nil
}

// DeleteFinding removes a finding and rewrites artifacts. The next allocation
// still advances, so an id is never reused.
func (l *lifecycle) DeleteFinding(agentName, id, reason string) (string, error) {
	if strings.TrimSpace(agentName) == "" {
		agentName = "lead"
	}
	id = strings.TrimSpace(id)
	l.mu.Lock()
	idx := l.findingIndexLocked(id)
	if idx < 0 {
		l.mu.Unlock()
		return "", fmt.Errorf("unknown finding %q", id)
	}
	old := append([]report.Finding(nil), l.findings...)
	removed := l.findings[idx]
	oldDeleted := append([]report.DeletedVulnerabilityReport(nil), l.record.DeletedVulnerabilityReports...)
	l.findings = append(l.findings[:idx], l.findings[idx+1:]...)
	reason = strings.TrimSpace(reason)
	if len(reason) > 500 {
		reason = reason[:500]
	}
	l.record.DeletedVulnerabilityReports = append(l.record.DeletedVulnerabilityReports, report.DeletedVulnerabilityReport{
		ID: removed.ID, Title: removed.Title, Severity: removed.Severity,
		FiledAt: removed.Timestamp, FiledByAgentID: removed.AgentID, DeletedAt: l.stamp(),
		Reason: reason, AgentID: agentName, AgentName: agentName,
	})
	if err := l.persistLocked(); err != nil {
		l.findings = old
		l.record.DeletedVulnerabilityReports = oldDeleted
		l.mu.Unlock()
		return "", err
	}
	l.mutations++
	l.mu.Unlock()
	return fmt.Sprintf("deleted finding %s", id), nil
}

func (l *lifecycle) emitFinding(f report.Finding) {
	l.emit(events.NewFinding(events.FindingRecorded{
		ID: f.ID, Title: f.Title, AgentName: f.AgentName, Severity: f.Severity,
		Description: f.Description, Evidence: f.Evidence, POC: f.POCDescription,
		CVSSScore: f.CVSS, CVSSVector: f.CVSSVector, Endpoints: f.Endpoints,
		Remediation: f.Remediation, Counterevidence: f.Counterevidence,
		SeverityChangeConditions: f.SeverityChangeConditions,
		ConfidenceRationale:      f.ConfidenceRationale, DetectedAt: f.DetectedAt,
	}))
}

func (l *lifecycle) emitLead(f report.Finding) {
	l.emit(events.NewFindingLeadRecorded(events.FindingRecorded{
		ID: f.ID, Title: f.Title, AgentName: f.AgentName, Severity: f.Severity,
		Description: f.Description, Evidence: f.Evidence, POC: f.POCDescription,
		CVSSScore: f.CVSS, CVSSVector: f.CVSSVector, Endpoints: f.Endpoints,
		Remediation: f.Remediation, Counterevidence: f.Counterevidence,
		SeverityChangeConditions: f.SeverityChangeConditions,
		ConfidenceRationale:      f.ConfidenceRationale, DetectedAt: f.DetectedAt,
	}))
}

// ConfirmedFindings returns every finding whose EffectiveStatus is confirmed
// — the customer-facing set: vulnerabilities.json/csv, markdown and
// the exit code are built from this, never from Findings().
func (l *lifecycle) ConfirmedFindings() []report.Finding {
	l.mu.Lock()
	defer l.mu.Unlock()
	return confirmedFindingsOf(l.findings)
}

// LeadFindings returns every currently open lead (Status == "lead"), the
// leads.json audit trail. A confirmed or rejected finding is never in it.
func (l *lifecycle) LeadFindings() []report.Finding {
	l.mu.Lock()
	defer l.mu.Unlock()
	return leadFindingsOf(l.findings)
}

// confirmedFindingsOf and leadFindingsOf filter a findings slice by
// EffectiveStatus. They are package-level (not lifecycle methods) so
// run.go's persist/finalize closures can apply the same split to a slice
// they already hold, without re-locking the lifecycle.
func confirmedFindingsOf(findings []report.Finding) []report.Finding {
	out := make([]report.Finding, 0, len(findings))
	for _, f := range findings {
		if f.EffectiveStatus() == "confirmed" {
			out = append(out, f)
		}
	}
	return out
}

func leadFindingsOf(findings []report.Finding) []report.Finding {
	out := make([]report.Finding, 0, len(findings))
	for _, f := range findings {
		if f.EffectiveStatus() == "lead" {
			out = append(out, f)
		}
	}
	return out
}

// FindByID returns a copy of one finding (any status), or nil.
func (l *lifecycle) FindByID(id string) *report.Finding {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.findByIDLocked(id)
}

// OwnerOfFinding returns a worker (never "lead") that recorded or revised
// the finding, for pursue_finding to hand the follow-up to. False when no
// worker has touched it (the lead itself may have, which pursue_finding
// handles by spawning a fresh validate worker instead).
func (l *lifecycle) OwnerOfFinding(id string) (string, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for agent, ids := range l.touched {
		if agent == "lead" {
			continue
		}
		if ids[id] {
			return agent, true
		}
	}
	return "", false
}

// pursuit is one finding's pursue_finding routing. open is true from the moment
// the worker is recorded until its invocation returns without an interrupt.
type pursuit struct {
	worker string
	open   bool
}

// pursuitOf returns the pursuit recorded for a finding, if any.
func (l *lifecycle) pursuitOf(id string) (pursuit, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	p, ok := l.pursuits[id]
	return p, ok
}

// setPursuit records (or updates) the pursuit for a finding.
func (l *lifecycle) setPursuit(id string, p pursuit) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.pursuits == nil {
		l.pursuits = map[string]pursuit{}
	}
	l.pursuits[id] = p
}

// confirmFindingArgs is confirm_finding's payload: it upgrades an open lead
// to a confirmed finding with reproduction evidence.
type confirmFindingArgs struct {
	ID              string `json:"id" jsonschema:"description=Lead finding id to confirm, e.g. vuln-0001"`
	Evidence        string `json:"evidence" jsonschema:"description=Reproduction evidence; required. Fenced code blocks with a language tag for requests; responses and output; secrets redacted"`
	ValidatedBy     string `json:"validated_by,omitempty" jsonschema:"description=Who or what validated this (agent name, tool, method)"`
	ReproTranscript string `json:"repro_transcript,omitempty" jsonschema:"description=Transcript or steps that reproduced the issue"`
}

// ConfirmFinding upgrades an open lead to confirmed. It refuses an unknown
// id, empty evidence, or a finding that is not currently an open lead
// (already confirmed or rejected). A medium+ finding starts with
// ImpactStatus unproven unless already set.
func (l *lifecycle) ConfirmFinding(agentName string, args confirmFindingArgs) (string, error) {
	id := strings.TrimSpace(args.ID)
	evidence := strings.TrimSpace(args.Evidence)
	if id == "" {
		return "", fmt.Errorf("id is required")
	}
	if evidence == "" {
		return "", fmt.Errorf("evidence is required to confirm a finding")
	}
	l.mu.Lock()
	idx := l.findingIndexLocked(id)
	if idx < 0 {
		l.mu.Unlock()
		return "", fmt.Errorf("unknown finding %q", id)
	}
	if status := l.findings[idx].EffectiveStatus(); status != "lead" {
		l.mu.Unlock()
		return "", fmt.Errorf("finding %q is not an open lead (status=%s)", id, status)
	}
	old := l.findings[idx]
	stamp := l.stamp()
	f := &l.findings[idx]
	f.Status = "confirmed"
	if f.Evidence == "" {
		f.Evidence = evidence
	} else if !strings.Contains(f.Evidence, evidence) {
		f.Evidence = strings.TrimRight(f.Evidence, "\n") + "\n\n" + evidence
	}
	if v := strings.TrimSpace(args.ValidatedBy); v != "" {
		f.ValidatedBy = v
	}
	if v := strings.TrimSpace(args.ReproTranscript); v != "" {
		f.ReproTranscript = v
	}
	if report.MediumOrAbove(f.Severity) && f.ImpactStatus == "" {
		f.ImpactStatus = "unproven"
	}
	f.UpdatedAt = stamp
	f.UpdateHistory = append(f.UpdateHistory, report.UpdateEntry{
		Timestamp: stamp, Fields: []string{"status"}, Reason: "confirmed from lead", AgentName: agentName,
	})
	l.mutations++
	l.touchLocked(agentName, id)
	if err := l.persistLocked(); err != nil {
		l.findings[idx] = old
		l.mu.Unlock()
		return "", err
	}
	stored := l.findings[idx]
	l.mu.Unlock()

	l.emitFinding(stored)
	l.emit(events.NewFindingStatusChanged(id, "lead", "confirmed"))
	return fmt.Sprintf("confirmed finding %s", id), nil
}

// recordImpactArgs is record_impact's payload.
type recordImpactArgs struct {
	FindingID      string   `json:"finding_id" jsonschema:"description=Finding id, e.g. vuln-0001"`
	Status         string   `json:"status" jsonschema:"description=proven or not_exploitable"`
	Evidence       string   `json:"evidence,omitempty" jsonschema:"description=Evidence backing the impact status; required for not_exploitable"`
	EscalationPath []string `json:"escalation_path,omitempty" jsonschema:"description=Steps or chain that would raise this finding's severity"`
	Capabilities   []string `json:"capabilities,omitempty" jsonschema:"description=Capabilities this finding grants: READ, WRITE, EXEC, SSRF, AUTHZ, CRED, INFO"`
}

// RecordImpact sets a finding's ImpactStatus to proven or not_exploitable.
// Both statuses require evidence: "proven" without a reproduction is exactly
// the unsupported severity claim the finish gate exists to stop, and
// not_exploitable without a ruled-out attempt is guessing.
func (l *lifecycle) RecordImpact(agentName string, args recordImpactArgs) (string, error) {
	id := strings.TrimSpace(args.FindingID)
	status := strings.ToLower(strings.TrimSpace(args.Status))
	if id == "" {
		return "", fmt.Errorf("finding_id is required")
	}
	if status != "proven" && status != "not_exploitable" {
		return "", fmt.Errorf("status must be proven or not_exploitable")
	}
	evidence := strings.TrimSpace(args.Evidence)
	if evidence == "" {
		return "", fmt.Errorf("evidence is required to record impact (proven or not_exploitable)")
	}
	l.mu.Lock()
	idx := l.findingIndexLocked(id)
	if idx < 0 {
		l.mu.Unlock()
		return "", fmt.Errorf("unknown finding %q", id)
	}
	old := l.findings[idx]
	stamp := l.stamp()
	f := &l.findings[idx]
	before := f.ImpactStatus
	f.ImpactStatus = status
	if evidence != "" {
		if f.Impact == "" {
			f.Impact = evidence
		} else if !strings.Contains(f.Impact, evidence) {
			f.Impact = strings.TrimRight(f.Impact, "\n") + "\n\n" + evidence
		}
	}
	if len(args.EscalationPath) > 0 {
		f.EscalationPath = append([]string(nil), args.EscalationPath...)
	}
	if len(args.Capabilities) > 0 {
		f.Capabilities = append([]string(nil), args.Capabilities...)
	}
	f.UpdatedAt = stamp
	f.UpdateHistory = append(f.UpdateHistory, report.UpdateEntry{
		Timestamp: stamp, Fields: []string{"impact_status"}, AgentName: agentName,
	})
	l.mutations++
	l.touchLocked(agentName, id)
	if err := l.persistLocked(); err != nil {
		l.findings[idx] = old
		l.mu.Unlock()
		return "", err
	}
	l.mu.Unlock()

	// Only the dedicated transition event fires here: the finding's
	// confirmed-ness did not change, so re-emitting finding_recorded would be
	// noise a consumer would have to de-duplicate.
	if before != status {
		l.emit(events.NewFindingStatusChanged(id, "impact:"+before, "impact:"+status))
	}
	return fmt.Sprintf("recorded impact %s for finding %s", status, id), nil
}

// DropLead closes an open lead as rejected. It refuses an unknown id, an
// empty reason, or a finding that is not currently an open lead.
func (l *lifecycle) DropLead(agentName, id, reason string) (string, error) {
	id = strings.TrimSpace(id)
	reason = strings.TrimSpace(reason)
	if id == "" {
		return "", fmt.Errorf("id is required")
	}
	if reason == "" {
		return "", fmt.Errorf("reason is required to drop a lead")
	}
	l.mu.Lock()
	idx := l.findingIndexLocked(id)
	if idx < 0 {
		l.mu.Unlock()
		return "", fmt.Errorf("unknown finding %q", id)
	}
	if status := l.findings[idx].EffectiveStatus(); status != "lead" {
		l.mu.Unlock()
		return "", fmt.Errorf("finding %q is not an open lead (status=%s)", id, status)
	}
	old := l.findings[idx]
	stamp := l.stamp()
	f := &l.findings[idx]
	f.Status = "rejected"
	f.UpdatedAt = stamp
	f.UpdateHistory = append(f.UpdateHistory, report.UpdateEntry{
		Timestamp: stamp, Fields: []string{"status"}, Reason: reason, AgentName: agentName,
	})
	l.mutations++
	l.touchLocked(agentName, id)
	if err := l.persistLocked(); err != nil {
		l.findings[idx] = old
		l.mu.Unlock()
		return "", err
	}
	l.mu.Unlock()

	l.emit(events.NewFindingStatusChanged(id, "lead", "rejected"))
	return fmt.Sprintf("dropped lead %s: %s", id, reason), nil
}

// RecordValidation appends a deterministic HTTP reproduction transcript to a
// finding (validate_finding's completion, reproduced or not) and persists it.
// It sets ValidatedBy and appends to ReproTranscript only — Status,
// ImpactStatus and Severity are never touched here; confirm_finding and
// record_impact remain the only way to change those.
func (l *lifecycle) RecordValidation(id, by, transcript string, reproduced bool) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("id is required")
	}
	by = strings.TrimSpace(by)
	if by == "" {
		by = "validator"
	}
	l.mu.Lock()
	idx := l.findingIndexLocked(id)
	if idx < 0 {
		l.mu.Unlock()
		return fmt.Errorf("unknown finding %q", id)
	}
	old := l.findings[idx]
	stamp := l.stamp()
	f := &l.findings[idx]
	f.ValidatedBy = by
	if f.ReproTranscript == "" {
		f.ReproTranscript = transcript
	} else if !strings.Contains(f.ReproTranscript, transcript) {
		f.ReproTranscript = strings.TrimRight(f.ReproTranscript, "\n") + "\n\n" + transcript
	}
	f.UpdatedAt = stamp
	f.UpdateHistory = append(f.UpdateHistory, report.UpdateEntry{
		Timestamp: stamp, Fields: []string{"validated_by", "repro_transcript"},
		Reason: fmt.Sprintf("validate_finding reproduced=%t", reproduced), AgentName: by,
	})
	if err := l.persistLocked(); err != nil {
		l.findings[idx] = old
		l.mu.Unlock()
		return err
	}
	l.mu.Unlock()
	return nil
}

// matchLocked returns the first current finding matching the objective regex.
func (l *lifecycle) matchLocked() (report.Finding, bool) {
	if l.objective == nil {
		return report.Finding{}, false
	}
	for _, f := range l.findings {
		for _, s := range []string{f.ID, f.Title, f.Description, f.Evidence, f.POCDescription} {
			if l.objective.MatchString(s) {
				return f, true
			}
		}
	}
	return report.Finding{}, false
}

var coverageOutcomes = map[string]bool{
	"reported": true, "no_issue_found": true, "ruled_out": true,
	"not_applicable": true, "needs_follow_up": true,
}

var coverageAliases = map[string]string{
	"validated": "reported", "clean": "no_issue_found", "blocked": "needs_follow_up",
	"open_proof_gap": "needs_follow_up",
}

var coverageEvidenceRequired = map[string]bool{
	"no_issue_found": true, "ruled_out": true, "not_applicable": true, "needs_follow_up": true,
}

type recordCoverageArgs struct {
	ID            string `json:"id,omitempty" jsonschema:"description=Optional 8-hex id of an open needs_follow_up row (shown in RUN STATE and the finish_scan refusal); closes that row without retyping surface/risk_area. New evidence is still required"`
	Surface       string `json:"surface" jsonschema:"description=What you reviewed: endpoint, route, parameter, file, component, or host"`
	RiskArea      string `json:"risk_area" jsonschema:"description=What you were testing it for, e.g. SQL injection"`
	Outcome       string `json:"outcome" jsonschema:"description=One of: reported, no_issue_found, ruled_out, not_applicable, needs_follow_up"`
	Evidence      string `json:"evidence,omitempty" jsonschema:"description=How you know; required for every outcome except reported"`
	NeedsFollowUp *bool  `json:"needs_follow_up,omitempty" jsonschema:"description=Use outcome needs_follow_up instead; a mismatched flag is refused"`
	VulnClass     string `json:"vuln_class,omitempty" jsonschema:"description=Vulnerability class this result is for, e.g. CWE-89, OWASP-A01, SSRF, IDOR; free text, normalized (trimmed, whitespace collapsed)"`
	Identity      string `json:"identity,omitempty" jsonschema:"description=Role/tenant/session this was tested as, e.g. user-a, admin, tenant-b"`
	Depth         string `json:"depth,omitempty" jsonschema:"description=How far testing went: probe (checked), exploit (attempted), or chain (combined with another finding); defaults to probe, unknown values are refused"`
}

var coverageDepths = map[string]bool{"probe": true, "exploit": true, "chain": true}

// normalizeVulnClass trims and collapses whitespace in a free-text vuln
// class label. It does not enforce a fixed taxonomy: CWE-89, OWASP-A01, and
// free text like "SSRF" are all accepted as-is, only tidied.
// vulnClassAliases maps the synonyms models actually write to the canonical
// coverage-profile labels. The profile gate compares canonical labels; without
// this an agent that writes "IDOR" or "SQLi" would be told it never tested
// authz/IDOR or injection even though it did.
var vulnClassAliases = map[string]string{
	"idor": "authz/IDOR", "bola": "authz/IDOR", "authz": "authz/IDOR",
	"authorization": "authz/IDOR", "access control": "authz/IDOR",
	"broken object level authorization": "authz/IDOR",
	"sqli":                              "injection", "sql injection": "injection", "sql": "injection",
	"command injection": "injection", "os command injection": "injection",
	"ssti": "injection", "template injection": "injection", "xxe": "injection",
	"xss": "XSS", "cross site scripting": "XSS", "cross-site scripting": "XSS",
	"ssrf":        "SSRF",
	"file upload": "upload", "unrestricted upload": "upload",
	"deserialize": "deserialization", "insecure deserialization": "deserialization",
	"jwt": "JWT/session", "session": "JWT/session", "session management": "JWT/session",
	"authentication": "JWT/session", "authn": "JWT/session",
	"graphql":        "GraphQL",
	"race condition": "race", "toctou": "race",
	"logic": "business logic", "business-logic": "business logic",
	"information disclosure": "info leak", "info disclosure": "info leak",
	"information leak": "info leak",
}

func normalizeVulnClass(raw string) string {
	clean := strings.Join(strings.Fields(raw), " ")
	if clean == "" {
		return ""
	}
	key := strings.ToLower(clean)
	if canonical, ok := vulnClassAliases[key]; ok {
		return canonical
	}
	for _, canonical := range canonicalVulnClasses {
		if strings.EqualFold(canonical, clean) {
			return canonical
		}
	}
	return clean
}

// normalizeCoverageDepth defaults empty to "probe" and rejects anything else
// unknown. Returns "" with an error message on rejection.
func normalizeCoverageDepth(raw string) (string, error) {
	depth := strings.ToLower(strings.TrimSpace(raw))
	if depth == "" {
		return "probe", nil
	}
	if !coverageDepths[depth] {
		return "", fmt.Errorf("invalid depth %q; must be one of: probe, exploit, chain", raw)
	}
	return depth, nil
}

// RecordCoverage records or revises one surface/risk row and persists it.
// Re-recording the same pair updates the row and keeps the previous outcome
// as history (one row per surface + risk area).
// coverageIndexLocked finds the row a record should update. Legacy callers that
// omit class/identity keep the old surface+risk_area behavior. A class/identity
// caller first matches the full matrix key, then upgrades a row that is still
// empty on those fields (closing a reviewer gap row), and otherwise creates a
// new row so one surface can carry several classes/identities independently.
func (l *lifecycle) coverageIndexLocked(surface, riskArea, vulnClass, identity string) int {
	exact, empty, legacy := -1, -1, -1
	for i := range l.coverage {
		e := &l.coverage[i]
		if !strings.EqualFold(e.Surface, surface) || !strings.EqualFold(e.RiskArea, riskArea) {
			continue
		}
		switch {
		case vulnClass == "" && identity == "":
			legacy = i
		case vulnClass != "" && identity == "":
			// Class-only update: match the class row regardless of identity.
			if strings.EqualFold(e.VulnClass, vulnClass) {
				exact = i
			} else if e.VulnClass == "" && empty < 0 {
				empty = i
			}
		case vulnClass == "" && identity != "":
			// Identity-only update: match the identity row regardless of class.
			if strings.EqualFold(e.Identity, identity) {
				exact = i
			} else if e.Identity == "" && empty < 0 {
				empty = i
			}
		default:
			if strings.EqualFold(e.VulnClass, vulnClass) && strings.EqualFold(e.Identity, identity) {
				exact = i
			} else if e.VulnClass == "" && e.Identity == "" && empty < 0 {
				empty = i
			}
		}
		if exact >= 0 {
			break
		}
	}
	if exact >= 0 {
		return exact
	}
	if vulnClass == "" && identity == "" {
		return legacy
	}
	return empty
}

func (l *lifecycle) RecordCoverage(agentName string, args recordCoverageArgs) (string, error) {
	if strings.TrimSpace(agentName) == "" {
		agentName = "lead"
	}
	surface := strings.TrimSpace(args.Surface)
	riskArea := strings.TrimSpace(args.RiskArea)
	outcome := normalizeCoverageOutcome(args.Outcome)
	args.ID = strings.ToLower(strings.TrimSpace(args.ID))
	if args.ID != "" && surface == "" && riskArea == "" {
		surface, riskArea = "(by id)", "(by id)" // placeholders; replaced from the row below
	}
	if surface == "" {
		return "", fmt.Errorf("surface cannot be empty - name the endpoint, route, file, or component")
	}
	if riskArea == "" {
		return "", fmt.Errorf("risk_area cannot be empty - name what you were testing for")
	}
	if outcome == "" {
		return "", fmt.Errorf("invalid outcome %q; must be one of: reported, no_issue_found, ruled_out, not_applicable, needs_follow_up", args.Outcome)
	}
	needsFollowUp := outcome == "needs_follow_up"
	if args.NeedsFollowUp != nil && *args.NeedsFollowUp != needsFollowUp {
		return "", fmt.Errorf("needs_follow_up must match outcome %q; use outcome needs_follow_up instead of a separate flag", outcome)
	}
	evidence := strings.TrimSpace(args.Evidence)
	if coverageEvidenceRequired[outcome] && evidence == "" {
		return "", fmt.Errorf("evidence is required for outcome %q - name the specific control, why it does not apply, or what is still missing", outcome)
	}
	vulnClass := normalizeVulnClass(args.VulnClass)
	identity := strings.TrimSpace(args.Identity)
	depth, err := normalizeCoverageDepth(args.Depth)
	if err != nil {
		return "", err
	}

	l.mu.Lock()
	old := append([]report.CoverageEntry(nil), l.coverage...)
	now := l.stamp()
	idx := -1
	if args.ID != "" {
		for i, e := range l.coverage {
			if e.Outcome == "needs_follow_up" && openItemID(e) == args.ID {
				idx = i
				surface, riskArea = e.Surface, e.RiskArea
				break
			}
		}
		if idx < 0 {
			l.mu.Unlock()
			return "", fmt.Errorf("no open needs_follow_up row has id %q — copy an id from RUN STATE or the finish_scan refusal", args.ID)
		}
	} else {
		idx = l.coverageIndexLocked(surface, riskArea, vulnClass, identity)
	}
	if idx >= 0 {
		entry := &l.coverage[idx]
		// Closing an open follow-up as "reported" must be backed by a finding,
		// or reported becomes the evidence-free way past the finish gate.
		if entry.Outcome == "needs_follow_up" && outcome == "reported" && len(l.findings) == 0 {
			l.mu.Unlock()
			return "", fmt.Errorf("refused: %q is needs_follow_up — closing it as reported needs a recorded finding; file it with record_finding first", surface)
		}
		if entry.Outcome == "needs_follow_up" && !needsFollowUp && (evidence == "" || evidenceKey(entry.Evidence) == evidenceKey(evidence)) {
			l.mu.Unlock()
			return "", fmt.Errorf("refused: %q is needs_follow_up and your evidence is missing or unchanged — test it (or spawn a worker) and record what you found; only a surface that truly cannot be tested may close, with the reason as new evidence", surface)
		}
		entry.PreviousOutcomes = append(entry.PreviousOutcomes, entry.Outcome)
		if entry.Evidence != "" {
			entry.PreviousEvidence = append(entry.PreviousEvidence, entry.Evidence)
		}
		entry.Outcome = outcome
		entry.OutcomeLabel = report.OutcomeLabel(outcome)
		entry.Evidence = evidence
		// Optional matrix fields are only overwritten when supplied: a legacy
		// re-close that omits class/identity/depth must not erase the matrix
		// data already recorded on the row.
		if vulnClass != "" {
			entry.VulnClass = vulnClass
		}
		if identity != "" {
			entry.Identity = identity
		}
		if strings.TrimSpace(args.Depth) != "" {
			entry.Depth = depth
		}
		entry.UpdatedAt = now
	} else {
		l.coverage = append(l.coverage, report.CoverageEntry{
			Surface: surface, RiskArea: riskArea, Outcome: outcome,
			OutcomeLabel: report.OutcomeLabel(outcome), Evidence: evidence,
			VulnClass: vulnClass, Identity: identity, Depth: depth,
			RecordedBy: agentName, RecordedAt: now, UpdatedAt: "",
			PreviousOutcomes: []string{}, Source: "agent_reported",
		})
	}
	if err := l.persistLocked(); err != nil {
		l.coverage = old
		l.mu.Unlock()
		return "", err
	}
	l.mu.Unlock()

	l.emit(events.NewCoverage(surface, riskArea, outcome, evidence, needsFollowUp))
	return fmt.Sprintf("coverage recorded for %q (%s)", surface, outcome), nil
}

// openItemID is a short stable handle for a coverage row (first 8 hex of
// sha256(surface|risk_area), lowercased) so the lead can close an open row
// without reproducing its exact surface and risk_area text.
func openItemID(e report.CoverageEntry) string {
	sum := sha256.Sum256([]byte(strings.ToLower(e.Surface) + "|" + strings.ToLower(e.RiskArea)))
	return hex.EncodeToString(sum[:])[:8]
}

// evidenceKey reduces evidence to lowercase letters and digits so a re-close
// cannot pass as "new" by adding punctuation or whitespace. No string check
// stops a determined model; the reported-needs-a-finding rule is the backstop.
func evidenceKey(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, s)
}

func normalizeCoverageOutcome(raw string) string {
	key := strings.ToLower(strings.TrimSpace(raw))
	key = strings.ReplaceAll(key, "-", "_")
	key = strings.ReplaceAll(key, " ", "_")
	if coverageOutcomes[key] {
		return key
	}
	return coverageAliases[key]
}

type finishScanArgs struct {
	ExecutiveSummary  string `json:"executive_summary" jsonschema:"description=For non-technical leadership; rendered as GitHub Markdown in the client report. 2-4 short paragraphs in active voice; no headings; no tables; no code. Open with overall risk posture and the most important impact in business terms; name the top issues by finding ID; end with the strategic recommendation. Do not write a findings table (the report builds it)"`
	Methodology       string `json:"methodology" jsonschema:"description=Markdown list: scope tested; approach and standards (e.g. OWASP WSTG); tools used; limitations and anything not tested. Use ### or deeper for headings only; write None identified. for an empty section"`
	TechnicalAnalysis string `json:"technical_analysis" jsonschema:"description=Use ### subsections per theme or attack path (never # or ##). Chained issues as a numbered list of steps citing finding IDs. Evidence; requests and output in fenced code blocks with a language tag (http; bash; json; python; text). Tables only to compare items across the same columns. No emojis; bold sparingly. Write None identified. if there is nothing to report"`
}

// Finish validates the completion preconditions in order and, on success, marks
// the run finished with the three report sections verbatim.
func (l *lifecycle) Finish(args finishScanArgs) (string, error) {
	var children []string
	if l.activeChildren != nil {
		children = l.activeChildren()
	}
	if len(children) > 0 {
		return "", fmt.Errorf("cannot finish while %d child agent(s) are active: %s. Call wait_for_workers to collect running and finished worker results first", len(children), strings.Join(children, ", "))
	}
	if l.uncollected != nil {
		if n := l.uncollected(); n > 0 {
			return "", fmt.Errorf("cannot finish while %d worker result(s) are not yet collected. Call wait_for_workers to collect running and finished worker results first", n)
		}
	}

	l.mu.Lock()
	if l.finished {
		l.mu.Unlock()
		return "", fmt.Errorf("scan already finished")
	}
	if len(l.coverage) == 0 {
		l.mu.Unlock()
		return "", fmt.Errorf("no coverage recorded — assess the target and record_coverage each surface before finishing")
	}
	if l.objective != nil {
		if _, ok := l.matchLocked(); !ok {
			pattern := l.objectivePattern
			l.mu.Unlock()
			return "", fmt.Errorf("objective not met yet: no finding matches /%s/. Keep working — record the finding with record_finding (id/title/description/evidence/poc) once you obtain it.", pattern)
		}
	}
	var missing []string
	if strings.TrimSpace(args.ExecutiveSummary) == "" {
		missing = append(missing, "executive_summary cannot be empty")
	}
	if strings.TrimSpace(args.Methodology) == "" {
		missing = append(missing, "methodology cannot be empty")
	}
	if strings.TrimSpace(args.TechnicalAnalysis) == "" {
		missing = append(missing, "technical_analysis cannot be empty")
	}
	if len(missing) > 0 {
		l.mu.Unlock()
		return "", fmt.Errorf("Validation failed: %s", strings.Join(missing, "; "))
	}
	// The follow-up gate is ABSOLUTE: surfaces left as needs_follow_up are
	// open work the lead must not walk away from — finishing over them is a
	// superficial scan. Every finish attempt with unresolved follow-ups is
	// refused with a concrete TODO (surface, risk area, evidence) so the lead
	// spawns workers or re-closes each surface with a final outcome. There is
	// NO "second call forces it": the operator's escape is seize, never the
	// model insisting. record_coverage keeps re-evaluating, so the run
	// converges only when every surface has a final outcome.
	var pending []report.CoverageEntry
	for _, e := range l.coverage { // mu held: no locking accessor here
		if e.Outcome == "needs_follow_up" {
			pending = append(pending, e)
		}
	}
	if len(pending) > 0 {
		l.mu.Unlock()
		l.emit(events.NewAgentMessage("engine", fmt.Sprintf("finish_scan refused: %d surface(s) marked needs_follow_up — work them or re-close them; the operator's stop is seize", len(pending))))
		var b strings.Builder
		fmt.Fprintf(&b, "refused: %d surface(s) are still needs_follow_up. This is work to do, not rows to re-label. The scan is NOT done — resolve this TODO before finishing:\n", len(pending))
		for i, e := range pending {
			if i >= 20 {
				fmt.Fprintf(&b, "  … and %d more\n", len(pending)-20)
				break
			}
			fmt.Fprintf(&b, "  [ ] [%s] %s (%s) — %s\n", openItemID(e), e.Surface, e.RiskArea, e.Evidence)
		}
		b.WriteString("For each surface: spawn a worker or test it now, then record_coverage the real result (pass id=<bracketed id> to target a row without retyping it). Closing without testing is only for surfaces that truly cannot be tested, with the reason as evidence (new evidence is required; repeating the old text is refused). finish_scan only succeeds with zero needs_follow_up rows.")
		return "", errors.New(b.String())
	}
	// Recall v1: a confirmed medium+ finding with unproven impact, or an open
	// lead, is work the lead must not walk away from either — the same
	// "finish is not an escape hatch" rule the needs_follow_up gate enforces
	// above, now covering recall's two new open-work states.
	var unprovenImpact, openLeads []string
	for _, f := range l.findings { // mu held: no locking accessor here
		switch f.EffectiveStatus() {
		case "lead":
			openLeads = append(openLeads, f.ID)
		case "confirmed":
			if report.MediumOrAbove(f.Severity) && f.ImpactStatus != "proven" && f.ImpactStatus != "not_exploitable" {
				unprovenImpact = append(unprovenImpact, f.ID)
			}
		}
	}
	sort.Strings(unprovenImpact)
	sort.Strings(openLeads)
	if len(unprovenImpact) > 0 {
		l.mu.Unlock()
		return "", fmt.Errorf("refused: %d confirmed medium+ finding(s) have unproven impact: %s — pursue_finding each one or record_impact(status=not_exploitable, evidence=...) to rule it out", len(unprovenImpact), strings.Join(unprovenImpact, ", "))
	}
	if len(openLeads) > 0 {
		l.mu.Unlock()
		return "", fmt.Errorf("refused: %d lead(s) are still open: %s — confirm_finding or drop_lead each one before finishing", len(openLeads), strings.Join(openLeads, ", "))
	}
	// Coverage-profile gate (WS6, opt-in): runs after the follow-up/impact/lead
	// gates above and before the review gate below, so a profile mismatch is
	// surfaced before asking the lead to also pass review. "light" (the
	// default) and an unset profile return no gaps and this is a no-op —
	// byte-identical to pre-WS6 Finish behavior.
	if gaps := l.profileGapsLocked(); len(gaps) > 0 {
		l.mu.Unlock()
		shown := gaps
		var more int
		if len(shown) > 20 {
			more = len(shown) - 20
			shown = shown[:20]
		}
		msg := fmt.Sprintf("refused: coverage profile %q requires a row (or not_applicable with evidence) for every surface×class combo; %d missing: %s", l.coverageProfile, len(gaps), strings.Join(shown, "; "))
		if more > 0 {
			msg += fmt.Sprintf(" … and %d more", more)
		}
		msg += " — record_coverage each with vuln_class set (any outcome), or outcome=not_applicable with evidence"
		return "", errors.New(msg)
	}
	if l.reviewPending() {
		l.mu.Unlock()
		return "", fmt.Errorf("refused: review required — call review_scan (verdict pass) after your last record_finding/delete_finding, before finish_scan")
	}
	l.report = scanReport{
		ExecutiveSummary:  args.ExecutiveSummary,
		Methodology:       args.Methodology,
		TechnicalAnalysis: args.TechnicalAnalysis,
	}
	l.finished = true
	if err := l.persistLocked(); err != nil {
		l.finished = false
		l.mu.Unlock()
		return "", err
	}
	l.mu.Unlock()

	l.emit(events.NewScanCompleted(args.ExecutiveSummary, args.Methodology, args.TechnicalAnalysis))
	var b strings.Builder
	b.WriteString("scan completed — the report is persisted; make no more tool calls")
	counts := map[string]int{}
	unresolved := 0
	for _, e := range l.CoverageEntries() {
		counts[e.Outcome]++
		if e.Outcome == "needs_follow_up" {
			unresolved++
		}
	}
	parts := make([]string, 0, len(counts))
	for _, outcome := range []string{"reported", "no_issue_found", "ruled_out", "not_applicable", "needs_follow_up"} {
		if n := counts[outcome]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, outcome))
		}
	}
	if len(parts) > 0 {
		b.WriteString("\n\ncoverage outcomes: " + strings.Join(parts, ", "))
	}
	if unresolved > 0 {
		b.WriteString(fmt.Sprintf("\nwarning: %d surface(s) closed as 'needs_follow_up' and remain unresolved", unresolved))
	}
	var unreviewed []string
	for _, f := range l.Findings() {
		if !f.Reviewed {
			unreviewed = append(unreviewed, f.ID)
		}
	}
	if len(unreviewed) > 0 {
		b.WriteString("\nunreviewed findings (reviewed means read-only checked, not reproduced): " + strings.Join(unreviewed, ", "))
	}
	return b.String(), nil
}

// cleanTitle keeps a quoted target string from breaking single-line artifacts.
func cleanTitle(title string) string {
	return strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, title)), " ")
}

// SetRequireReview makes Finish demand a passing review_scan when findings exist.
func (l *lifecycle) SetRequireReview(v bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.requireReview = v
}

// SetObjectiveStop turns on hard-stop-on-objective: the run ends and writes a
// report the moment a recorded finding matches the objective pattern.
func (l *lifecycle) SetObjectiveStop(v bool) {
	l.mu.Lock()
	l.stopOnObjective = v
	l.mu.Unlock()
}

// SetStopWhenDone enables the lead's task_done tool.
func (l *lifecycle) SetStopWhenDone(v bool) {
	l.mu.Lock()
	l.stopWhenDone = v
	l.mu.Unlock()
}

// stopForObjective finishes the run on an objective match when stop-on-objective
// is set. A no-op when the flag is off or the run already finished.
func (l *lifecycle) stopForObjective(findingID string) {
	l.mu.Lock()
	if !l.stopOnObjective || l.finished {
		l.mu.Unlock()
		return
	}
	summary := fmt.Sprintf("Objective met: finding %s matched /%s/. The run stopped on the objective by design; the coverage and review gates were skipped.", findingID, l.objectivePattern)
	_ = l.finishEarlyLocked(summary, "Stop-on-objective run: testing ended as soon as a recorded finding matched the configured objective pattern. See the matching finding for its evidence and proof.")
}

// TaskDone ends the run because the lead declared the operator's task
// accomplished, citing a confirmed finding as proof. Refusals are plain errors
// the model can act on.
func (l *lifecycle) TaskDone(findingID, reason string) (string, error) {
	findingID = strings.TrimSpace(findingID)
	reason = strings.TrimSpace(reason)
	if findingID == "" {
		return "", fmt.Errorf("finding_id is required")
	}
	if reason == "" {
		return "", fmt.Errorf("reason is required: one line on how this finding accomplishes the task")
	}
	l.mu.Lock()
	if !l.stopWhenDone {
		l.mu.Unlock()
		return "", fmt.Errorf("stop-when-done is not enabled for this run; continue and finish with finish_scan")
	}
	if l.finished {
		l.mu.Unlock()
		return "", fmt.Errorf("the run is already finished")
	}
	idx := l.findingIndexLocked(findingID)
	if idx < 0 {
		l.mu.Unlock()
		return "", fmt.Errorf("unknown finding %q: cite the id of a confirmed finding", findingID)
	}
	f := l.findings[idx]
	if status := f.EffectiveStatus(); status != "confirmed" {
		l.mu.Unlock()
		return "", fmt.Errorf("finding %q is not confirmed (status=%s): confirm_finding it with reproduction evidence first, then call task_done", findingID, status)
	}
	l.mu.Unlock()

	l.emit(events.NewTaskDone(f.ID, f.Title, f.Severity, reason))

	l.mu.Lock()
	if l.finished {
		l.mu.Unlock()
		return "", fmt.Errorf("the run is already finished")
	}
	summary := fmt.Sprintf("Task accomplished: %s (finding %s: %s, %s). The run stopped when the task was done by design; the coverage and review gates were skipped.", reason, f.ID, f.Title, f.Severity)
	if err := l.finishEarlyLocked(summary, "Stop-when-done run: testing ended as soon as the lead declared the operator's task accomplished, citing a confirmed finding. See that finding for its evidence and proof."); err != nil {
		return "", err
	}
	return "Task accepted; the run is finishing.", nil
}

// finishEarlyLocked synthesizes the three report sections, marks the run
// finished, persists, and emits scan_completed: the same terminal state as
// finish_scan minus the coverage/review gates. The lead loop stops on
// Finished(); background workers unwind through the registry's Shutdown. Call
// with l.mu held; it releases it.
func (l *lifecycle) finishEarlyLocked(summary, methodology string) error {
	l.report = scanReport{ExecutiveSummary: summary, Methodology: methodology, TechnicalAnalysis: summary}
	l.finished = true
	if err := l.persistLocked(); err != nil {
		l.finished = false
		l.mu.Unlock()
		return err
	}
	l.mu.Unlock()
	l.emit(events.NewScanCompleted(l.report.ExecutiveSummary, l.report.Methodology, l.report.TechnicalAnalysis))
	return nil
}

// SetCoverageProfile sets the opt-in class-aware coverage gate. "" and
// "light" both disable the gate; any other value is assumed already
// validated by internal/config.Load (invalid values are a config error, not
// a lifecycle concern).
func (l *lifecycle) SetCoverageProfile(v string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.coverageProfile = strings.ToLower(strings.TrimSpace(v))
}

// profileClassesLocked returns the canonical classes the active coverage
// profile requires a row for, or nil when the profile is light/unset — the
// gate (Finish) and the StateBlock/nudge section both no-op on nil.
func (l *lifecycle) profileClassesLocked() []string {
	return coverageProfileClasses[l.coverageProfile]
}

// profileGapsLocked lists every surface×class combo the active profile
// requires that has no coverage row at all (any outcome, including
// not_applicable+evidence, counts as covered — see RecordCoverage's
// evidence requirement for that outcome). Surfaces are every distinct
// surface already in the coverage ledger; a surface with zero rows cannot
// exist, so this only ever flags classes missing from surfaces already
// being tested. Order is deterministic (surfaces then classes, both as
// given) for stable refusal/StateBlock text.
func (l *lifecycle) profileGapsLocked() []string {
	classes := l.profileClassesLocked()
	if len(classes) == 0 {
		return nil
	}
	var surfaces []string
	seen := map[string]bool{}
	for _, e := range l.coverage {
		key := strings.ToLower(e.Surface)
		if !seen[key] {
			seen[key] = true
			surfaces = append(surfaces, e.Surface)
		}
	}
	sort.Strings(surfaces)
	var gaps []string
	for _, surface := range surfaces {
		for _, class := range classes {
			if !l.surfaceHasClassLocked(surface, class) {
				gaps = append(gaps, fmt.Sprintf("%s — %s", surface, class))
			}
		}
	}
	return gaps
}

func (l *lifecycle) surfaceHasClassLocked(surface, class string) bool {
	wantClass := normalizeVulnClass(class)
	for _, e := range l.coverage {
		if strings.EqualFold(e.Surface, surface) && strings.EqualFold(normalizeVulnClass(e.VulnClass), wantClass) {
			return true
		}
	}
	return false
}

// RecordReview stores a review verdict. A pass marks every current finding
// reviewed (not reproduced) and satisfies the review gate until the next finding change;
// needs_changes issues become needs_follow_up rows.
func (l *lifecycle) RecordReview(v ReviewVerdict) error {
	if v.Verdict != "pass" {
		l.mu.Lock()
		l.reviewPassed = false
		l.reviewRejects++
		l.mu.Unlock()
		return l.RecordOpenItems("reviewer", "reviewer", v.Issues)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	old := append([]report.Finding(nil), l.findings...)
	for i := range l.findings {
		l.findings[i].Reviewed = true
	}
	l.reviewPassed, l.reviewedAt = true, l.mutations
	if err := l.persistLocked(); err != nil {
		l.findings, l.reviewPassed = old, false
		return err
	}
	return nil
}

const (
	maxReviewRejects = 3
	// maxOpenItemRows caps open "worker open item (...)" rows across the run
	// so multi-wave worker completions cannot snowball needs_follow_up rows.
	maxOpenItemRows = 8
)

// reviewPending reports whether Finish must still wait for a passing review.
// Callers hold l.mu.
func (l *lifecycle) reviewPending() bool {
	return l.requireReview && len(l.findings) > 0 && l.reviewRejects < maxReviewRejects &&
		!(l.reviewPassed && l.reviewedAt == l.mutations)
}

// ConfirmedCount returns the number of confirmed (non-lead) findings filed so far.
func (l *lifecycle) ConfirmedCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, f := range l.findings {
		if f.EffectiveStatus() == "confirmed" {
			n++
		}
	}
	return n
}

// RecordOpenItems turns a worker's or reviewer's unresolved items into
// needs_follow_up coverage rows so the finish gate sees them.
// Worker open items are capped at maxOpenItemRows open rows across the entire
// run (reviewer open items bypass the cap) so follow-up workers cannot snowball
// the backlog; overflow items fold into one summary row or remain in the
// worker's completion text.
func (l *lifecycle) RecordOpenItems(agentName, role string, items []string) error {
	var kept []string
	for _, item := range items {
		if item = strings.TrimSpace(item); item != "" {
			kept = append(kept, item)
		}
	}
	if len(kept) == 0 {
		return nil
	}
	budget := maxOpenItemRows
	if role != "reviewer" {
		l.mu.Lock()
		openWorker := 0
		for _, e := range l.coverage {
			if e.Outcome == "needs_follow_up" && strings.HasPrefix(e.RiskArea, "worker open item (") {
				openWorker++
			}
		}
		l.mu.Unlock()
		budget = maxOpenItemRows - openWorker
		if budget <= 0 {
			return nil
		}
	}
	if len(kept) > budget {
		rest := kept[budget-1:]
		kept = append(kept[:budget-1:budget-1],
			fmt.Sprintf("%d further open items from %s: %s", len(rest), agentName, strings.Join(rest, "; ")))
	}
	for _, item := range kept {
		surface := item
		if r := []rune(surface); len(r) > 200 {
			surface = string(r[:200])
		}
		if _, err := l.RecordCoverage(agentName, recordCoverageArgs{
			Surface: surface, RiskArea: "worker open item (" + role + ")", Outcome: "needs_follow_up",
			Evidence: "open item reported by " + agentName + ": " + item,
		}); err != nil {
			return err
		}
	}
	return nil
}

// coverageTag renders the recall-v1 coverage-matrix dimensions as a compact
// suffix for a StateBlock row, e.g. " [class=CWE-89 identity=user-a
// depth=exploit]". The default depth (probe) is not shown since every row
// carries it; only a non-empty class/identity or a non-default depth is
// worth a model's attention.
func coverageTag(e report.CoverageEntry) string {
	var parts []string
	if e.VulnClass != "" {
		parts = append(parts, "class="+e.VulnClass)
	}
	if e.Identity != "" {
		parts = append(parts, "identity="+e.Identity)
	}
	if e.Depth != "" && e.Depth != "probe" {
		parts = append(parts, "depth="+e.Depth)
	}
	if len(parts) == 0 {
		return ""
	}
	return " [" + strings.Join(parts, " ") + "]"
}

// StateBlock is a compact, deterministic summary of run state for pinning in
// the model context every turn (stable text keeps prompt caches valid).
func (l *lifecycle) StateBlock() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	clip := func(s string, n int) string {
		if r := []rune(s); len(r) > n {
			return string(r[:n]) + "…"
		}
		return s
	}
	var b strings.Builder
	b.WriteString("RUN STATE\n")
	if l.objectivePattern != "" {
		met := "unmet"
		if l.objectiveEmitted {
			met = "met"
		}
		fmt.Fprintf(&b, "objective /%s/: %s\n", clip(l.objectivePattern, 120), met)
	}
	if l.stopWhenDone {
		confirmed := 0
		for _, f := range l.findings {
			if f.EffectiveStatus() == "confirmed" {
				confirmed++
			}
		}
		if confirmed > 0 {
			b.WriteString("stop_when_done: active — if a confirmed finding below already satisfies the operator's goal, call task_done(finding_id, reason) NOW (it ends the run immediately without closing remaining needs_follow_up rows).\n")
		}
	}
	counts := map[string]int{}
	classCounts := map[string]int{}
	hasClassInfo := false
	var open []report.CoverageEntry
	for _, e := range l.coverage {
		counts[e.Outcome]++
		if e.Outcome == "needs_follow_up" {
			open = append(open, e)
		}
		if e.VulnClass != "" {
			classCounts[e.VulnClass]++
			hasClassInfo = true
		}
		if e.Identity != "" || (e.Depth != "" && e.Depth != "probe") {
			hasClassInfo = true
		}
	}
	var parts []string
	for _, o := range []string{"reported", "no_issue_found", "ruled_out", "not_applicable", "needs_follow_up"} {
		parts = append(parts, fmt.Sprintf("%s=%d", o, counts[o]))
	}
	b.WriteString("coverage: " + strings.Join(parts, " ") + "\n")
	if len(open) > 0 {
		b.WriteString("open needs_follow_up:\n")
		for i, e := range open {
			if i >= 15 {
				fmt.Fprintf(&b, "  …and %d more\n", len(open)-15)
				break
			}
			fmt.Fprintf(&b, "  - [%s] %s — %s%s\n", openItemID(e), clip(e.Surface, 90), clip(e.RiskArea, 50), coverageTag(e))
		}
	}
	// The coverage-matrix dimensions (vuln_class/identity/depth) are optional;
	// only surface this section once an agent has actually recorded one, so a
	// run that never uses them sees the same StateBlock as before.
	if hasClassInfo {
		if len(classCounts) > 0 {
			classes := make([]string, 0, len(classCounts))
			for c := range classCounts {
				classes = append(classes, c)
			}
			sort.Strings(classes)
			classParts := make([]string, 0, len(classes))
			for _, c := range classes {
				classParts = append(classParts, fmt.Sprintf("%s=%d", c, classCounts[c]))
			}
			b.WriteString("coverage classes seen: " + strings.Join(classParts, " ") + "\n")
		}
		recent := l.coverage
		if len(recent) > 8 {
			recent = recent[len(recent)-8:]
		}
		var lines []string
		for _, e := range recent {
			if tag := coverageTag(e); tag != "" {
				lines = append(lines, fmt.Sprintf("  - %s — %s (%s)%s", clip(e.Surface, 80), clip(e.RiskArea, 40), e.Outcome, tag))
			}
		}
		if len(lines) > 0 {
			b.WriteString("recent coverage rows:\n" + strings.Join(lines, "\n") + "\n")
		}
	}
	if len(l.findings) > 0 {
		b.WriteString("findings:\n")
		for i, f := range l.findings {
			if i >= 20 {
				fmt.Fprintf(&b, "  …and %d more\n", len(l.findings)-20)
				break
			}
			v := "unreviewed"
			if f.Reviewed {
				v = "reviewed"
			}
			fmt.Fprintf(&b, "  - %s [%s] %s (%s, %s)\n", f.ID, f.Severity, clip(f.Title, 70), v, f.EffectiveStatus())
		}
	}
	var openLeads, unprovenImpact []string
	for _, f := range l.findings {
		switch f.EffectiveStatus() {
		case "lead":
			openLeads = append(openLeads, f.ID)
		case "confirmed":
			if report.MediumOrAbove(f.Severity) && f.ImpactStatus != "proven" && f.ImpactStatus != "not_exploitable" {
				unprovenImpact = append(unprovenImpact, f.ID)
			}
		}
	}
	if len(openLeads) > 0 {
		b.WriteString("open leads (confirm_finding or drop_lead): " + strings.Join(openLeads, ", ") + "\n")
	}
	if len(unprovenImpact) > 0 {
		b.WriteString("unproven impact (pursue_finding or record_impact not_exploitable): " + strings.Join(unprovenImpact, ", ") + "\n")
	}
	// The profile section is additive and only appears once a non-light
	// profile is active, so a run that never sets PARRIER_COVERAGE_PROFILE
	// (every run before WS6) sees the same StateBlock as before.
	if classes := l.profileClassesLocked(); len(classes) > 0 {
		gaps := l.profileGapsLocked()
		fmt.Fprintf(&b, "coverage profile: %s (%d surface×class gap(s))\n", l.coverageProfile, len(gaps))
		if len(gaps) > 0 {
			shown := gaps
			var more int
			if len(shown) > 20 {
				more = len(shown) - 20
				shown = shown[:20]
			}
			for _, g := range shown {
				fmt.Fprintf(&b, "  - %s\n", g)
			}
			if more > 0 {
				fmt.Fprintf(&b, "  …and %d more\n", more)
			}
		}
	}
	if l.requireReview {
		state := "not needed"
		if len(l.findings) > 0 {
			state = "PENDING (call review_scan)"
			if l.reviewPassed && l.reviewedAt == l.mutations {
				state = "passed"
			} else if !l.reviewPending() {
				state = fmt.Sprintf("waived after %d rejected reviews (issues are follow-up rows)", l.reviewRejects)
			}
		}
		b.WriteString("review required: " + state + "\n")
	}
	out := b.String()
	if r := []rune(out); len(r) > 2500 {
		out = string(r[:2500])
	}
	return out
}
