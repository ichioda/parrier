package agent

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"parrier/internal/events"
	"parrier/internal/report"
)

// resumeStateVersion is the .state/resume.json envelope version.
const resumeStateVersion = 1

type resumeState struct {
	Version      int    `json:"version"`
	Objective    string `json:"objective,omitempty"`
	StopWhenDone bool   `json:"stop_when_done,omitempty"`
	NextFinding  int    `json:"next_finding,omitempty"`
	CostComplete *bool  `json:"cost_complete,omitempty"`
	Effort       string `json:"effort,omitempty"`
	// CoverageProfile is restored because a resumed run must keep the same
	// finish gate it started with; an operator env override still wins.
	CoverageProfile string   `json:"coverage_profile,omitempty"`
	BudgetUSD       *float64 `json:"budget_usd,omitempty"`
	MaxTurns        *int     `json:"max_turns,omitempty"`
}

func stateDirFor(runDir string) string { return filepath.Join(runDir, ".state") }

func resumeStatePath(runDir string) string { return filepath.Join(stateDirFor(runDir), "resume.json") }

func messagesPath(runDir string) string { return filepath.Join(stateDirFor(runDir), "messages.json") }

func agentsStatePath(runDir string) string { return filepath.Join(stateDirFor(runDir), "agents.json") }

func loadResumeState(runDir string) (resumeState, error) {
	// Without a resume state an old run's cost completeness is unknown, so
	// start incomplete rather than presenting an unverified cost as exact.
	st := resumeState{Version: resumeStateVersion, CostComplete: boolPtr(false)}
	data, err := os.ReadFile(resumeStatePath(runDir))
	if err != nil {
		if os.IsNotExist(err) {
			return st, nil
		}
		return st, err
	}
	var doc resumeState
	if err := json.Unmarshal(data, &doc); err != nil {
		return st, fmt.Errorf("malformed resume state %s: %w", resumeStatePath(runDir), err)
	}
	if doc.Version != resumeStateVersion {
		return st, fmt.Errorf("resume state %s is version %d, want %d", resumeStatePath(runDir), doc.Version, resumeStateVersion)
	}
	if doc.CostComplete == nil {
		doc.CostComplete = boolPtr(false)
	}
	return doc, nil
}

func saveResumeState(runDir string, st resumeState) error {
	st.Version = resumeStateVersion
	if st.CostComplete == nil {
		st.CostComplete = boolPtr(true)
	}
	return report.WriteJSON(resumeStatePath(runDir), st)
}

// openEventLog creates/truncates a new run log or appends to a resumed one
// after validating that it starts with this run's run_started. It returns the
// last sequence number, so the resumed wire stream continues monotonically.
func openEventLog(runDir, runID string, resume bool) (*os.File, uint64, error) {
	path := filepath.Join(runDir, "events.ndjson")
	if !resume {
		f, err := os.Create(path)
		if err != nil {
			return nil, 0, err
		}
		return f, 0, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, fmt.Errorf("cannot resume without %s: %w", path, err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) == "" {
		return nil, 0, fmt.Errorf("event log %s is empty; nothing to resume", path)
	}
	var first events.Envelope
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		return nil, 0, fmt.Errorf("malformed event log %s: %w", path, err)
	}
	if first.Event == nil || first.Event.Type != "run_started" {
		return nil, 0, fmt.Errorf("event log %s does not start with run_started", path)
	}
	if first.RunID != runID || first.Event.RunID != runID {
		return nil, 0, fmt.Errorf("event log %s belongs to run %s, not %s", path, first.RunID, runID)
	}
	var maxSeq uint64
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var env events.Envelope
		if err := json.Unmarshal([]byte(line), &env); err != nil {
			return nil, 0, fmt.Errorf("malformed event log %s: %w", path, err)
		}
		if env.Seq > maxSeq {
			maxSeq = env.Seq
		}
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, 0, err
	}
	return f, maxSeq, nil
}

func maxDeletedFinding(record *report.RunRecord, next int) int {
	if record == nil {
		return next
	}
	for _, deleted := range record.DeletedVulnerabilityReports {
		if n := findingNumber(deleted.ID); n > next {
			next = n
		}
	}
	return next
}

func boolPtr(v bool) *bool { return &v }

func floatPtr(v float64) *float64 { return &v }

func intPtr(v int) *int { return &v }

// runStartedEvent returns the first event of a log after validating the
// run_started envelope. It lets resume restore the model ref when the operator
// only passed --resume.
func runStartedEvent(runDir string) (*events.Event, error) {
	path := filepath.Join(runDir, "events.ndjson")
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var env events.Envelope
		if err := json.Unmarshal([]byte(line), &env); err != nil {
			return nil, fmt.Errorf("malformed event log %s: %w", path, err)
		}
		if env.Event == nil || env.Event.Type != "run_started" {
			return nil, fmt.Errorf("event log %s does not start with run_started", path)
		}
		return env.Event, nil
	}
	return nil, fmt.Errorf("event log %s is empty", path)
}
