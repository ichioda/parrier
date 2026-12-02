// Package report owns the canonical run artifacts: run.json,
// vulnerabilities.json (+ per-finding markdown and CSV),
// coverage.json, and penetration_test_report.md.
//
// Shapes follow the documented writer contract and are covered by regression
// fixtures under testdata/.
package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

// TargetInfo is one normalized target in run.json and coverage scope.
type TargetInfo struct {
	Type     string         `json:"type"`
	Details  map[string]any `json:"details"`
	Original string         `json:"original"`
}

// DiffScope mirrors the diff-scope block.
type DiffScope struct {
	Active bool   `json:"active"`
	Mode   string `json:"mode"`
}

// InputTokensDetail is one cache-write/cache-read breakdown row.
type InputTokensDetail struct {
	CacheWriteTokens int `json:"cache_write_tokens"`
	CachedTokens     int `json:"cached_tokens"`
}

// OutputTokensDetail is one reasoning-token breakdown row.
type OutputTokensDetail struct {
	ReasoningTokens int `json:"reasoning_tokens"`
}

// UsageEntry is one metered model request.
type UsageEntry struct {
	InputTokens        int                `json:"input_tokens"`
	OutputTokens       int                `json:"output_tokens"`
	TotalTokens        int                `json:"total_tokens"`
	InputTokensDetail  InputTokensDetail  `json:"input_tokens_details"`
	OutputTokensDetail OutputTokensDetail `json:"output_tokens_details"`
}

// UsageTotals is the metered-usage block shared by the run and each agent.
type UsageTotals struct {
	Requests            int                  `json:"requests"`
	InputTokens         int                  `json:"input_tokens"`
	InputTokensDetails  []InputTokensDetail  `json:"input_tokens_details"`
	OutputTokens        int                  `json:"output_tokens"`
	OutputTokensDetails []OutputTokensDetail `json:"output_tokens_details"`
	TotalTokens         int                  `json:"total_tokens"`
	RequestUsageEntries []UsageEntry         `json:"request_usage_entries"`
}

// EmptyUsageTotals is the zero ledger with the exact required sub-shapes.
func EmptyUsageTotals() UsageTotals {
	return UsageTotals{
		InputTokensDetails:  []InputTokensDetail{{CacheWriteTokens: 0, CachedTokens: 0}},
		OutputTokensDetails: []OutputTokensDetail{{ReasoningTokens: 0}},
		RequestUsageEntries: []UsageEntry{},
	}
}

// AgentUsage is one agent's row in llm_usage.agents.
type AgentUsage struct {
	UsageTotals
	AgentID   string  `json:"agent_id"`
	AgentName string  `json:"agent_name"`
	Model     string  `json:"model"`
	Cost      float64 `json:"cost"`
}

// LLMUsage is run-wide metered token usage.
type LLMUsage struct {
	UsageTotals
	Cost   float64      `json:"cost"`
	Agents []AgentUsage `json:"agents"`
}

// EmptyLLMUsage is the zero ledger with the exact required sub-shapes.
func EmptyLLMUsage() LLMUsage {
	return LLMUsage{UsageTotals: EmptyUsageTotals(), Agents: []AgentUsage{}}
}

// DeletedVulnerabilityReport records a withdrawn finding in run.json so the
// id is not reissued and the audit trail survives resume.
type DeletedVulnerabilityReport struct {
	ID             string `json:"id"`
	Title          string `json:"title,omitempty"`
	Severity       string `json:"severity,omitempty"`
	FiledAt        string `json:"filed_at,omitempty"`
	FiledByAgentID string `json:"filed_by_agent_id,omitempty"`
	DeletedAt      string `json:"deleted_at"`
	Reason         string `json:"reason,omitempty"`
	AgentID        string `json:"agent_id,omitempty"`
	AgentName      string `json:"agent_name,omitempty"`
}

// RunRecord is run.json. Field order matches the canonical writer so diffs against
// a real run stay readable.
type RunRecord struct {
	RunID                       string                       `json:"run_id"`
	RunName                     string                       `json:"run_name"`
	StartTime                   string                       `json:"start_time"`
	EndTime                     *string                      `json:"end_time"`
	Status                      string                       `json:"status"`
	AuthMode                    string                       `json:"auth_mode"`
	TargetsInfo                 []TargetInfo                 `json:"targets_info"`
	LLMUsage                    LLMUsage                     `json:"llm_usage"`
	ScanMode                    string                       `json:"scan_mode"`
	Instruction                 string                       `json:"instruction"`
	UserInstruction             string                       `json:"user_instruction"`
	NonInteractive              bool                         `json:"non_interactive"`
	LocalSources                []string                     `json:"local_sources"`
	WorkspaceFiles              []string                     `json:"workspace_files"`
	WorkspaceMount              *string                      `json:"workspace_mount"`
	Resources                   string                       `json:"resources"`
	DiffScope                   DiffScope                    `json:"diff_scope"`
	ScopeMode                   string                       `json:"scope_mode"`
	DiffBase                    *string                      `json:"diff_base"`
	DeletedVulnerabilityReports []DeletedVulnerabilityReport `json:"deleted_vulnerability_reports,omitempty"`
}

// NewRunRecord builds the initial record written before a scan starts.
func NewRunRecord(runID, runName string, targets []TargetInfo, scanMode, instruction string, nonInteractive bool, now time.Time) *RunRecord {
	if targets == nil {
		targets = []TargetInfo{}
	}
	return &RunRecord{
		RunID:           runID,
		RunName:         runName,
		StartTime:       ISO8601(now),
		Status:          "running",
		AuthMode:        "api_key",
		TargetsInfo:     targets,
		LLMUsage:        EmptyLLMUsage(),
		ScanMode:        scanMode,
		Instruction:     instruction,
		UserInstruction: instruction,
		NonInteractive:  nonInteractive,
		LocalSources:    []string{},
		WorkspaceFiles:  []string{},
		DiffScope:       DiffScope{Active: false, Mode: "auto"},
		ScopeMode:       "auto",
	}
}

// Finish stamps the terminal status and end time.
func (r *RunRecord) Finish(status string, now time.Time) {
	end := ISO8601(now)
	r.EndTime = &end
	r.Status = status
}

// ISO8601 renders a microsecond UTC timestamp with an explicit offset.
func ISO8601(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000000+00:00")
}

// Stamp is the human-readable UTC timestamp (findings and coverage).
func Stamp(t time.Time) string {
	return t.UTC().Format("2006-01-02 15:04:05 UTC")
}

// AtomicWriteText writes payload to path through a sibling temp file, then
// renames it into place. No partial artifact is ever visible.
func AtomicWriteText(path, payload string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		_ = os.Remove(tmpName)
	}()
	if _, err := tmp.WriteString(payload); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// WriteJSON marshals v with a 2-space indent and a trailing
// newline, then writes it atomically.
func WriteJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return AtomicWriteText(path, string(data)+"\n")
}

// WriteRunRecord writes run.json atomically.
func WriteRunRecord(runDir string, rec *RunRecord) error {
	return WriteJSON(filepath.Join(runDir, "run.json"), rec)
}

// ReadRunRecord reads run.json. Resume must not guess identity from a missing
// or malformed record.
func ReadRunRecord(runDir string) (*RunRecord, error) {
	data, err := os.ReadFile(filepath.Join(runDir, "run.json"))
	if err != nil {
		return nil, err
	}
	var rec RunRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, err
	}
	if rec.RunID == "" {
		return nil, os.ErrInvalid
	}
	return &rec, nil
}
