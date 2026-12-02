package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
)

// CoverageSchemaVersion is the coverage.json schema version.
const CoverageSchemaVersion = 1

// Coverage is coverage.json: the negative space of a scan with provenance.
type Coverage struct {
	SchemaVersion   int             `json:"schema_version"`
	GeneratedAt     string          `json:"generated_at"`
	RunID           string          `json:"run_id"`
	RunName         string          `json:"run_name"`
	Scope           CoverageScope   `json:"scope"`
	Summary         CoverageSummary `json:"summary"`
	MachineObserved Observed        `json:"machine_observed"`
	Completeness    Completeness    `json:"completeness"`
	Entries         []CoverageEntry `json:"entries"`
	Gaps            []Gap           `json:"gaps"`
}

// CoverageScope is what the run was authorized to look at.
type CoverageScope struct {
	Targets     []TargetInfo `json:"targets"`
	ScanMode    string       `json:"scan_mode"`
	ScopeMode   string       `json:"scope_mode"`
	DiffScope   DiffScope    `json:"diff_scope"`
	Instruction string       `json:"instruction"`
}

// CoverageSummary counts surfaces and outcomes.
type CoverageSummary struct {
	SurfacesReviewed int            `json:"surfaces_reviewed"`
	Outcomes         map[string]int `json:"outcomes"`
	FindingsFiled    int            `json:"findings_filed"`
	Gaps             int            `json:"gaps"`
}

// Observed is what the runtime recorded regardless of agent claims.
type Observed struct {
	Agents                []ObservedAgent     `json:"agents"`
	SkillsExercised       []string            `json:"skills_exercised"`
	MITREAttackTechniques map[string][]string `json:"mitre_attack_techniques"`
	FindingsFiled         int                 `json:"findings_filed"`
	Source                string              `json:"source"`
}

// ObservedAgent is one agent the runtime saw run.
type ObservedAgent struct {
	AgentID   string   `json:"agent_id"`
	AgentName string   `json:"agent_name"`
	Status    string   `json:"status"`
	Skills    []string `json:"skills"`
	Task      string   `json:"task"`
	IsRoot    bool     `json:"is_root"`
}

// Completeness says whether the record can be read as a complete account.
type Completeness struct {
	Complete   bool     `json:"complete"`
	ScanStatus string   `json:"scan_status"`
	ExitReason *string  `json:"exit_reason"`
	Caveats    []string `json:"caveats"`
}

// CoverageEntry is one agent-reported ledger row.
type CoverageEntry struct {
	Surface      string `json:"surface"`
	RiskArea     string `json:"risk_area"`
	Outcome      string `json:"outcome"`
	OutcomeLabel string `json:"outcome_label"`
	Evidence     string `json:"evidence"`
	// VulnClass, Identity and Depth are the recall-v1 coverage-matrix
	// dimensions (additive, optional): the vulnerability class tested
	// (CWE-NN, OWASP-ANN, or free text such as SSRF/IDOR), the identity it
	// was tested as (role/tenant/session label), and how far testing went
	// (probe|exploit|chain). Empty means the agent did not record a
	// dimension, not that it is inapplicable.
	VulnClass        string   `json:"vuln_class,omitempty"`
	Identity         string   `json:"identity,omitempty"`
	Depth            string   `json:"depth,omitempty"`
	RecordedBy       string   `json:"recorded_by"`
	RecordedAt       string   `json:"recorded_at"`
	UpdatedAt        string   `json:"updated_at"`
	PreviousOutcomes []string `json:"previous_outcomes"`
	// PreviousEvidence keeps the evidence each revision replaced.
	PreviousEvidence []string `json:"previous_evidence,omitempty"`
	Source           string   `json:"source"`
}

// Gap is one unexamined / incomplete area.
type Gap struct {
	Kind      string `json:"kind"`
	Surface   string `json:"surface,omitempty"`
	RiskArea  string `json:"risk_area,omitempty"`
	AgentName string `json:"agent_name,omitempty"`
	Detail    string `json:"detail"`
}

var outcomeLabels = map[string]string{
	"reported":        "Finding reported",
	"no_issue_found":  "No issue identified",
	"ruled_out":       "Ruled out",
	"not_applicable":  "Not applicable",
	"needs_follow_up": "Requires further review",
}

var outcomeOrder = []string{"reported", "no_issue_found", "ruled_out", "not_applicable", "needs_follow_up"}

// OutcomeLabel renders a canonical coverage outcome for a reader.
func OutcomeLabel(outcome string) string { return outcomeLabels[outcome] }

// BuildCoverage assembles the document. exitReason is the run's terminal
// reason (for example "finished_by_tool", "no_model", "invalid_target").
func BuildCoverage(rec *RunRecord, entries []CoverageEntry, agents []ObservedAgent, findings int, exitReason string, generatedAt string) *Coverage {
	if entries == nil {
		entries = []CoverageEntry{}
	}
	if agents == nil {
		agents = []ObservedAgent{}
	}
	for i := range entries {
		if entries[i].OutcomeLabel == "" {
			entries[i].OutcomeLabel = OutcomeLabel(entries[i].Outcome)
		}
	}
	outcomes := map[string]int{}
	for _, e := range entries {
		outcomes[e.Outcome]++
	}
	ordered := map[string]int{}
	for _, label := range outcomeOrder {
		if n, ok := outcomes[label]; ok {
			ordered[label] = n
		}
	}

	gaps := []Gap{}
	for _, e := range entries {
		if e.Outcome == "needs_follow_up" {
			gaps = append(gaps, Gap{
				Kind: "needs_follow_up", Surface: e.Surface, RiskArea: e.RiskArea,
				Detail: strOr(e.Evidence, "Left open without a stated reason."),
			})
		}
	}
	recorded := map[string]bool{}
	for _, e := range entries {
		if e.RecordedBy != "" {
			recorded[e.RecordedBy] = true
		}
	}
	delegated := len(agents) > 1
	for _, a := range agents {
		// A reviewer does not own a test surface; its silence is expected and
		// must not be reported as an unexamined surface.
		if a.AgentName == "reviewer" {
			continue
		}
		if recorded[a.AgentName] || (a.IsRoot && delegated) {
			continue
		}
		gaps = append(gaps, Gap{
			Kind: "agent_recorded_no_coverage", AgentName: a.AgentName,
			Detail: a.AgentName + " ran (status: " + a.Status + ") without recording any coverage. Whatever it examined is absent from this record.",
		})
	}

	caveats := []string{}
	if rec.Status != "completed" {
		caveats = append(caveats, "The scan ended with status '"+rec.Status+"' rather than completing, so coverage reflects only the work finished before it stopped.")
	}
	if exitReason != "" && exitReason != "finished_by_tool" && exitReason != "completed" {
		caveats = append(caveats, "The run terminated via '"+exitReason+"' rather than the root agent finishing, so remaining scope was not reached.")
	}
	if rec.Status != "completed" && exitReason == "no_model" {
		gaps = append(gaps, Gap{
			Kind: "no_coverage_recorded", RiskArea: "scan",
			Detail: "No model was configured, so no surface was assessed. This is an empty coverage record, not a clean result.",
		})
	}

	var reason *string
	if exitReason != "" {
		reason = &exitReason
	}

	observedSkills := map[string]bool{}
	for _, a := range agents {
		for _, skill := range a.Skills {
			observedSkills[skill] = true
		}
	}
	skillsExercised := make([]string, 0, len(observedSkills))
	for skill := range observedSkills {
		skillsExercised = append(skillsExercised, skill)
	}
	sort.Strings(skillsExercised)

	return &Coverage{
		SchemaVersion: CoverageSchemaVersion,
		GeneratedAt:   generatedAt,
		RunID:         rec.RunID,
		RunName:       rec.RunName,
		Scope: CoverageScope{
			Targets:     append([]TargetInfo(nil), rec.TargetsInfo...),
			ScanMode:    rec.ScanMode,
			ScopeMode:   rec.ScopeMode,
			DiffScope:   rec.DiffScope,
			Instruction: rec.Instruction,
		},
		Summary: CoverageSummary{
			SurfacesReviewed: len(entries),
			Outcomes:         ordered,
			FindingsFiled:    findings,
			Gaps:             len(gaps),
		},
		MachineObserved: Observed{
			Agents:                agents,
			SkillsExercised:       skillsExercised,
			MITREAttackTechniques: map[string][]string{},
			FindingsFiled:         findings,
			Source:                "runtime",
		},
		Completeness: Completeness{
			Complete:   len(caveats) == 0,
			ScanStatus: rec.Status,
			ExitReason: reason,
			Caveats:    caveats,
		},
		Entries: entries,
		Gaps:    gaps,
	}
}

// WriteCoverage writes coverage.json atomically.
func WriteCoverage(runDir string, doc *Coverage) error {
	return WriteJSON(filepath.Join(runDir, "coverage.json"), doc)
}

// ReadCoverage reads coverage.json. A missing file is an empty record.
func ReadCoverage(runDir string) (*Coverage, error) {
	data, err := os.ReadFile(filepath.Join(runDir, "coverage.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return &Coverage{SchemaVersion: CoverageSchemaVersion, Entries: []CoverageEntry{}, Gaps: []Gap{}}, nil
		}
		return nil, err
	}
	var cov Coverage
	if err := json.Unmarshal(data, &cov); err != nil {
		return nil, err
	}
	if cov.Entries == nil {
		cov.Entries = []CoverageEntry{}
	}
	return &cov, nil
}
