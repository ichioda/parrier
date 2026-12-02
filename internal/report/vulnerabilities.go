package report

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// Severity order used for the CSV index.
var severityOrder = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "informational": 4}

// UpdateEntry is one audit-trail revision in a finding's update_history.
type UpdateEntry struct {
	Timestamp          string   `json:"timestamp"`
	Fields             []string `json:"fields"`
	DroppedFields      []string `json:"dropped_fields,omitempty"`
	Reason             string   `json:"reason,omitempty"`
	AgentID            string   `json:"agent_id,omitempty"`
	AgentName          string   `json:"agent_name,omitempty"`
	MergedID           string   `json:"merged_id,omitempty"`
	PreviousSeverity   any      `json:"previous_severity,omitempty"`
	PreviousCVSS       any      `json:"previous_cvss,omitempty"`
	PreviousConfidence any      `json:"previous_confidence,omitempty"`
}

// Finding is one entry of vulnerabilities.json. Required keys (id, title,
// severity, timestamp) are always present; optional fields are omitted when
// empty.
type Finding struct {
	ID                       string            `json:"id"`
	Title                    string            `json:"title"`
	Severity                 string            `json:"severity"`
	Timestamp                string            `json:"timestamp"`
	DetectedAt               string            `json:"detected_at,omitempty"`
	Description              string            `json:"description,omitempty"`
	Impact                   string            `json:"impact,omitempty"`
	Target                   string            `json:"target,omitempty"`
	TechnicalAnalysis        string            `json:"technical_analysis,omitempty"`
	POCDescription           string            `json:"poc_description,omitempty"`
	POCScriptCode            string            `json:"poc_script_code,omitempty"`
	Evidence                 string            `json:"evidence,omitempty"`
	Assumptions              string            `json:"assumptions,omitempty"`
	Counterevidence          string            `json:"counterevidence,omitempty"`
	Confidence               string            `json:"confidence,omitempty"`
	ConfidenceRationale      string            `json:"confidence_rationale,omitempty"`
	SeverityChangeConditions string            `json:"severity_change_conditions,omitempty"`
	CVSS                     *float64          `json:"cvss,omitempty"`
	CVSSVector               string            `json:"cvss_vector,omitempty"`
	CVSSBreakdown            map[string]string `json:"cvss_breakdown,omitempty"`
	Endpoint                 string            `json:"endpoint,omitempty"`
	Endpoints                []string          `json:"endpoints,omitempty"`
	Method                   string            `json:"method,omitempty"`
	CVE                      string            `json:"cve,omitempty"`
	CWE                      string            `json:"cwe,omitempty"`
	Remediation              string            `json:"remediation,omitempty"`
	AgentID                  string            `json:"agent_id,omitempty"`
	AgentName                string            `json:"agent_name,omitempty"`
	HTTPExchangeIDs          []string          `json:"http_exchange_ids,omitempty"`
	UpdateHistory            []UpdateEntry     `json:"update_history,omitempty"`
	UpdatedAt                string            `json:"updated_at,omitempty"`
	FindingClass             string            `json:"finding_class"`
	// Status is lead|confirmed|rejected. Empty reads as confirmed: pre-recall-v1
	// runs and record_finding's existing output (which never sets this field)
	// stay confirmed findings.
	Status string `json:"status,omitempty"`
	// ImpactStatus is unproven|proven|not_exploitable for a confirmed finding.
	// Empty reads as unproven for severity medium and above (see MediumOrAbove);
	// record_impact and pursue_finding are what move it to proven or
	// not_exploitable.
	ImpactStatus string `json:"impact_status,omitempty"`
	// EscalationPath is the hypothesized or demonstrated chain (e.g. IDOR ->
	// token -> admin) that would raise this finding's severity.
	EscalationPath []string `json:"escalation_path,omitempty"`
	// Capabilities this finding grants if exploited: READ|WRITE|EXEC|SSRF|AUTHZ|CRED|INFO.
	Capabilities []string `json:"capabilities,omitempty"`
	// ValidatedBy names who or what confirmed this finding (agent, tool, method).
	ValidatedBy string `json:"validated_by,omitempty"`
	// ReproTranscript is the reproduction steps or transcript confirm_finding recorded.
	ReproTranscript string `json:"repro_transcript,omitempty"`
	// Reviewed is set once a passing read-only review covered the finding's current state (NOT reproduced).
	Reviewed bool `json:"reviewed,omitempty"`
}

// EffectiveStatus reads an empty Status as confirmed, so pre-recall-v1 runs
// and record_finding's unchanged output (which never sets Status) still
// report as confirmed findings.
func (f Finding) EffectiveStatus() string {
	if f.Status == "" {
		return "confirmed"
	}
	return f.Status
}

// MediumOrAbove reports whether severity is medium, high, or critical
// (case-insensitive) — the floor above which a confirmed finding needs a
// proven or not_exploitable ImpactStatus before finish_scan will succeed.
func MediumOrAbove(severity string) bool {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "medium", "high", "critical":
		return true
	default:
		return false
	}
}

// WriteVulnerabilities writes the JSON index, per-finding markdown, and the
// severity-sorted CSV index. An empty list still writes an empty JSON array so
// a clean run overwrites stale findings.
func WriteVulnerabilities(runDir string, findings []Finding) error {
	if findings == nil {
		findings = []Finding{}
	}
	vulnDir := filepath.Join(runDir, "vulnerabilities")
	keep := make(map[string]bool, len(findings))
	for i := range findings {
		if !safeID(findings[i].ID) {
			return fmt.Errorf("finding id %q is not a safe file name", findings[i].ID)
		}
		name := findingFileName(&findings[i])
		keep[strings.TrimSuffix(name, ".md")] = true // the cleanup keys on the extensionless name
		if err := WriteMarkdown(filepath.Join(vulnDir, name), renderFindingMarkdown(&findings[i])); err != nil {
			return err
		}
	}
	// A deleted finding must not leave its markdown behind: readers walk the
	// directory, not only the JSON index.
	if entries, err := os.ReadDir(vulnDir); err == nil {
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() || !strings.HasSuffix(name, ".md") {
				continue
			}
			if id := strings.TrimSuffix(name, ".md"); !keep[id] {
				if err := os.Remove(filepath.Join(vulnDir, name)); err != nil {
					return err
				}
			}
		}
	}

	sorted := append([]Finding(nil), findings...)
	sort.SliceStable(sorted, func(i, j int) bool {
		si, sj := severityOrder[sorted[i].Severity], severityOrder[sorted[j].Severity]
		if si != sj {
			return si < sj
		}
		return sorted[i].Timestamp < sorted[j].Timestamp
	})
	var buf strings.Builder
	w := csv.NewWriter(&buf)
	w.UseCRLF = true
	if err := w.Write([]string{"id", "title", "severity", "timestamp", "file"}); err != nil {
		return err
	}
	for _, f := range sorted {
		if err := w.Write([]string{csvSafe(f.ID), csvSafe(f.Title), csvSafe(strings.ToUpper(f.Severity)), csvSafe(f.Timestamp), csvSafe("vulnerabilities/" + findingFileName(&f))}); err != nil {
			return err
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return err
	}
	if err := AtomicWriteText(filepath.Join(runDir, "vulnerabilities.csv"), buf.String()); err != nil {
		return err
	}
	return WriteJSON(filepath.Join(runDir, "vulnerabilities.json"), findings)
}

// safeID admits only ids that cannot escape the vulnerabilities directory or
// create a Windows alternate data stream.
func safeID(id string) bool {
	if id == "" || id == "." || id == ".." {
		return false
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '-' || r == '_' || r == '.':
		default:
			return false
		}
	}
	return true
}

// csvSafe prefixes spreadsheet formula triggers so a finding title cannot
// execute on open (CWE-1236).
func csvSafe(value string) string {
	if value != "" && strings.ContainsRune("=+-@\t\r", rune(value[0])) {
		return "'" + value
	}
	return value
}

func renderFindingMarkdown(f *Finding) string {
	var b strings.Builder
	b.WriteString("# " + strOr(f.Title, "Untitled Vulnerability") + "\n\n")
	rows := [][2]string{
		{"ID", strOr(f.ID, "unknown")},
		{"Severity", strings.ToUpper(strOr(f.Severity, "unknown"))},
		{"Found", strOr(f.Timestamp, "unknown")},
		{"Target", f.Target}, {"Endpoint", f.Endpoint}, {"Method", f.Method},
		{"CVE", f.CVE}, {"CWE", f.CWE}, {"Confidence", titleCase(f.Confidence)},
	}
	if f.CVSS != nil {
		rows = append(rows, [2]string{"CVSS", trimFloat(*f.CVSS)})
	}
	rows = append(rows, [2]string{"CVSS Vector", f.CVSSVector})
	if len(f.Endpoints) > 0 {
		rows = append(rows, [2]string{"Endpoints", strings.Join(f.Endpoints, ", ")})
	}
	// Short fields only, one table row each: single newlines would merge into
	// one CommonMark paragraph. Long prose (Remediation) gets its own section.
	b.WriteString("| Field | Value |\n| --- | --- |\n")
	for _, kv := range rows {
		if kv[1] != "" {
			b.WriteString("| " + kv[0] + " | " + cell(kv[1]) + " |\n")
		}
	}
	b.WriteString("\n## Description\n\n" + normalizeProse(strOr(f.Description, "No description provided.")) + "\n")
	for _, sec := range []struct{ title, body string }{
		{"Evidence", fenceEvidence(f.Evidence)}, {"Impact", normalizeProse(f.Impact)}, {"Assumptions", normalizeProse(f.Assumptions)},
		{"Counterevidence", normalizeProse(f.Counterevidence)}, {"Confidence Rationale", normalizeProse(f.ConfidenceRationale)},
		{"What Would Change This Severity", normalizeProse(f.SeverityChangeConditions)},
		{"Technical Analysis", normalizeProse(f.TechnicalAnalysis)},
		{"Remediation", normalizeProse(f.Remediation)},
	} {
		if strings.TrimSpace(sec.body) != "" {
			b.WriteString("\n## " + sec.title + "\n\n" + sec.body + "\n")
		}
	}
	if f.POCDescription != "" || f.POCScriptCode != "" {
		b.WriteString("\n## Proof of Concept\n\n")
		if f.POCDescription != "" {
			b.WriteString(normalizeProse(f.POCDescription) + "\n")
		}
		if f.POCScriptCode != "" {
			fence := safeFence(f.POCScriptCode)
			b.WriteString("\n" + fence + sniffLang(f.POCScriptCode) + "\n" + f.POCScriptCode + "\n" + fence + "\n")
		}
	}
	renderUpdateHistoryInto(&b, f)
	return b.String()
}

func strOr(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

func itoa(v int) string { return strconv.Itoa(v) }

func trimFloat(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }

// ReadVulnerabilities reads vulnerabilities.json. A missing index means an
// empty run; corrupt JSON is an error, never silently replaced on resume.
func ReadVulnerabilities(runDir string) ([]Finding, error) {
	data, err := os.ReadFile(filepath.Join(runDir, "vulnerabilities.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return []Finding{}, nil
		}
		return nil, err
	}
	var findings []Finding
	if err := json.Unmarshal(data, &findings); err != nil {
		return nil, err
	}
	if findings == nil {
		findings = []Finding{}
	}
	return findings, nil
}

func renderUpdateHistoryInto(b *strings.Builder, f *Finding) {
	if len(f.UpdateHistory) == 0 {
		return
	}
	b.WriteString("\n## Update History\n\n")
	for _, entry := range f.UpdateHistory {
		author := entry.AgentName
		if author == "" {
			author = entry.AgentID
		}
		if author == "" {
			author = "an agent"
		}
		b.WriteString("**" + strOr(entry.Timestamp, "unknown") + "** — " + author + " updated: ")
		if len(entry.Fields) == 0 {
			b.WriteString("(no field replaced)")
		} else {
			b.WriteString(strings.Join(entry.Fields, ", "))
		}
		b.WriteString("\n")
		if len(entry.DroppedFields) > 0 {
			b.WriteString("  Dropped as superseded: " + strings.Join(entry.DroppedFields, ", ") + "\n")
		}
		if entry.PreviousSeverity != nil {
			b.WriteString("  Previous severity: " + trimAny(entry.PreviousSeverity) + "\n")
		}
		if entry.PreviousCVSS != nil {
			b.WriteString("  Previous CVSS: " + trimAny(entry.PreviousCVSS) + "\n")
		}
		if entry.PreviousConfidence != nil {
			b.WriteString("  Previous confidence: " + trimAny(entry.PreviousConfidence) + "\n")
		}
		if entry.Reason != "" {
			b.WriteString("  Reason: " + entry.Reason + "\n")
		}
		b.WriteString("\n")
	}
}

func trimAny(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return trimFloat(t)
	default:
		return fmt.Sprint(v)
	}
}

// safeFence is one backtick longer than the longest run in content, so an
// agent-authored or target-quoted script cannot close its own code block.
func safeFence(content string) string {
	longest, run := 0, 0
	for _, r := range content {
		if r == '`' {
			run++
			if run > longest {
				longest = run
			}
		} else {
			run = 0
		}
	}
	if longest < 3 {
		longest = 3
	} else {
		longest++
	}
	return strings.Repeat("`", longest)
}

func titleCase(s string) string {
	if s == "" {
		return ""
	}
	return strings.ToUpper(s[:1]) + strings.ToLower(s[1:])
}

// findingFileName names one finding's markdown so a directory listing reads
// like a report index: id (ordering and cross-references) + severity + title
// slug, e.g. "vuln-0003-high-xss-refletido-busca-admin.md". The id prefix is
// the stable key; severity and slug are display sugar for the operator.
func findingFileName(f *Finding) string {
	slug := findingSlug(f.Title, 48)
	if slug == "" {
		return f.ID + ".md"
	}
	return f.ID + "-" + strings.ToLower(f.Severity) + "-" + slug + ".md"
}

// findingSlug reduces a title to a filesystem-safe lowercase slug of at most
// max runes; accents fold to ASCII so "Injeção" still produces a clean name.
func findingSlug(title string, max int) string {
	var b strings.Builder
	lastDash := false
	n := 0
	for _, r := range strings.ToLower(foldASCII(title)) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			lastDash = false
			n++
		default:
			if !lastDash && n > 0 && n < max {
				b.WriteByte('-')
				lastDash = true
			}
		}
		if n >= max {
			break
		}
	}
	return strings.Trim(b.String(), "-")
}

// foldASCII strips diacritics to their base letters (NFD + drop marks).
func foldASCII(s string) string {
	t := norm.NFD.String(s)
	var b strings.Builder
	for _, r := range t {
		if unicode.Is(unicode.Mn, r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
