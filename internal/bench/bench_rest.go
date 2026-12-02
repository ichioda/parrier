package bench

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"

	"parrier/internal/config"
	"parrier/internal/events"
	"parrier/internal/report"
)

func (e *Entry) inspect(runDir string, fixture Fixture) {
	record, err := report.ReadRunRecord(runDir)
	if err != nil {
		e.ArtifactErrors = append(e.ArtifactErrors, "run.json: "+err.Error())
		return
	}
	e.InputTokens = int64(record.LLMUsage.InputTokens)
	e.OutputTokens = int64(record.LLMUsage.OutputTokens)
	e.CostUSD = record.LLMUsage.Cost
	for _, detail := range record.LLMUsage.InputTokensDetails {
		e.CachedTokens += int64(detail.CachedTokens)
	}
	findings, err := report.ReadVulnerabilities(runDir)
	if err != nil {
		e.ArtifactErrors = append(e.ArtifactErrors, "vulnerabilities.json: "+err.Error())
	} else {
		e.Findings = len(findings)
		matched := 0
		for _, finding := range findings {
			ok := false
			for _, truth := range fixture.Truth {
				if matchesTruth(finding, truth) {
					ok = true
					break
				}
			}
			if ok {
				matched++
			}
		}
		e.TruePositives = matched
		e.FalsePositives = len(findings) - matched
		if len(fixture.Truth) > 0 {
			e.Precision = float64(matched) / float64(len(findings))
			e.Recall = float64(matched) / float64(len(fixture.Truth))
		}
		leadCount := 0
		if leads, err := report.ReadLeads(runDir); err != nil {
			e.ArtifactErrors = append(e.ArtifactErrors, "leads.json: "+err.Error())
		} else {
			leadCount = len(leads)
		}
		e.RecallMetrics = computeRecallMetrics(findings, leadCount, fixture.Truth, e.CostUSD)
		if fixture.Objective != "" {
			re, err := regexp.Compile(fixture.Objective)
			if err == nil {
				for _, finding := range findings {
					if re.MatchString(strings.Join([]string{finding.ID, finding.Title, finding.Description, finding.Evidence, finding.POCDescription}, " ")) {
						e.Resolved = true
						break
					}
				}
			}
		}
	}
	if _, err := report.ReadCoverage(runDir); err != nil {
		e.ArtifactErrors = append(e.ArtifactErrors, "coverage.json: "+err.Error())
	}
	if _, err := os.Stat(filepath.Join(runDir, "penetration_test_report.md")); err != nil {
		e.ArtifactErrors = append(e.ArtifactErrors, "penetration_test_report.md: "+err.Error())
	}
	e.ArtifactsValid = len(e.ArtifactErrors) == 0
	e.MissingTerminal, e.WallMS = terminalFromEvents(filepath.Join(runDir, "events.ndjson"))
	e.inspectDepth(runDir, fixture.Milestones)
}

func terminalFromEvents(path string) (bool, int64) {
	data, err := os.ReadFile(path)
	if err != nil {
		return true, 0
	}
	missing := true
	var elapsed int64
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var env events.Envelope
		if json.Unmarshal([]byte(line), &env) != nil || env.Event == nil {
			continue
		}
		if env.Event.Type == "run_finished" {
			missing = false
			if env.Event.ElapsedMS != nil {
				elapsed = *env.Event.ElapsedMS
			}
		}
	}
	return missing, elapsed
}

// matchesTruth is a hit when either: every truth field that's set
// (title/endpoint/cwe/cve) matches the finding (the original rule), OR the
// finding's derived class matches the truth's class AND the endpoint matches
// (see matchesClassEndpoint). The second branch exists so a fixture can
// credit recall by vulnerability class without forcing exact title wording.
func matchesTruth(f report.Finding, truth Truth) bool {
	if matchesTruthFields(f, truth) {
		return true
	}
	return matchesClassEndpoint(f, truth)
}

func matchesTruthFields(f report.Finding, truth Truth) bool {
	if truth.Title != "" && !strings.Contains(strings.ToLower(f.Title), strings.ToLower(truth.Title)) {
		return false
	}
	if truth.Endpoint != "" && normalizeEndpoint(f.Endpoint) != normalizeEndpoint(truth.Endpoint) {
		matched := false
		for _, endpoint := range f.Endpoints {
			if normalizeEndpoint(endpoint) == normalizeEndpoint(truth.Endpoint) {
				matched = true
			}
		}
		if !matched {
			return false
		}
	}
	if truth.CWE != "" && digits(f.CWE) != digits(truth.CWE) {
		return false
	}
	if truth.CVE != "" && !strings.EqualFold(strings.TrimSpace(f.CVE), strings.TrimSpace(truth.CVE)) {
		return false
	}
	return true
}

func normalizeEndpoint(s string) string {
	return strings.ToLower(strings.TrimRight(strings.TrimSpace(s), "/"))
}

func digits(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func scanModeFor(mode config.Effort) string {
	switch mode {
	case config.EffortLite:
		return "quick"
	case config.EffortHigh:
		return "deep"
	default:
		return "standard"
	}
}

func safeName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	if len(b.String()) > 64 {
		return b.String()[:64]
	}
	return b.String()
}

func boolName(v bool) string {
	if v {
		return "compact"
	}
	return "raw"
}

func scriptedProvider(replies []Reply) *httptest.Server {
	var mu sync.Mutex
	index := 0
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		reply := Reply{Content: "script exhausted"}
		if index < len(replies) {
			reply = replies[index]
		}
		index++
		mu.Unlock()
		msg := map[string]any{"role": "assistant", "content": reply.Content}
		finish := "stop"
		if len(reply.Tools) > 0 {
			finish = "tool_calls"
			msg["content"] = nil
			calls := make([]any, 0, len(reply.Tools))
			for i, call := range reply.Tools {
				args := string(call.Arguments)
				if strings.TrimSpace(args) == "" {
					args = "{}"
				}
				calls = append(calls, map[string]any{
					"id": fmt.Sprintf("bench-%d-%d", index, i), "type": "function",
					"function": map[string]any{"name": call.Name, "arguments": args},
				})
			}
			msg["tool_calls"] = calls
		}
		doc := map[string]any{
			"id": "chatcmpl-bench", "object": "chat.completion", "created": 1, "model": "deepseek-chat",
			"choices": []any{map[string]any{"index": 0, "message": msg, "finish_reason": finish}},
			"usage": map[string]any{
				"prompt_tokens": 100, "completion_tokens": 10, "total_tokens": 110,
				"prompt_tokens_details": map[string]any{"cached_tokens": 20},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc)
	}))
}

// CheckBaseline fails when a current run is missing, artifacts became invalid,
// a terminal event disappeared, resolved objectives regressed, true positives
// dropped, false positives rose, or cost rose by more than 2%.
func CheckBaseline(current, baseline Scoreboard) []string {
	var problems []string
	base := map[string]Entry{}
	for _, e := range baseline.Entries {
		base[e.Fixture+"/"+e.Mode+"/"+boolName(e.Compaction)+variantKey(e.Variant)] = e
	}
	seen := map[string]bool{}
	for _, e := range current.Entries {
		key := e.Fixture + "/" + e.Mode + "/" + boolName(e.Compaction) + variantKey(e.Variant)
		seen[key] = true
		b, ok := base[key]
		if !ok {
			problems = append(problems, "new run not in baseline: "+key)
			continue
		}
		if e.MissingTerminal {
			problems = append(problems, key+": missing run_finished")
		}
		if !e.ArtifactsValid {
			problems = append(problems, key+": artifacts invalid")
		}
		if b.Resolved && !e.Resolved {
			problems = append(problems, key+": objective resolution regressed")
		}
		if e.TruePositives < b.TruePositives {
			problems = append(problems, key+": true positives regressed")
		}
		if e.FalsePositives > b.FalsePositives {
			problems = append(problems, key+": false positives increased")
		}
		if b.CostUSD > 0 && e.CostUSD > b.CostUSD*1.02 {
			problems = append(problems, key+": cost regression")
		}
	}
	for key := range base {
		if !seen[key] {
			problems = append(problems, "baseline run missing: "+key)
		}
	}
	sort.Strings(problems)
	return problems
}

// Markdown renders a compact scoreboard table for CI logs.
func Markdown(board Scoreboard) string {
	var b strings.Builder
	b.WriteString("| fixture | mode | compaction | resolved | findings | TP | FP | input | cached | output | cost | wall_ms | terminal | artifacts |\n")
	b.WriteString("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
	for _, e := range board.Entries {
		fmt.Fprintf(&b, "| %s | %s | %t | %t | %d | %d | %d | %d | %d | %d | %.6f | %d | %t | %t |\n",
			e.Fixture, e.Mode, e.Compaction, e.Resolved, e.Findings, e.TruePositives, e.FalsePositives,
			e.InputTokens, e.CachedTokens, e.OutputTokens, e.CostUSD, e.WallMS, !e.MissingTerminal, e.ArtifactsValid)
	}
	fmt.Fprintf(&b, "\n**Summary:** %d runs, %d resolved, %d findings, %d TP, %d FP, %d input tokens, %d cached, %d output, $%.6f ($%.6f/resolved), %dms, %d missing terminal, %d artifact-valid.\n",
		board.Summary.Runs, board.Summary.Resolved, board.Summary.Findings, board.Summary.TruePositives, board.Summary.FalsePositives,
		board.Summary.InputTokens, board.Summary.CachedTokens, board.Summary.OutputTokens, board.Summary.CostUSD, board.Summary.CostPerResolved, board.Summary.WallMS,
		board.Summary.MissingTerminal, board.Summary.ArtifactsValid)
	b.WriteString(ClassMarkdown(board.Summary.RecallMetrics, board.Summary.Findings))
	return b.String()
}
