package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"parrier/internal/events"
	"parrier/internal/report"
)

type scriptTool struct {
	id   string
	name string
	args string
}

type scriptReply struct {
	content    string
	tools      []scriptTool
	prompt     int
	cached     int
	completion int
	delay      time.Duration
}

type providerScript struct {
	mu       sync.Mutex
	replies  []scriptReply
	requests []map[string]any
}

func (p *providerScript) server(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/chat/completions" {
			t.Errorf("unexpected provider path %s", r.URL.Path)
		}
		var body map[string]any
		raw, readErr := io.ReadAll(r.Body)
		if err := json.Unmarshal(raw, &body); err != nil {
			if readErr != nil || r.Context().Err() != nil {
				// The client aborted mid-request (a pause/seize cancelled the
				// call): that is the behavior under test, not a script bug.
				return
			}
			t.Errorf("decode provider request: %v", err)
		}
		p.mu.Lock()
		p.requests = append(p.requests, body)
		reply := scriptReply{content: "script exhausted"}
		if len(p.replies) > 0 {
			reply = p.replies[0]
			p.replies = p.replies[1:]
		}
		p.mu.Unlock()
		if reply.delay > 0 {
			time.Sleep(reply.delay)
		}
		finish := "stop"
		message := map[string]any{"role": "assistant", "content": reply.content}
		if len(reply.tools) > 0 {
			finish = "tool_calls"
			calls := make([]any, 0, len(reply.tools))
			for _, tc := range reply.tools {
				calls = append(calls, map[string]any{
					"id": tc.id, "type": "function",
					"function": map[string]any{"name": tc.name, "arguments": tc.args},
				})
			}
			message["tool_calls"] = calls
		}
		if reply.prompt == 0 && reply.completion == 0 {
			reply.prompt, reply.completion = 10, 2
		}
		doc := map[string]any{
			"id": "chatcmpl-script", "object": "chat.completion", "created": 1, "model": "deepseek-chat",
			"choices": []any{map[string]any{"index": 0, "message": message, "finish_reason": finish}},
			"usage": map[string]any{
				"prompt_tokens": reply.prompt, "completion_tokens": reply.completion,
				"total_tokens":          reply.prompt + reply.completion,
				"prompt_tokens_details": map[string]any{"cached_tokens": reply.cached},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc)
	}))
}

func (p *providerScript) requestCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.requests)
}

func (p *providerScript) requestJSON(i int) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	data, _ := json.Marshal(p.requests[i])
	return string(data)
}

const (
	finishExec = "  Verdict: one critical SQL injection.\n\nThe login form is exploitable.  "
	finishMeth = "## Phases\n- recon\n- injection\n- validation"
	finishTech = "## Detail\n\nPayload `' OR 1=1 --` returned all rows.\n\n```\nverbatim evidence\n```"
)

func coverageReply() scriptReply {
	return scriptReply{
		prompt: 120, cached: 60, completion: 15,
		tools: []scriptTool{{id: "call-cov", name: "record_coverage", args: `{"surface":"POST /login","risk_area":"SQL injection","outcome":"reported","evidence":"request returned all rows"}`}},
	}
}

func findingReply() scriptReply {
	return scriptReply{
		prompt: 130, completion: 20,
		tools: []scriptTool{{id: "call-find", name: "record_finding", args: `{
			"title":"SQL injection in login","severity":"critical",
			"description":"The login form concatenates input into SQL.",
			"evidence":"POST /login with ' OR 1=1 -- returned every row; flag{parrier_phase1}",
			"poc":"curl -d \"user=' OR 1=1 --\" https://example.com/login",
			"cvss_score":9.8,"cvss_vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			"endpoints":["https://example.com/login"],"remediation":"Use parameterized queries.",
			"confidence_rationale":"Reproduced twice."
		}`}},
	}
}

// impactReply rules out further escalation on the critical finding filed by
// findingReply(). A confirmed medium+ finding starts with ImpactStatus
// unproven (recall v1) and finish_scan refuses until this or pursue_finding
// resolves it.
func impactReply() scriptReply {
	return scriptReply{
		prompt: 130, completion: 15,
		tools: []scriptTool{{id: "call-impact", name: "record_impact", args: `{"finding_id":"vuln-0001","status":"not_exploitable","evidence":"no further escalation path found in this engagement"}`}},
	}
}

func finishReply() scriptReply {
	args, _ := json.Marshal(map[string]any{
		"executive_summary": finishExec, "methodology": finishMeth, "technical_analysis": finishTech,
	})
	return scriptReply{
		prompt: 140, cached: 70, completion: 25,
		tools: []scriptTool{{id: "call-finish", name: "finish_scan", args: string(args)}},
	}
}

func badFinishReply() scriptReply {
	return scriptReply{
		prompt: 140, cached: 70, completion: 25,
		tools: []scriptTool{{id: "call-finish-bad", name: "finish_scan", args: `{"executive_summary":"","methodology":"m","technical_analysis":"t"}`}},
	}
}

func finalReply() scriptReply {
	return scriptReply{content: "report persisted; no more tool calls", prompt: 50, completion: 5}
}

// waitWorkersReply is the lead collecting background worker results. A worker
// call only starts the worker, so every scripted invoke is followed by this.
func waitWorkersReply() scriptReply {
	return scriptReply{prompt: 100, completion: 5, tools: []scriptTool{{id: "wait", name: "wait_for_workers", args: `{}`}}}
}

func lifecycleReplies(withTextOnly bool) []scriptReply {
	var replies []scriptReply
	if withTextOnly {
		replies = append(replies, scriptReply{content: "thinking about the target", prompt: 100, completion: 10})
	}
	return append(replies, coverageReply(), findingReply(), impactReply(), finishReply(), finalReply())
}

func pricedOptions(t *testing.T, out *strings.Builder, serverURL string, budget float64) Options {
	t.Helper()
	opts := testOptions(t, out, "https://example.com/")
	opts.Settings.Model = "deepseek/deepseek-chat"
	opts.Settings.APIKey = "test-key"
	opts.Settings.APIKeySet = true
	opts.Settings.APIBase = serverURL
	opts.Settings.Timeout = 5 * time.Second
	opts.Settings.BudgetUSD = budget
	in, cached, output := 0.5, 0.1, 2.0
	opts.Settings.PriceInputPerMTok = &in
	opts.Settings.PriceCachedInputPerMTok = &cached
	opts.Settings.PriceOutputPerMTok = &output
	return opts
}

func decodeTyped[T any](t *testing.T, evs []parsedEvent, typ string) []T {
	t.Helper()
	var out []T
	for _, env := range evs {
		var head struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(env.Event, &head); err != nil {
			t.Fatal(err)
		}
		if head.Type != typ {
			continue
		}
		var v T
		if err := json.Unmarshal(env.Event, &v); err != nil {
			t.Fatal(err)
		}
		out = append(out, v)
	}
	return out
}

func TestE2ELifecycleFindingCoverageFinishScan(t *testing.T) {
	script := &providerScript{replies: lifecycleReplies(true)}
	server := script.server(t)
	defer server.Close()

	var out strings.Builder
	opts := pricedOptions(t, &out, server.URL, 1)
	opts.Settings.Objective = `flag\{[^}]+\}`

	res, err := RunHeadless(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 2 || res.Reason != "finished_by_tool" {
		t.Fatalf("result=%+v", res)
	}
	if script.requestCount() != 6 {
		t.Fatalf("provider requests=%d, want 6 (text retry + 4 lifecycle calls + final answer)", script.requestCount())
	}
	// The second request is the retry after the text-only turn.
	if !strings.Contains(script.requestJSON(1), "previous reply used no tools") {
		t.Fatalf("feedback missing from retry request: %s", script.requestJSON(1))
	}

	evs := parseEvents(t, out.String())
	if len(decodeTyped[map[string]any](t, evs, "finding_recorded")) != 1 ||
		len(decodeTyped[map[string]any](t, evs, "coverage_recorded")) != 1 {
		t.Fatalf("lifecycle events missing: %v", eventTypes(evs))
	}
	objective := decodeTyped[struct {
		Pattern   string `json:"pattern"`
		FindingID string `json:"finding_id"`
	}](t, evs, "objective_met")
	if len(objective) != 1 || objective[0].FindingID != "vuln-0001" || objective[0].Pattern != `flag\{[^}]+\}` {
		t.Fatalf("objective=%+v", objective)
	}
	completed := decodeTyped[struct {
		ExecutiveSummary  string `json:"executive_summary"`
		Methodology       string `json:"methodology"`
		TechnicalAnalysis string `json:"technical_analysis"`
	}](t, evs, "scan_completed")
	if len(completed) != 1 || completed[0].ExecutiveSummary != finishExec ||
		completed[0].Methodology != finishMeth || completed[0].TechnicalAnalysis != finishTech {
		t.Fatalf("scan_completed=%+v", completed)
	}
	finished := decodeTyped[struct {
		Status string `json:"status"`
		Totals struct {
			SpentUSD     float64 `json:"spent_usd"`
			CostComplete *bool   `json:"cost_complete"`
		} `json:"totals"`
	}](t, evs, "run_finished")
	if len(finished) != 1 || finished[0].Status != "completed" || finished[0].Totals.CostComplete == nil ||
		!*finished[0].Totals.CostComplete || finished[0].Totals.SpentUSD <= 0 {
		t.Fatalf("run_finished=%+v", finished)
	}

	usages := decodeTyped[struct {
		Agent             string  `json:"agent"`
		SpentUSD          float64 `json:"spent_usd"`
		InputTokens       int64   `json:"input_tokens"`
		OutputTokens      int64   `json:"output_tokens"`
		CachedInputTokens int64   `json:"cached_input_tokens"`
		CacheHitPct       float64 `json:"cache_hit_pct"`
	}](t, evs, "usage_updated")
	if len(usages) != 6 {
		t.Fatalf("usage_updated count=%d", len(usages))
	}
	lastUsage := usages[len(usages)-1]
	if lastUsage.Agent != "lead" || lastUsage.InputTokens != 670 || lastUsage.OutputTokens != 90 ||
		lastUsage.CachedInputTokens != 130 || lastUsage.SpentUSD <= 0 || lastUsage.CacheHitPct <= 0 {
		t.Fatalf("last usage=%+v", lastUsage)
	}
	budgets := decodeTyped[struct {
		SpentUSD     float64 `json:"spent_usd"`
		CapUSD       float64 `json:"cap_usd"`
		InputTokens  int64   `json:"input_tokens"`
		CachedTokens int64   `json:"cached_input_tokens"`
		CostComplete *bool   `json:"cost_complete"`
	}](t, evs, "budget_updated")
	if len(budgets) != 6 {
		t.Fatalf("budget_updated count=%d", len(budgets))
	}
	lastBudget := budgets[len(budgets)-1]
	if lastBudget.SpentUSD != lastUsage.SpentUSD || lastBudget.InputTokens != 670 ||
		lastBudget.CachedTokens != 130 || lastBudget.CostComplete == nil || !*lastBudget.CostComplete {
		t.Fatalf("last budget=%+v", lastBudget)
	}

	// Artifacts.
	var record struct {
		Status string `json:"status"`
		Usage  struct {
			Requests     int     `json:"requests"`
			InputTokens  int     `json:"input_tokens"`
			OutputTokens int     `json:"output_tokens"`
			Cost         float64 `json:"cost"`
			Agents       []struct {
				AgentName string  `json:"agent_name"`
				Cost      float64 `json:"cost"`
				Requests  int     `json:"requests"`
			} `json:"agents"`
		} `json:"llm_usage"`
	}
	readJSONFile(t, filepath.Join(res.RunDir, "run.json"), &record)
	if record.Status != "completed" || record.Usage.Requests != 6 || record.Usage.InputTokens != 670 ||
		record.Usage.OutputTokens != 90 || len(record.Usage.Agents) != 1 ||
		record.Usage.Agents[0].Requests != 6 || math.Abs(record.Usage.Agents[0].Cost-record.Usage.Cost) > 1e-9 {
		t.Fatalf("run.json=%+v", record)
	}
	wantCost := (540*0.5 + 130*0.1 + 90*2.0) / 1e6
	if math.Abs(record.Usage.Cost-wantCost) > 1e-9 {
		t.Fatalf("cost=%v want %v", record.Usage.Cost, wantCost)
	}

	var findings []report.Finding
	readJSONFile(t, filepath.Join(res.RunDir, "vulnerabilities.json"), &findings)
	if len(findings) != 1 || findings[0].ID != "vuln-0001" || findings[0].Severity != "critical" ||
		findings[0].CVSS == nil || *findings[0].CVSS != 9.8 || findings[0].Remediation == "" ||
		len(findings[0].Endpoints) != 1 || findings[0].DetectedAt == "" {
		t.Fatalf("findings=%+v", findings)
	}
	var cov report.Coverage
	readJSONFile(t, filepath.Join(res.RunDir, "coverage.json"), &cov)
	if len(cov.Entries) != 1 || cov.Entries[0].Outcome != "reported" || cov.Summary.FindingsFiled != 1 ||
		!cov.Completeness.Complete {
		t.Fatalf("coverage=%+v", cov)
	}
	reportMD, _ := os.ReadFile(filepath.Join(res.RunDir, "penetration_test_report.md"))
	// Prose is normalised (trimmed, headings demoted below the report's ## sections), not verbatim.
	for _, want := range []string{strings.TrimSpace(finishExec), "### Phases", "- validation", "### Detail", "returned all rows.", "verbatim evidence", "## Findings Summary", "| vuln-0001 |"} {
		if !strings.Contains(string(reportMD), want) {
			t.Fatalf("report missing section text %q:\n%s", want, reportMD)
		}
	}
}

func TestE2ERefusedFinishScanThenSuccess(t *testing.T) {
	script := &providerScript{replies: []scriptReply{
		coverageReply(),
		badFinishReply(),
		finishReply(),
		finalReply(),
	}}
	server := script.server(t)
	defer server.Close()

	var out strings.Builder
	opts := pricedOptions(t, &out, server.URL, 1)
	res, err := RunHeadless(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 || res.Reason != "finished_by_tool" {
		t.Fatalf("result=%+v", res)
	}
	if script.requestCount() != 4 {
		t.Fatalf("provider requests=%d want 4", script.requestCount())
	}
	evs := parseEvents(t, out.String())
	results := decodeTyped[struct {
		Tool    string `json:"tool"`
		OK      *bool  `json:"ok"`
		Summary string `json:"summary"`
	}](t, evs, "tool_result")
	var finishResults []struct {
		OK      bool
		Summary string
	}
	for _, r := range results {
		if r.Tool == "finish_scan" && r.OK != nil {
			finishResults = append(finishResults, struct {
				OK      bool
				Summary string
			}{*r.OK, r.Summary})
		}
	}
	if len(finishResults) != 2 || finishResults[0].OK || !finishResults[1].OK {
		t.Fatalf("finish results=%+v", finishResults)
	}
	if !strings.Contains(finishResults[0].Summary, "executive_summary cannot be empty") {
		t.Fatalf("refusal summary=%q", finishResults[0].Summary)
	}
	completed := decodeTyped[map[string]any](t, evs, "scan_completed")
	if len(completed) != 1 {
		t.Fatalf("scan_completed count=%d", len(completed))
	}
}

func TestE2EBudgetCap(t *testing.T) {
	script := &providerScript{replies: []scriptReply{{
		content: "expensive turn", prompt: 1_000_000, completion: 1_000_000,
	}}}
	server := script.server(t)
	defer server.Close()

	var out strings.Builder
	opts := testOptions(t, &out, "https://example.com/")
	opts.Settings.Model = "deepseek/deepseek-chat"
	opts.Settings.APIKey = "k"
	opts.Settings.APIBase = server.URL
	opts.Settings.BudgetUSD = 0.5
	in, cached, output := 1.0, 0.0, 1.0
	opts.Settings.PriceInputPerMTok = &in
	opts.Settings.PriceCachedInputPerMTok = &cached
	opts.Settings.PriceOutputPerMTok = &output

	res, err := RunHeadless(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 3 || res.Reason != "budget_cap" {
		t.Fatalf("result=%+v", res)
	}
	if script.requestCount() != 1 {
		t.Fatalf("provider requests=%d, want 1 (stop on metered turn)", script.requestCount())
	}
	evs := parseEvents(t, out.String())
	budgets := decodeTyped[struct {
		SpentUSD     float64 `json:"spent_usd"`
		CapUSD       float64 `json:"cap_usd"`
		CostComplete *bool   `json:"cost_complete"`
	}](t, evs, "budget_updated")
	if len(budgets) != 1 || budgets[0].SpentUSD != 2.0 || budgets[0].CapUSD != 0.5 ||
		budgets[0].CostComplete == nil || !*budgets[0].CostComplete {
		t.Fatalf("budgets=%+v", budgets)
	}
	finished := decodeTyped[struct {
		Status string `json:"status"`
		Reason string `json:"reason"`
	}](t, evs, "run_finished")
	if len(finished) != 1 || finished[0].Status != "budget_cap" || finished[0].Reason != "budget cap reached" {
		t.Fatalf("run_finished=%+v", finished)
	}
	var record struct {
		Status string `json:"status"`
		Usage  struct {
			Cost float64 `json:"cost"`
		} `json:"llm_usage"`
	}
	readJSONFile(t, filepath.Join(res.RunDir, "run.json"), &record)
	if record.Status != "stopped" || record.Usage.Cost != 2.0 {
		t.Fatalf("run.json=%+v", record)
	}
	reportMD, _ := os.ReadFile(filepath.Join(res.RunDir, "penetration_test_report.md"))
	if !strings.Contains(string(reportMD), "budget cap reached") {
		t.Fatalf("report missing budget stop:\n%s", reportMD)
	}
}

func TestE2EMaxTurnsStops(t *testing.T) {
	coverage := func(id, surface string) scriptReply {
		args, _ := json.Marshal(map[string]any{"surface": surface, "risk_area": "auth", "outcome": "no_issue_found"})
		return scriptReply{prompt: 20, completion: 5, tools: []scriptTool{{id: id, name: "record_coverage", args: string(args)}}}
	}
	script := &providerScript{replies: []scriptReply{coverage("c1", "GET /a"), coverage("c2", "GET /b")}}
	server := script.server(t)
	defer server.Close()

	var out strings.Builder
	opts := pricedOptions(t, &out, server.URL, 0)
	opts.Settings.MaxTurns = 2
	res, err := RunHeadless(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 3 || res.Reason != "max_turns" {
		t.Fatalf("result=%+v", res)
	}
	if script.requestCount() != 2 {
		t.Fatalf("provider requests=%d", script.requestCount())
	}
	evs := parseEvents(t, out.String())
	finished := decodeTyped[struct {
		Status string `json:"status"`
	}](t, evs, "run_finished")
	if len(finished) != 1 || finished[0].Status != "max_turns" {
		t.Fatalf("run_finished=%+v", finished)
	}
}

func TestE2EPricingPreflightRefusesBeforeModelCall(t *testing.T) {
	script := &providerScript{}
	server := script.server(t)
	defer server.Close()
	var out strings.Builder
	opts := testOptions(t, &out, "https://example.com/")
	opts.Settings.Model = "deepseek/deepseek-chat"
	opts.Settings.APIKey = "k"
	opts.Settings.APIBase = server.URL
	opts.Settings.BudgetUSD = 1

	res, err := RunHeadless(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 1 || res.Reason != "config_error" {
		t.Fatalf("result=%+v", res)
	}
	if script.requestCount() != 0 {
		t.Fatalf("provider was called %d times", script.requestCount())
	}
	reportMD, _ := os.ReadFile(filepath.Join(res.RunDir, "penetration_test_report.md"))
	if !strings.Contains(string(reportMD), "pricing is unknown or incomplete") {
		t.Fatalf("report:\n%s", reportMD)
	}
}

func TestE2EInvalidObjectiveBeforeModelCall(t *testing.T) {
	script := &providerScript{}
	server := script.server(t)
	defer server.Close()
	var out strings.Builder
	opts := pricedOptions(t, &out, server.URL, 0)
	opts.Settings.Objective = "["
	res, err := RunHeadless(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 1 || res.Reason != "config_error" || script.requestCount() != 0 {
		t.Fatalf("result=%+v requests=%d", res, script.requestCount())
	}
}

func TestE2ETextOnlyStop(t *testing.T) {
	script := &providerScript{}
	for i := 0; i < 4; i++ {
		script.replies = append(script.replies, scriptReply{content: fmt.Sprintf("still thinking %d", i), prompt: 20, completion: 5})
	}
	server := script.server(t)
	defer server.Close()

	var out strings.Builder
	opts := pricedOptions(t, &out, server.URL, 0)
	res, err := RunHeadless(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 3 || res.Reason != "text_only_stop" {
		t.Fatalf("result=%+v", res)
	}
	if script.requestCount() != 4 {
		t.Fatalf("provider requests=%d, want 4", script.requestCount())
	}
	evs := parseEvents(t, out.String())
	finished := decodeTyped[struct {
		Status string `json:"status"`
		Reason string `json:"reason"`
	}](t, evs, "run_finished")
	if len(finished) != 1 || finished[0].Status != "text_only_stop" ||
		finished[0].Reason != "agent kept replying with text without terminating" {
		t.Fatalf("run_finished=%+v", finished)
	}
	var record struct {
		Status string `json:"status"`
	}
	readJSONFile(t, filepath.Join(res.RunDir, "run.json"), &record)
	if record.Status != "stopped" {
		t.Fatalf("status=%q", record.Status)
	}
	var cov report.Coverage
	readJSONFile(t, filepath.Join(res.RunDir, "coverage.json"), &cov)
	if cov.Completeness.ExitReason == nil || *cov.Completeness.ExitReason != "text_only_stop" {
		t.Fatalf("coverage completeness=%+v", cov.Completeness)
	}
}

func TestE2EUnknownPricingUnbudgeted(t *testing.T) {
	script := &providerScript{replies: lifecycleReplies(false)}
	server := script.server(t)
	defer server.Close()

	var out strings.Builder
	opts := testOptions(t, &out, "https://example.com/")
	opts.Settings.Model = "deepseek/deepseek-chat"
	opts.Settings.APIKey = "k"
	opts.Settings.APIBase = server.URL
	opts.Settings.BudgetUSD = 0

	res, err := RunHeadless(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 2 {
		t.Fatalf("result=%+v", res)
	}
	evs := parseEvents(t, out.String())
	budgets := decodeTyped[struct {
		SpentUSD     float64 `json:"spent_usd"`
		CostComplete *bool   `json:"cost_complete"`
	}](t, evs, "budget_updated")
	if len(budgets) == 0 {
		t.Fatal("no budget events")
	}
	for _, b := range budgets {
		if b.SpentUSD != 0 || b.CostComplete == nil || *b.CostComplete {
			t.Fatalf("budget=%+v", b)
		}
	}
	finished := decodeTyped[struct {
		Totals struct {
			CostComplete *bool `json:"cost_complete"`
		} `json:"totals"`
	}](t, evs, "run_finished")
	if len(finished) != 1 || finished[0].Totals.CostComplete == nil || *finished[0].Totals.CostComplete {
		t.Fatalf("run_finished=%+v", finished)
	}
	var record struct {
		Usage struct {
			Cost float64 `json:"cost"`
		} `json:"llm_usage"`
	}
	readJSONFile(t, filepath.Join(res.RunDir, "run.json"), &record)
	if record.Usage.Cost != 0 {
		t.Fatalf("unknown pricing fabricated a cost: %v", record.Usage.Cost)
	}
}

func TestE2EStaleWatchdogEmitsOnceThenLive(t *testing.T) {
	script := &providerScript{}
	script.replies = append(script.replies, scriptReply{content: "slow turn", prompt: 20, completion: 5, delay: 300 * time.Millisecond})
	for i := 0; i < 3; i++ {
		script.replies = append(script.replies, scriptReply{content: fmt.Sprintf("still thinking %d", i), prompt: 20, completion: 5})
	}
	server := script.server(t)
	defer server.Close()

	var out strings.Builder
	opts := pricedOptions(t, &out, server.URL, 0)
	opts.Settings.StaleAfter = 80 * time.Millisecond
	opts.Settings.StaleCheckInterval = 10 * time.Millisecond
	res, err := RunHeadless(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 3 {
		t.Fatalf("result=%+v", res)
	}
	evs := parseEvents(t, out.String())
	statuses := decodeTyped[struct {
		Status string `json:"status"`
	}](t, evs, "run_status_changed")
	var sequence []string
	for _, s := range statuses {
		sequence = append(sequence, s.Status)
	}
	// Stale once per stall: never twice without a live in between, and the
	// run goes live again after it. A loaded machine can stall a fast turn
	// past StaleAfter too; a second stale after a live is then correct.
	staleCount, liveAfter, prev := 0, false, ""
	for _, s := range sequence {
		if s == events.StatusStale {
			if prev == events.StatusStale {
				t.Fatalf("stale repeated within one stall: %v", sequence)
			}
			staleCount++
		}
		if staleCount > 0 && s == events.StatusLive {
			liveAfter = true
		}
		prev = s
	}
	if staleCount == 0 || !liveAfter {
		t.Fatalf("status sequence=%v", sequence)
	}
}

type routingProvider struct {
	mu       sync.Mutex
	queues   map[string][]scriptReply
	requests []routedRequest
}

type routedRequest struct {
	role string
	body map[string]any
}

func (p *routingProvider) server(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode provider request: %v", err)
		}
		role := routeRole(body)
		p.mu.Lock()
		p.requests = append(p.requests, routedRequest{role: role, body: body})
		queue := p.queues[role]
		reply := scriptReply{content: "script exhausted"}
		if len(queue) > 0 {
			reply = queue[0]
			p.queues[role] = queue[1:]
		}
		p.mu.Unlock()
		if reply.delay > 0 {
			time.Sleep(reply.delay)
		}
		writeScriptedReply(t, w, reply)
	}))
}

func routeRole(body map[string]any) string {
	messages, _ := body["messages"].([]any)
	for _, m := range messages {
		msg, _ := m.(map[string]any)
		if msg["role"] != "system" {
			continue
		}
		content, _ := msg["content"].(string)
		switch {
		case strings.Contains(content, "worker role="):
			return "worker"
		case strings.Contains(content, "Parrier reviewer"):
			return "reviewer"
		default:
			return "lead"
		}
	}
	return "lead"
}

func writeScriptedReply(t *testing.T, w http.ResponseWriter, reply scriptReply) {
	t.Helper()
	finish := "stop"
	message := map[string]any{"role": "assistant", "content": reply.content}
	if len(reply.tools) > 0 {
		finish = "tool_calls"
		calls := make([]any, 0, len(reply.tools))
		for _, tc := range reply.tools {
			calls = append(calls, map[string]any{
				"id": tc.id, "type": "function",
				"function": map[string]any{"name": tc.name, "arguments": tc.args},
			})
		}
		message["tool_calls"] = calls
	}
	if reply.prompt == 0 && reply.completion == 0 {
		reply.prompt, reply.completion = 10, 2
	}
	doc := map[string]any{
		"id": "chatcmpl-route", "object": "chat.completion", "created": 1, "model": "deepseek-chat",
		"choices": []any{map[string]any{"index": 0, "message": message, "finish_reason": finish}},
		"usage": map[string]any{
			"prompt_tokens": reply.prompt, "completion_tokens": reply.completion,
			"total_tokens":          reply.prompt + reply.completion,
			"prompt_tokens_details": map[string]any{"cached_tokens": reply.cached},
		},
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(doc)
}

func (p *routingProvider) roleRequests(role string) []routedRequest {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []routedRequest
	for _, r := range p.requests {
		if r.role == role {
			out = append(out, r)
		}
	}
	return out
}

func (p *routingProvider) hasTool(role, name string) bool {
	for _, req := range p.roleRequests(role) {
		tools, _ := req.body["tools"].([]any)
		for _, t := range tools {
			m, _ := t.(map[string]any)
			if m["type"] != "function" {
				continue
			}
			fn, _ := m["function"].(map[string]any)
			if fn["name"] == name {
				return true
			}
		}
	}
	return false
}

func (p *routingProvider) modelForRole(role string) string {
	reqs := p.roleRequests(role)
	if len(reqs) == 0 {
		return ""
	}
	model, _ := reqs[0].body["model"].(string)
	return model
}

func graphOptions(t *testing.T, out *strings.Builder, server string, budget float64) Options {
	opts := pricedOptions(t, out, server, budget)
	opts.Settings.WorkerModel = "deepseek/deepseek-reasoner"
	opts.Settings.MaxTotalAgents = 10
	opts.Settings.MaxAgentDepth = 2
	opts.Settings.MaxConcurrentAgents = 4
	opts.Settings.MaxChildTurns = 10
	return opts
}

func TestE2EGraphWorkerSharesFindingsAndCoverage(t *testing.T) {
	leadSpawn := scriptReply{prompt: 100, completion: 10, tools: []scriptTool{{id: "spawn", name: "spawn_agents", args: `{"agents":[{"role":"recon","task":"map the login form and file one finding"}]}`}}}
	leadInvoke := scriptReply{prompt: 100, completion: 10, tools: []scriptTool{{id: "call", name: "recon", args: `{"request":"map the login form and file one finding"}`}}}
	leadCoverage := scriptReply{prompt: 100, completion: 10, tools: []scriptTool{{id: "cov", name: "record_coverage", args: `{"surface":"POST /login","risk_area":"SQL injection","outcome":"reported","evidence":"worker reproduced it"}`}}}
	leadFinish := finishReply()
	leadFinal := finalReply()
	workerFinding := scriptReply{prompt: 100, completion: 20, tools: []scriptTool{{id: "wf", name: "record_finding", args: `{"title":"Worker SQLi","severity":"critical","description":"worker confirmed injection","evidence":"' OR 1=1 -- flag{worker_shared}","cvss_score":9.8,"remediation":"parameterize"}`}}}
	// A confirmed medium+ finding starts with ImpactStatus unproven and blocks
	// finish_scan (recall v1); the worker records the ruling before agent_finish.
	workerImpact := scriptReply{prompt: 100, completion: 10, tools: []scriptTool{{id: "wimp", name: "record_impact", args: `{"finding_id":"vuln-0001","status":"not_exploitable","evidence":"no further escalation path found in this engagement"}`}}}
	workerFinish := scriptReply{prompt: 100, completion: 10, tools: []scriptTool{{id: "wfin", name: "agent_finish", args: `{"summary":"found SQLi and filed it","success":true,"open_items":[]}`}}}

	script := &routingProvider{queues: map[string][]scriptReply{
		"lead":   {leadSpawn, leadInvoke, waitWorkersReply(), leadCoverage, leadFinish, leadFinal},
		"worker": {workerFinding, workerImpact, workerFinish},
	}}
	server := script.server(t)
	defer server.Close()

	var out strings.Builder
	opts := graphOptions(t, &out, server.URL, 0)
	opts.Settings.Objective = `flag\{[^}]+\}`
	res, err := RunHeadless(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 2 || res.Reason != "finished_by_tool" {
		t.Fatalf("result=%+v", res)
	}
	if script.modelForRole("lead") != "deepseek-chat" || script.modelForRole("worker") != "deepseek-reasoner" {
		t.Fatalf("lead model=%q worker model=%q", script.modelForRole("lead"), script.modelForRole("worker"))
	}
	if !script.hasTool("lead", "spawn_agents") || !script.hasTool("lead", "finish_scan") {
		t.Fatal("lead tools missing spawn/finish")
	}
	if script.hasTool("worker", "finish_scan") {
		t.Fatal("worker inherited finish_scan")
	}
	if !script.hasTool("worker", "agent_finish") {
		t.Fatal("worker missing agent_finish")
	}
	if !script.hasTool("worker", "spawn_agents") {
		t.Fatal("nested depth 1 worker should receive bounded spawn tools")
	}

	evs := parseEvents(t, out.String())
	var workerStarted, workerFinished bool
	for _, ev := range decodeTyped[struct {
		Name   string `json:"name"`
		Role   string `json:"role"`
		Status string `json:"status"`
	}](t, evs, "agent_started") {
		if ev.Name == "recon" && ev.Role == "recon" {
			workerStarted = true
		}
	}
	for _, ev := range decodeTyped[struct {
		Name   string `json:"name"`
		Status string `json:"status"`
	}](t, evs, "agent_finished") {
		if ev.Name == "recon" && ev.Status == events.AgentCompleted {
			workerFinished = true
		}
	}
	if !workerStarted || !workerFinished {
		t.Fatalf("worker lifecycle missing: started=%v finished=%v", workerStarted, workerFinished)
	}
	findings := decodeTyped[struct {
		ID        string `json:"id"`
		AgentName string `json:"agent_name"`
	}](t, evs, "finding_recorded")
	if len(findings) != 1 || findings[0].AgentName != "recon" || findings[0].ID != "vuln-0001" {
		t.Fatalf("finding events=%+v", findings)
	}
	if len(decodeTyped[map[string]any](t, evs, "objective_met")) != 1 ||
		len(decodeTyped[map[string]any](t, evs, "scan_completed")) != 1 {
		t.Fatalf("objective/scan events missing: %v", eventTypes(evs))
	}

	var rec report.RunRecord
	readJSONFile(t, filepath.Join(res.RunDir, "run.json"), &rec)
	if rec.Status != "completed" {
		t.Fatalf("run status=%q", rec.Status)
	}
	if len(rec.LLMUsage.Agents) < 2 {
		t.Fatalf("worker usage missing from run.json: %+v", rec.LLMUsage.Agents)
	}
	var findingDocs []report.Finding
	readJSONFile(t, filepath.Join(res.RunDir, "vulnerabilities.json"), &findingDocs)
	if len(findingDocs) != 1 || findingDocs[0].AgentName != "recon" {
		t.Fatalf("finding artifacts=%+v", findingDocs)
	}
	var cov report.Coverage
	readJSONFile(t, filepath.Join(res.RunDir, "coverage.json"), &cov)
	names := map[string]string{}
	for _, a := range cov.MachineObserved.Agents {
		names[a.AgentName] = a.Status
	}
	if names["lead"] != "completed" || names["recon"] != "completed" {
		t.Fatalf("machine_observed agents=%+v", cov.MachineObserved.Agents)
	}
}

// The lead spawns a worker (registration), invokes it by name, which starts it
// in the background and returns at once, then collects its completion with
// wait_for_workers. list_agents reflects the roster.
func TestE2EWorkerInvokeRunsInBackground(t *testing.T) {
	leadCoverage := scriptReply{prompt: 100, completion: 5, tools: []scriptTool{{id: "cov", name: "record_coverage", args: `{"surface":"GET /","risk_area":"auth","outcome":"no_issue_found","evidence":"checked"}`}}}
	leadSpawn := scriptReply{prompt: 100, completion: 5, tools: []scriptTool{{id: "spawn", name: "spawn_agents", args: `{"agents":[{"role":"validate","task":"independent check"}]}`}}}
	leadList := scriptReply{prompt: 100, completion: 5, tools: []scriptTool{{id: "ls", name: "list_agents", args: `{}`}}}
	leadInvoke := scriptReply{prompt: 100, completion: 5, tools: []scriptTool{{id: "call", name: "validate", args: `{"request":"independent check"}`}}}
	leadFinishOK := finishReply()
	leadFinal := finalReply()
	workerFinish := scriptReply{prompt: 100, completion: 5, tools: []scriptTool{{id: "wfin", name: "agent_finish", args: `{"summary":"validation done","success":true}`}}}

	script := &routingProvider{queues: map[string][]scriptReply{
		"lead":   {leadCoverage, leadSpawn, leadList, leadInvoke, waitWorkersReply(), leadFinishOK, leadFinal},
		"worker": {workerFinish},
	}}
	server := script.server(t)
	defer server.Close()

	var out strings.Builder
	opts := graphOptions(t, &out, server.URL, 0)
	res, err := RunHeadless(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 || res.Reason != "finished_by_tool" {
		t.Fatalf("result=%+v", res)
	}
	evs := parseEvents(t, out.String())
	var started, finished bool
	for _, ev := range decodeTyped[struct {
		Name   string `json:"name"`
		Role   string `json:"role"`
		Status string `json:"status"`
	}](t, evs, "agent_started") {
		if ev.Name == "validate" && ev.Role == "validate" {
			started = true
		}
	}
	for _, ev := range decodeTyped[struct {
		Name   string `json:"name"`
		Status string `json:"status"`
	}](t, evs, "agent_finished") {
		if ev.Name == "validate" && ev.Status == events.AgentCompleted {
			finished = true
		}
	}
	if !started || !finished {
		t.Fatalf("worker lifecycle missing: started=%v finished=%v", started, finished)
	}
}

func TestE2EReviewerTypedVerdictAndToolIsolation(t *testing.T) {
	leadCoverage := scriptReply{prompt: 100, completion: 5, tools: []scriptTool{{id: "cov", name: "record_coverage", args: `{"surface":"GET /","risk_area":"auth","outcome":"no_issue_found","evidence":"checked"}`}}}
	leadReview := scriptReply{prompt: 100, completion: 5, tools: []scriptTool{{id: "review", name: "review_scan", args: `{}`}}}
	leadClose := scriptReply{prompt: 100, completion: 5, tools: []scriptTool{{id: "close", name: "record_coverage", args: `{"surface":"no auth bypass evidence","risk_area":"worker open item (reviewer)","outcome":"ruled_out","evidence":"retested; auth enforced on every route"}`}}}
	leadFinish := finishReply()
	leadFinal := finalReply()
	reviewSubmit := scriptReply{prompt: 100, completion: 5, tools: []scriptTool{{id: "submit", name: "submit_review", args: `{"verdict":"needs_changes","summary":"coverage is thin","issues":["no auth bypass evidence"],"confidence":"medium"}`}}}
	reviewFinal := finalReply()

	script := &routingProvider{queues: map[string][]scriptReply{
		"lead":     {leadCoverage, leadReview, leadClose, leadFinish, leadFinal},
		"reviewer": {reviewSubmit, reviewFinal},
	}}
	server := script.server(t)
	defer server.Close()

	var out strings.Builder
	opts := graphOptions(t, &out, server.URL, 0)
	res, err := RunHeadless(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("result=%+v", res)
	}
	if !script.hasTool("reviewer", "submit_review") ||
		script.hasTool("reviewer", "finish_scan") || script.hasTool("reviewer", "spawn_agents") ||
		script.hasTool("reviewer", "record_finding") {
		t.Fatalf("reviewer tool isolation failed")
	}
	evs := parseEvents(t, out.String())
	reviewerStarted, reviewerFinished := false, false
	for _, ev := range decodeTyped[struct {
		Name   string `json:"name"`
		Role   string `json:"role"`
		Status string `json:"status"`
	}](t, evs, "agent_started") {
		if ev.Name == "reviewer" && ev.Role == "reviewer" {
			reviewerStarted = true
		}
	}
	for _, ev := range decodeTyped[struct {
		Name   string `json:"name"`
		Status string `json:"status"`
	}](t, evs, "agent_finished") {
		if ev.Name == "reviewer" && ev.Status == events.AgentCompleted {
			reviewerFinished = true
		}
	}
	if !reviewerStarted || !reviewerFinished {
		t.Fatalf("reviewer lifecycle missing")
	}
	results := decodeTyped[struct {
		Tool    string `json:"tool"`
		Summary string `json:"summary"`
	}](t, evs, "tool_result")
	reviewSeen := false
	for _, r := range results {
		if r.Tool == "review_scan" && strings.Contains(r.Summary, "needs_changes") {
			reviewSeen = true
		}
	}
	if !reviewSeen {
		t.Fatalf("review verdict not returned to lead: %+v", results)
	}
	var cov report.Coverage
	readJSONFile(t, filepath.Join(res.RunDir, "coverage.json"), &cov)
	found := false
	for _, a := range cov.MachineObserved.Agents {
		if a.AgentName == "reviewer" && a.Status == "completed" {
			found = true
		}
	}
	if !found {
		t.Fatalf("reviewer absent from machine_observed: %+v", cov.MachineObserved.Agents)
	}
}

func TestE2EGraphWorkerBudgetReserve(t *testing.T) {
	leadSpawn := scriptReply{prompt: 100, completion: 5, tools: []scriptTool{{id: "spawn", name: "spawn_agents", args: `{"agents":[{"role":"exploit","task":"expensive probe"}]}`}}}
	leadInvoke := scriptReply{prompt: 100, completion: 5, tools: []scriptTool{{id: "call", name: "exploit", args: `{"request":"expensive probe"}`}}}
	leadCoverage := scriptReply{prompt: 100, completion: 5, tools: []scriptTool{{id: "cov", name: "record_coverage", args: `{"surface":"GET /","risk_area":"auth","outcome":"no_issue_found","evidence":"checked"}`}}}
	leadFinish := finishReply()
	leadFinal := finalReply()
	workerExpensive := scriptReply{content: "expensive text-only turn", prompt: 100, completion: 950_000}

	script := &routingProvider{queues: map[string][]scriptReply{
		"lead":   {leadSpawn, leadInvoke, waitWorkersReply(), leadCoverage, leadFinish, leadFinal},
		"worker": {workerExpensive},
	}}
	server := script.server(t)
	defer server.Close()

	var out strings.Builder
	opts := graphOptions(t, &out, server.URL, 1.0)
	in, cached, output := 0.0, 0.0, 1.0
	opts.Settings.PriceInputPerMTok = &in
	opts.Settings.PriceCachedInputPerMTok = &cached
	opts.Settings.PriceOutputPerMTok = &output
	res, err := RunHeadless(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 || res.Reason != "finished_by_tool" {
		t.Fatalf("result=%+v", res)
	}
	evs := parseEvents(t, out.String())
	var workerExit bool
	for _, ev := range decodeTyped[struct {
		Name   string `json:"name"`
		Status string `json:"status"`
	}](t, evs, "agent_finished") {
		if ev.Name == "exploit" && ev.Status == events.AgentExited {
			workerExit = true
		}
	}
	if !workerExit {
		t.Fatalf("worker did not stop at its reserve: %v", eventTypes(evs))
	}
	budgets := decodeTyped[struct {
		SpentUSD float64 `json:"spent_usd"`
		CapUSD   float64 `json:"cap_usd"`
	}](t, evs, "budget_updated")
	if len(budgets) == 0 || budgets[len(budgets)-1].SpentUSD < 0.95 || budgets[len(budgets)-1].SpentUSD >= 1.0 || budgets[len(budgets)-1].CapUSD != 1.0 {
		t.Fatalf("budgets=%+v", budgets)
	}
	var cov report.Coverage
	readJSONFile(t, filepath.Join(res.RunDir, "coverage.json"), &cov)
	for _, a := range cov.MachineObserved.Agents {
		if a.AgentName == "exploit" && a.Status == events.AgentExited {
			return
		}
	}
	t.Fatalf("worker status absent from coverage: %+v", cov.MachineObserved.Agents)
}

func TestE2EGraphChildTurnCap(t *testing.T) {
	leadSpawn := scriptReply{prompt: 100, completion: 5, tools: []scriptTool{{id: "spawn", name: "spawn_agents", args: `{"agents":[{"role":"recon","task":"one turn only"}]}`}}}
	leadInvoke := scriptReply{prompt: 100, completion: 5, tools: []scriptTool{{id: "call", name: "recon", args: `{"request":"one turn only"}`}}}
	leadCoverage := scriptReply{prompt: 100, completion: 5, tools: []scriptTool{{id: "cov", name: "record_coverage", args: `{"surface":"GET /","risk_area":"auth","outcome":"no_issue_found","evidence":"lead checked"}`}}}
	leadFinish := finishReply()
	leadFinal := finalReply()
	workerCoverage := scriptReply{prompt: 100, completion: 5, tools: []scriptTool{{id: "wcov", name: "record_coverage", args: `{"surface":"GET /worker","risk_area":"auth","outcome":"no_issue_found","evidence":"worker checked"}`}}}

	script := &routingProvider{queues: map[string][]scriptReply{
		"lead":   {leadSpawn, leadInvoke, waitWorkersReply(), leadCoverage, leadFinish, leadFinal},
		"worker": {workerCoverage},
	}}
	server := script.server(t)
	defer server.Close()

	var out strings.Builder
	opts := graphOptions(t, &out, server.URL, 0)
	opts.Settings.MaxChildTurns = 1
	res, err := RunHeadless(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("result=%+v", res)
	}
	evs := parseEvents(t, out.String())
	found := false
	for _, ev := range decodeTyped[struct {
		Name   string `json:"name"`
		Status string `json:"status"`
	}](t, evs, "agent_finished") {
		if ev.Name == "recon" && ev.Status == events.AgentExited {
			found = true
		}
	}
	if !found {
		t.Fatalf("worker child turn cap not enforced: %v", eventTypes(evs))
	}
}

func TestE2EWorkerModelPricingPreflight(t *testing.T) {
	script := &providerScript{}
	server := script.server(t)
	defer server.Close()
	var out strings.Builder
	opts := testOptions(t, &out, "https://example.com/")
	opts.Settings.Model = "deepseek/deepseek-chat"
	opts.Settings.APIKey = "k"
	opts.Settings.APIBase = server.URL
	opts.Settings.WorkerModel = "deepseek/deepseek-reasoner"
	opts.Settings.BudgetUSD = 1
	opts.Settings.PricingJSON = `{"deepseek/deepseek-chat":{"input_per_mtok":1,"cached_input_per_mtok":0,"output_per_mtok":1}}`
	res, err := RunHeadless(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 1 || res.Reason != "config_error" || script.requestCount() != 0 {
		t.Fatalf("result=%+v requests=%d", res, script.requestCount())
	}
}
