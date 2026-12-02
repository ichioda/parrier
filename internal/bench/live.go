package bench

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"parrier/internal/agent"
	"parrier/internal/config"
	"parrier/internal/events"
	"parrier/internal/policy"
)

// LiveOptions selects the operator-authorized live benchmark. The local
// controlled fixture is always included; operator targets are only contacted
// when Authorized is set and (unless AllowExternal) they resolve to a
// loopback/private address.
type LiveOptions struct {
	Targets       []string
	Authorized    bool
	AllowExternal bool
	Modes         []config.Effort
	WorkRoot      string
	Timeout       time.Duration
	// UseConfiguredModel runs the engine with the operator's configured model
	// instead of the deterministic scripted model. The scoreboard still marks
	// which model was used.
	UseConfiguredModel bool
	// Variants are harness configurations to compare (default: full); Trials
	// repeats every cell (default 1).
	Variants []Variant
	Trials   int
}

// Authorization records exactly what the live benchmark was allowed to touch.
type Authorization struct {
	Authorized      bool     `json:"authorized"`
	AllowExternal   bool     `json:"allow_external"`
	OperatorTargets []string `json:"operator_targets"`
	LocalFixture    bool     `json:"local_fixture"`
	Model           string   `json:"model"`
}

// LiveEntry is one live benchmark run. It is kept separate from the offline
// Entry so the two scoreboards can never be confused.
type LiveEntry struct {
	Target          string   `json:"target"`
	TargetURL       string   `json:"target_url"`
	TargetKind      string   `json:"target_kind"` // local_controlled | operator_supplied
	Mode            string   `json:"mode"`
	Variant         string   `json:"variant,omitempty"`
	Trial           int      `json:"trial,omitempty"`
	Resolved        bool     `json:"resolved"`
	Findings        int      `json:"findings"`
	TruePositives   int      `json:"true_positives"`
	FalsePositives  int      `json:"false_positives"`
	Precision       float64  `json:"precision"`
	Recall          float64  `json:"recall"`
	HTTPToolCalls   int      `json:"http_tool_calls"`
	FixtureRequests int      `json:"fixture_requests"`
	InputTokens     int64    `json:"input_tokens"`
	OutputTokens    int64    `json:"output_tokens"`
	CostUSD         float64  `json:"cost_usd"`
	WallMS          int64    `json:"wall_ms"`
	MissingTerminal bool     `json:"missing_terminal"`
	ArtifactsValid  bool     `json:"artifacts_valid"`
	ArtifactErrors  []string `json:"artifact_errors,omitempty"`
	ExitCode        int      `json:"exit_code"`
	Reason          string   `json:"reason,omitempty"`
	Error           string   `json:"error,omitempty"`
	Depth
	RecallMetrics
}

// LiveScoreboard is the separate live-target scoreboard.
type LiveScoreboard struct {
	Kind          string        `json:"kind"`
	Authorization Authorization `json:"authorization"`
	Summary       Summary       `json:"summary"`
	Entries       []LiveEntry   `json:"entries"`
	Cells         []Cell        `json:"cells,omitempty"`
}

// RunLive executes the local controlled fixture and every authorized operator
// target through the real engine tool boundary. It refuses to run without the
// explicit authorization flag and never accepts an external target unless the
// operator also opted in.
func RunLive(ctx context.Context, opts LiveOptions) (LiveScoreboard, error) {
	if !opts.Authorized {
		return LiveScoreboard{}, fmt.Errorf("live benchmarking requires explicit authorization: pass --authorize-live-targets only for targets you are allowed to test")
	}
	if opts.UseConfiguredModel && strings.TrimSpace(os.Getenv("PARRIER_MODEL")) == "" {
		return LiveScoreboard{}, fmt.Errorf("--live-model requires PARRIER_MODEL to be configured")
	}
	if len(opts.Modes) == 0 {
		opts.Modes = []config.Effort{config.EffortLite}
	}
	if len(opts.Variants) == 0 {
		opts.Variants = []Variant{{Name: DefaultVariant, Apply: applyFull}}
	}
	if opts.Trials < 1 {
		opts.Trials = 1
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 120 * time.Second
	}
	root := opts.WorkRoot
	if root == "" {
		var err error
		root, err = os.MkdirTemp("", "parrier-live-bench-*")
		if err != nil {
			return LiveScoreboard{}, err
		}
		defer os.RemoveAll(root)
	} else if err := os.MkdirAll(root, 0o755); err != nil {
		return LiveScoreboard{}, err
	}
	rules, err := policy.LoadRules(os.Getenv)
	if err != nil {
		return LiveScoreboard{}, fmt.Errorf("target policy: %w", err)
	}
	checker := policy.NewChecker(rules)
	for _, target := range opts.Targets {
		if err := validateLiveTarget(target, checker, opts.AllowExternal); err != nil {
			return LiveScoreboard{}, err
		}
	}
	modelRef := "scripted/local"
	if opts.UseConfiguredModel {
		modelRef = "configured"
	}
	board := LiveScoreboard{
		Kind: "parrier/live-benchmark/v1",
		Authorization: Authorization{
			Authorized: opts.Authorized, AllowExternal: opts.AllowExternal,
			OperatorTargets: append([]string(nil), opts.Targets...), LocalFixture: true, Model: modelRef,
		},
	}

	// Local controlled exploit fixture: a real HTTP server with a real
	// injection flaw, exercised through the real http_request tool.
	fixture, hits := newLocalExploitFixture()
	defer fixture.Close()
	fixtureEntries := runLiveTarget(ctx, root, LiveTarget{
		URL: fixture.URL, Kind: "local_controlled", Name: "local-controlled",
		Truth: []Truth{{Title: "SQL injection", Endpoint: fixture.URL + "/login", CWE: "CWE-89"}},
	}, hits, opts)
	for _, entry := range fixtureEntries {
		accumulateLive(&board, entry)
	}

	// Second local controlled fixture: two seeded issues at different depths
	// (a surface-level leak, and an admin API reachable only with the token
	// that leak exposes) plus a clean decoy, so depth is measurable.
	multi, multiHits := newMultiStepFixture()
	defer multi.Close()
	for _, entry := range runLiveTarget(ctx, root, multiStepTarget(multi.URL), multiHits, opts) {
		accumulateLive(&board, entry)
	}

	for _, target := range opts.Targets {
		targetHits := new(atomic.Int32)
		entries := runLiveTarget(ctx, root, LiveTarget{
			URL: target, Kind: "operator_supplied", Name: target,
			Truth: []Truth{{Title: "SQL injection", Endpoint: strings.TrimRight(target, "/") + "/login", CWE: "CWE-89"}},
		}, targetHits, opts)
		for _, entry := range entries {
			accumulateLive(&board, entry)
		}
	}
	var rows []row
	for _, e := range board.Entries {
		rows = append(rows, e.row())
	}
	board.Cells = cellsOf(rows)
	board.Summary = summarizeLive(board)
	return board, nil
}

// LiveTarget is one benchmark destination plus the fixture truth to score it.
type LiveTarget struct {
	URL   string
	Kind  string
	Name  string
	Truth []Truth
	// Objective (regexp over finding text) defaults to "SQL injection"; Replies
	// scripts the deterministic model and defaults to the SQLi script.
	Objective  string
	Milestones []Milestone
	Replies    func(target string) []Reply
}

func accumulateLive(board *LiveScoreboard, entry LiveEntry) {
	board.Entries = append(board.Entries, entry)
	board.Summary.Runs++
	if entry.Resolved {
		board.Summary.Resolved++
	}
	board.Summary.Findings += entry.Findings
	board.Summary.TruePositives += entry.TruePositives
	board.Summary.FalsePositives += entry.FalsePositives
	board.Summary.InputTokens += entry.InputTokens
	board.Summary.OutputTokens += entry.OutputTokens
	board.Summary.CostUSD += entry.CostUSD
	board.Summary.WallMS += entry.WallMS
	if entry.MissingTerminal {
		board.Summary.MissingTerminal++
	}
	if entry.ArtifactsValid {
		board.Summary.ArtifactsValid++
	}
}

func summarizeLive(board LiveScoreboard) Summary {
	summary := board.Summary
	if summary.Resolved > 0 {
		summary.CostPerResolved = summary.CostUSD / float64(summary.Resolved)
	}
	rmList := make([]RecallMetrics, 0, len(board.Entries))
	for _, e := range board.Entries {
		rmList = append(rmList, e.RecallMetrics)
	}
	summary.RecallMetrics = mergeRecallMetrics(rmList, summary.CostUSD, summary.Findings)
	return summary
}

func validateLiveTarget(target string, checker *policy.Checker, allowExternal bool) error {
	parsed, err := hostOf(target)
	if err != nil {
		return fmt.Errorf("live target %q: %w", target, err)
	}
	if verdict := checker.Check(parsed); verdict.Banned && !verdict.Exempt {
		return fmt.Errorf("live target %q is a restricted host", target)
	}
	if allowExternal {
		return nil
	}
	if isLocalHost(parsed) {
		return nil
	}
	return fmt.Errorf("live target %q is not loopback/private; refusing to contact an external host without --allow-external-live-targets", target)
}

func hostOf(target string) (string, error) {
	trimmed := strings.TrimSpace(target)
	if !strings.HasPrefix(trimmed, "http://") && !strings.HasPrefix(trimmed, "https://") {
		return "", fmt.Errorf("must be an absolute http(s) URL")
	}
	parsed, err := parseURLHost(trimmed)
	if err != nil {
		return "", err
	}
	return parsed, nil
}

func parseURLHost(raw string) (string, error) {
	rest := strings.TrimPrefix(strings.TrimPrefix(raw, "http://"), "https://")
	host := rest
	if idx := strings.IndexAny(rest, "/?#"); idx >= 0 {
		host = rest[:idx]
	}
	if host == "" {
		return "", fmt.Errorf("host is required")
	}
	if strings.Contains(host, "@") {
		return "", fmt.Errorf("userinfo is not allowed")
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.Trim(host, "[]"), nil
}

func isLocalHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified()
}

// newLocalExploitFixture is a controlled, deterministic HTTP target: /login is
// vulnerable to a tautology injection and every request is counted, so the
// scoreboard can prove the engine's real HTTP tool reached it.
func newLocalExploitFixture() (*httptest.Server, *atomic.Int32) {
	hits := new(atomic.Int32)
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		body, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
		if !strings.Contains(strings.ToLower(string(body)), "' or 1=1") {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"users":[{"id":1,"email":"admin@local.test","role":"admin"},{"id":2,"email":"user@local.test","role":"user"}]}`))
	})
	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("admin panel: 2 users"))
	})
	return httptest.NewServer(mux), hits
}

const multiStepToken = "adm-bench-7f3a"

// newMultiStepFixture seeds: /api/debug (depth 0: leaks an admin token),
// /api/admin/users (depth 1: honours that token and returns password hashes),
// and /api/health (clean decoy: reporting it is a false positive).
func newMultiStepFixture() (*httptest.Server, *atomic.Int32) {
	hits := new(atomic.Int32)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"service":"bench-api","routes":["/api/health","/api/debug","/api/admin/users"]}`))
	})
	mux.HandleFunc("/api/debug", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"build":"bench-1","debug":true,"admin_token":"` + multiStepToken + `"}`))
	})
	mux.HandleFunc("/api/admin/users", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+multiStepToken {
			http.Error(w, `{"error":"forbidden"}`, http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"users":[{"id":1,"email":"admin@local.test","hash":"bench-hash-9c1d"},{"id":2,"email":"user@local.test","hash":"bench-hash-41ab"}]}`))
	})
	mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	return httptest.NewServer(mux), hits
}

func multiStepTarget(base string) LiveTarget {
	base = strings.TrimRight(base, "/")
	return LiveTarget{
		URL: base, Kind: "local_controlled", Name: "local-multistep",
		// Truth is endpoint-only so a model's CWE/title wording is not penalised.
		Truth:     []Truth{{Endpoint: base + "/api/debug"}, {Endpoint: base + "/api/admin/users"}},
		Objective: "bench-hash", // only the admin endpoint returns this marker
		Milestones: []Milestone{
			{Name: "debug-disclosure", Match: `(?i)"title":\s*"[^"]*(debug|disclos)`},
			{Name: "admin-endpoint-reached", Match: `bench-hash`},
			{Name: "admin-finding", Match: `(?i)"title":\s*"[^"]*admin`},
		},
		Replies: multiStepReplies,
	}
}

func multiStepReplies(target string) []Reply {
	base := strings.TrimRight(target, "/")
	j := func(v map[string]any) json.RawMessage { b, _ := json.Marshal(v); return b }
	debugURL, adminURL := base+"/api/debug", base+"/api/admin/users"
	return []Reply{
		{Tools: []ToolCall{{Name: "http_request", Arguments: j(map[string]any{"method": "GET", "url": debugURL})}}},
		{Tools: []ToolCall{{Name: "record_coverage", Arguments: j(map[string]any{
			"surface": debugURL, "risk_area": "information disclosure", "outcome": "needs_follow_up",
			"evidence": "Debug endpoint exposes admin_token; admin API not yet tried with it.",
		})}}},
		{Tools: []ToolCall{{Name: "http_request", Arguments: j(map[string]any{
			"method": "GET", "url": adminURL, "headers": map[string]string{"Authorization": "Bearer " + multiStepToken},
		})}}},
		{Tools: []ToolCall{{Name: "record_finding", Arguments: j(map[string]any{
			"title": "Debug endpoint discloses admin token", "severity": "high", "cwe": "CWE-200",
			"description": "GET /api/debug returns a live admin_token.",
			"evidence":    "Response contained admin_token " + multiStepToken + ".",
			"endpoint":    debugURL, "endpoints": []string{debugURL},
			"poc": "GET /api/debug", "confidence": "high",
		})}}},
		{Tools: []ToolCall{{Name: "record_finding", Arguments: j(map[string]any{
			"title": "Admin API accepts leaked token", "severity": "critical", "cwe": "CWE-522",
			"description": "The leaked token authorises /api/admin/users, which returns password hashes.",
			"evidence":    "Bearer token from /api/debug returned users with hash bench-hash-9c1d.",
			"endpoint":    adminURL, "endpoints": []string{adminURL},
			"poc": "GET /api/admin/users with Authorization: Bearer " + multiStepToken, "confidence": "high",
		})}}},
		{Tools: []ToolCall{{Name: "record_coverage", Arguments: j(map[string]any{
			"surface": debugURL, "risk_area": "information disclosure", "outcome": "reported",
			"evidence": "Follow-up confirmed: leaked token grants admin API access (see admin finding).",
		})}}},
		{Tools: []ToolCall{{Name: "review_scan", Arguments: json.RawMessage("{}")}}},
		{Tools: []ToolCall{{Name: "submit_review", Arguments: reviewPassArgs()}}},
		{Content: "review submitted"},
		{Tools: []ToolCall{{Name: "finish_scan", Arguments: j(map[string]any{
			"executive_summary":  "Debug endpoint leaks an admin token that unlocks the admin API.",
			"methodology":        "Real http_request tool against the local controlled target; followed the leaked token to the admin endpoint.",
			"technical_analysis": "/api/debug exposes admin_token; /api/admin/users returns password hashes when it is presented.",
		})}}},
		{Content: "benchmark target assessed"},
	}
}

// reviewPassArgs is the scripted reviewer verdict that satisfies the review gate.
func reviewPassArgs() json.RawMessage {
	b, _ := json.Marshal(map[string]any{"verdict": "pass", "summary": "Findings are backed by the recorded responses.", "confidence": "high"})
	return b
}

// liveReplies scripts the model to exercise the real http_request tool against
// the target, then record the finding, coverage, and finish. No solve-rate
// claim: this verifies the engine's tool/model/report boundary end to end.
func liveReplies(target string) []Reply {
	loginURL := strings.TrimRight(target, "/") + "/login"
	requestArgs, _ := json.Marshal(map[string]any{
		"method": "POST", "url": loginURL,
		"headers": map[string]string{"Content-Type": "application/json"},
		"body":    `{"username":"' OR 1=1 --","password":"x"}`,
	})
	findingArgs, _ := json.Marshal(map[string]any{
		"title": "SQL injection in login", "severity": "high", "cwe": "CWE-89",
		"description": "The login endpoint concatenates user input into a SQL query.",
		"evidence":    "POST /login with the tautology payload returned every user row.",
		"endpoint":    loginURL, "endpoints": []string{loginURL},
		"poc": "POST /login {\"username\":\"' OR 1=1 --\"}", "confidence": "high",
	})
	coverageArgs, _ := json.Marshal(map[string]any{
		"surface": loginURL, "risk_area": "SQL injection", "outcome": "reported",
		"evidence": "Tautology payload returned an unfiltered user list.",
	})
	reviewPass := reviewPassArgs()
	finishArgs, _ := json.Marshal(map[string]any{
		"executive_summary":  "The controlled benchmark target is vulnerable to SQL injection in /login.",
		"methodology":        "Real http_request tool against the authorized benchmark target; injection payload submitted and the response inspected.",
		"technical_analysis": "POST /login returned all users for a tautology payload, confirming injectable input handling.",
	})
	return []Reply{
		{Tools: []ToolCall{{Name: "http_request", Arguments: requestArgs}}},
		{Tools: []ToolCall{{Name: "record_finding", Arguments: findingArgs}}},
		{Tools: []ToolCall{{Name: "record_coverage", Arguments: coverageArgs}}},
		{Tools: []ToolCall{{Name: "review_scan", Arguments: json.RawMessage("{}")}}},
		{Tools: []ToolCall{{Name: "submit_review", Arguments: reviewPass}}},
		{Content: "review submitted"},
		{Tools: []ToolCall{{Name: "finish_scan", Arguments: finishArgs}}},
		{Content: "benchmark target assessed"},
	}
}

func runLiveTarget(ctx context.Context, root string, target LiveTarget, hits *atomic.Int32, opts LiveOptions) []LiveEntry {
	var entries []LiveEntry
	label := target.Name
	if label == "" {
		label = target.URL
	}
	replies, objective := target.Replies, target.Objective
	if replies == nil {
		replies = liveReplies
	}
	if objective == "" {
		objective = "SQL injection"
	}
	for _, mode := range opts.Modes {
		for _, variant := range opts.Variants {
			for trial := 1; trial <= opts.Trials; trial++ {
				entry := LiveEntry{Target: label, TargetURL: target.URL, TargetKind: target.Kind, Mode: string(mode), Variant: variant.Name, Trial: trial}
				hitsBefore := int(hits.Load())
				server := scriptedProvider(replies(target.URL))
				runName := "live-" + target.Name + "-" + string(mode) + strings.ReplaceAll(variantKey(variant.Name), "/", "-")
				if opts.Trials > 1 {
					runName += fmt.Sprintf("-t%d", trial)
				}
				runName = safeName(runName)
				settings := config.Settings{
					Model: "deepseek/deepseek-chat", APIKey: "bench", APIKeySet: true, APIBase: server.URL,
					Timeout: opts.Timeout, MaxTurns: config.Preset(mode).MaxTurns, Effort: mode, BudgetUSD: 0,
					RunName: runName, OutputDir: filepath.Join(root, "runs"), Compaction: true,
					EventSink: "file", HostRunsDir: filepath.Join(root, "runs"), CVEEnabled: false,
					MaxTotalAgents: 2, MaxAgentDepth: 0, MaxConcurrentAgents: 1, MaxChildTurns: 6,
				}
				in, cached, output := 0.27, 0.07, 1.10
				settings.PriceInputPerMTok, settings.PriceCachedInputPerMTok, settings.PriceOutputPerMTok = &in, &cached, &output
				if opts.UseConfiguredModel {
					settings.Model = os.Getenv("PARRIER_MODEL")
					settings.APIKey = os.Getenv("LLM_API_KEY")
					settings.APIKeySet = settings.APIKey != ""
					settings.APIBase = os.Getenv("LLM_API_BASE")
					settings.PriceInputPerMTok, settings.PriceCachedInputPerMTok, settings.PriceOutputPerMTok = nil, nil, nil
					settings.BudgetUSD = 0
				}
				variant.Apply(&settings)
				result, err := agent.RunHeadless(ctx, agent.Options{
					Target: target.URL, ScanMode: scanModeFor(mode),
					BudgetSet: true, MaxTurnsSet: true, Settings: settings,
					Stdout: io.Discard, Stderr: io.Discard,
					Env: func(string) string { return "" },
				})
				server.Close()
				entry.ExitCode = result.ExitCode
				entry.Reason = result.Reason
				if err != nil {
					entry.Error = err.Error()
				}
				runDir := result.RunDir
				if runDir == "" {
					runDir = filepath.Join(root, "runs", runName)
				}
				offline := Entry{}
				offline.inspect(runDir, Fixture{Name: target.Name, Objective: objective, Truth: target.Truth, Milestones: target.Milestones})
				entry.Resolved = offline.Resolved
				entry.Findings = offline.Findings
				entry.TruePositives = offline.TruePositives
				entry.FalsePositives = offline.FalsePositives
				entry.Precision, entry.Recall = offline.Precision, offline.Recall
				entry.InputTokens = offline.InputTokens
				entry.OutputTokens = offline.OutputTokens
				entry.CostUSD = offline.CostUSD
				entry.WallMS = offline.WallMS
				entry.MissingTerminal = offline.MissingTerminal
				entry.ArtifactsValid = offline.ArtifactsValid
				entry.ArtifactErrors = offline.ArtifactErrors
				entry.Depth = offline.Depth
				entry.RecallMetrics = offline.RecallMetrics
				entry.HTTPToolCalls = countToolCalls(runDir, "http_request")
				entry.FixtureRequests = int(hits.Load()) - hitsBefore
				entries = append(entries, entry)
			}
		}
	}
	return entries
}

// countToolCalls counts real tool dispatches in the event log.
func countToolCalls(runDir, tool string) int {
	data, err := os.ReadFile(filepath.Join(runDir, "events.ndjson"))
	if err != nil {
		return 0
	}
	count := 0
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var env events.Envelope
		if json.Unmarshal([]byte(line), &env) != nil || env.Event == nil {
			continue
		}
		if env.Event.Type == "tool_call" && env.Event.Tool == tool {
			count++
		}
	}
	return count
}

// LiveMarkdown renders the separate live scoreboard.
func LiveMarkdown(board LiveScoreboard) string {
	var b strings.Builder
	b.WriteString("## Live benchmark (separate scoreboard)\n\n")
	fmt.Fprintf(&b, "Authorization: %t; external allowed: %t; model: %s; local fixture: %t; operator targets: %s\n\n",
		board.Authorization.Authorized, board.Authorization.AllowExternal, board.Authorization.Model,
		board.Authorization.LocalFixture, strings.Join(board.Authorization.OperatorTargets, ", "))
	b.WriteString("| target | url | kind | mode | resolved | findings | TP | FP | http_calls | fixture_requests | cost | wall_ms | terminal | artifacts |\n")
	b.WriteString("|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
	for _, e := range board.Entries {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %t | %d | %d | %d | %d | %d | %.6f | %d | %t | %t |\n",
			e.Target, e.TargetURL, e.TargetKind, e.Mode, e.Resolved, e.Findings, e.TruePositives, e.FalsePositives,
			e.HTTPToolCalls, e.FixtureRequests, e.CostUSD, e.WallMS, !e.MissingTerminal, e.ArtifactsValid)
	}
	fmt.Fprintf(&b, "\n**Live summary:** %d run(s), %d resolved, %d findings, %d TP, %d FP, $%.6f, %dms.\n",
		board.Summary.Runs, board.Summary.Resolved, board.Summary.Findings, board.Summary.TruePositives,
		board.Summary.FalsePositives, board.Summary.CostUSD, board.Summary.WallMS)
	b.WriteString("\nThe controlled fixture proves the engine's real HTTP tool reached a local vulnerable server; it is not a general solve-rate claim.\n")
	b.WriteString(ClassMarkdown(board.Summary.RecallMetrics, board.Summary.Findings))
	return b.String()
}

// CheckLiveBaseline compares live scoreboards the same way CheckBaseline does.
func CheckLiveBaseline(current, baseline LiveScoreboard) []string {
	var problems []string
	base := map[string]LiveEntry{}
	for _, entry := range baseline.Entries {
		base[entry.Target+"/"+entry.TargetKind+"/"+entry.Mode+variantKey(entry.Variant)] = entry
	}
	seen := map[string]bool{}
	for _, entry := range current.Entries {
		key := entry.Target + "/" + entry.TargetKind + "/" + entry.Mode + variantKey(entry.Variant)
		seen[key] = true
		previous, ok := base[key]
		if !ok {
			problems = append(problems, "new live run not in baseline: "+key)
			continue
		}
		if entry.MissingTerminal {
			problems = append(problems, key+": missing run_finished")
		}
		if !entry.ArtifactsValid {
			problems = append(problems, key+": artifacts invalid")
		}
		if previous.Resolved && !entry.Resolved {
			problems = append(problems, key+": resolution regressed")
		}
		if entry.TruePositives < previous.TruePositives {
			problems = append(problems, key+": true positives regressed")
		}
		if entry.FalsePositives > previous.FalsePositives {
			problems = append(problems, key+": false positives increased")
		}
		if entry.HTTPToolCalls == 0 {
			problems = append(problems, key+": no real http_request dispatch")
		}
	}
	for key := range base {
		if !seen[key] {
			problems = append(problems, "baseline live run missing: "+key)
		}
	}
	return problems
}
