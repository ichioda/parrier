// Package bench runs deterministic, scripted engagements against the real
// headless engine. It is an offline regression harness, not a claim about
// real-world exploit success: every "resolved" result comes from a fixture's
// own objective and scripted provider replies.
package bench

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"parrier/internal/agent"
	"parrier/internal/config"
)

// Fixture is one scripted engagement.
type Fixture struct {
	Name      string  `json:"name"`
	Target    string  `json:"target"`
	Objective string  `json:"objective,omitempty"`
	ScanMode  string  `json:"scan_mode,omitempty"`
	Replies   []Reply `json:"replies"`
	Truth     []Truth `json:"truth,omitempty"`
	// Milestones are optional ordered partial-credit steps; score = hit/total.
	Milestones []Milestone `json:"milestones,omitempty"`
}

// Reply is one scripted model response.
type Reply struct {
	Content string     `json:"content,omitempty"`
	Tools   []ToolCall `json:"tools,omitempty"`
}

// ToolCall is one scripted provider tool call.
type ToolCall struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

// Truth is one expected finding for precision/recall.
type Truth struct {
	Title    string `json:"title,omitempty"`
	Endpoint string `json:"endpoint,omitempty"`
	CWE      string `json:"cwe,omitempty"`
	CVE      string `json:"cve,omitempty"`
	// Class is an optional CWE/OWASP-ish vulnerability class label (e.g.
	// "sqli", "xss", "dependency"). When omitted it is derived from CWE (or
	// "dependency" when only CVE is set); see classOf. Used only for the
	// additive by-class recall/precision table, never for the existing
	// title/endpoint/cwe/cve TP matching.
	Class string `json:"class,omitempty"`
}

// Options selects the scripted runs and their deterministic provider.
type Options struct {
	Modes       []config.Effort
	Compactions []bool
	// Variants are harness configurations to compare (default: full). Trials
	// repeats every cell (default 1).
	Variants []Variant
	Trials   int
	WorkRoot string
	Timeout  time.Duration
}

// Entry is one fixture × mode × compaction result.
type Entry struct {
	Fixture    string `json:"fixture"`
	Mode       string `json:"mode"`
	Compaction bool   `json:"compaction"`
	// Variant is the harness variant; absent (legacy files) means "full".
	Variant         string   `json:"variant,omitempty"`
	Trial           int      `json:"trial,omitempty"`
	Resolved        bool     `json:"resolved"`
	Findings        int      `json:"findings"`
	TruePositives   int      `json:"true_positives"`
	FalsePositives  int      `json:"false_positives"`
	Precision       float64  `json:"precision"`
	Recall          float64  `json:"recall"`
	InputTokens     int64    `json:"input_tokens"`
	CachedTokens    int64    `json:"cached_input_tokens"`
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

// Summary is the aggregate scoreboard.
type Summary struct {
	Runs            int     `json:"runs"`
	Resolved        int     `json:"resolved"`
	Findings        int     `json:"findings"`
	TruePositives   int     `json:"true_positives"`
	FalsePositives  int     `json:"false_positives"`
	InputTokens     int64   `json:"input_tokens"`
	CachedTokens    int64   `json:"cached_input_tokens"`
	OutputTokens    int64   `json:"output_tokens"`
	CostUSD         float64 `json:"cost_usd"`
	CostPerResolved float64 `json:"cost_per_resolved_usd"`
	WallMS          int64   `json:"wall_ms"`
	MissingTerminal int     `json:"missing_terminal"`
	ArtifactsValid  int     `json:"artifacts_valid"`
	RecallMetrics
}

// Scoreboard is a complete deterministic benchmark result.
type Scoreboard struct {
	Summary Summary `json:"summary"`
	Entries []Entry `json:"entries"`
	Cells   []Cell  `json:"cells,omitempty"`
}

// LoadFixtures reads a JSON array of fixtures from path.
func LoadFixtures(path string) ([]Fixture, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var fixtures []Fixture
	if err := json.Unmarshal(data, &fixtures); err != nil {
		return nil, fmt.Errorf("fixtures %s: %w", path, err)
	}
	if len(fixtures) == 0 {
		return nil, fmt.Errorf("fixtures %s is empty", path)
	}
	seen := map[string]bool{}
	for i := range fixtures {
		if strings.TrimSpace(fixtures[i].Name) == "" || strings.TrimSpace(fixtures[i].Target) == "" || len(fixtures[i].Replies) == 0 {
			return nil, fmt.Errorf("fixture #%d needs name, target and replies", i)
		}
		if seen[fixtures[i].Name] {
			return nil, fmt.Errorf("duplicate fixture name %q", fixtures[i].Name)
		}
		seen[fixtures[i].Name] = true
	}
	return fixtures, nil
}

// Run executes every fixture at every mode/compaction combination.
func Run(ctx context.Context, fixtures []Fixture, opts Options) (Scoreboard, error) {
	if len(fixtures) == 0 {
		return Scoreboard{}, fmt.Errorf("no fixtures")
	}
	seen := map[string]bool{}
	for _, fixture := range fixtures {
		if seen[fixture.Name] {
			return Scoreboard{}, fmt.Errorf("duplicate fixture name %q", fixture.Name)
		}
		seen[fixture.Name] = true
	}
	if len(opts.Modes) == 0 {
		opts.Modes = []config.Effort{config.EffortLite}
	}
	if len(opts.Compactions) == 0 {
		opts.Compactions = []bool{true}
	}
	if len(opts.Variants) == 0 {
		opts.Variants = []Variant{{Name: DefaultVariant, Apply: applyFull}}
	}
	if opts.Trials < 1 {
		opts.Trials = 1
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 20 * time.Second
	}
	root := opts.WorkRoot
	if root == "" {
		var err error
		root, err = os.MkdirTemp("", "parrier-bench-*")
		if err != nil {
			return Scoreboard{}, err
		}
		defer os.RemoveAll(root)
	} else if err := os.MkdirAll(root, 0o755); err != nil {
		return Scoreboard{}, err
	}
	board := Scoreboard{}
	var rows []row
	for _, fixture := range fixtures {
		for _, mode := range opts.Modes {
			for _, compaction := range opts.Compactions {
				for _, variant := range opts.Variants {
					for trial := 1; trial <= opts.Trials; trial++ {
						entry := runOne(ctx, root, fixture, mode, compaction, variant, trial, opts.Trials, opts.Timeout)
						board.Entries = append(board.Entries, entry)
						board.Summary.Runs++
						if entry.Resolved {
							board.Summary.Resolved++
						}
						board.Summary.Findings += entry.Findings
						board.Summary.TruePositives += entry.TruePositives
						board.Summary.FalsePositives += entry.FalsePositives
						board.Summary.InputTokens += entry.InputTokens
						board.Summary.CachedTokens += entry.CachedTokens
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
				}
			}
		}
	}
	for _, e := range board.Entries {
		rows = append(rows, e.row())
	}
	board.Cells = cellsOf(rows)
	rmList := make([]RecallMetrics, 0, len(board.Entries))
	for _, e := range board.Entries {
		rmList = append(rmList, e.RecallMetrics)
	}
	board.Summary.RecallMetrics = mergeRecallMetrics(rmList, board.Summary.CostUSD, board.Summary.Findings)
	if board.Summary.Resolved > 0 {
		board.Summary.CostPerResolved = board.Summary.CostUSD / float64(board.Summary.Resolved)
	}
	return board, nil
}

func runOne(ctx context.Context, root string, fixture Fixture, mode config.Effort, compaction bool, variant Variant, trial, trials int, timeout time.Duration) Entry {
	entry := Entry{Fixture: fixture.Name, Mode: string(mode), Compaction: compaction, Variant: variant.Name, Trial: trial}
	server := scriptedProvider(fixture.Replies)
	defer server.Close()
	runName := fixture.Name + "-" + string(mode) + "-" + boolName(compaction) + strings.ReplaceAll(variantKey(variant.Name), "/", "-")
	if trials > 1 {
		runName += fmt.Sprintf("-t%d", trial)
	}
	runName = safeName(runName)
	input, cached, output := 0.27, 0.07, 1.10
	opts := agent.Options{
		Target: fixture.Target, ScanMode: scanModeFor(mode),
		BudgetSet: true, MaxTurnsSet: true,
		Settings: config.Settings{
			Model: "deepseek/deepseek-chat", APIKey: "bench", APIKeySet: true, APIBase: server.URL,
			Timeout: timeout, MaxTurns: config.Preset(mode).MaxTurns, Effort: mode, BudgetUSD: 0,
			RunName: runName, OutputDir: filepath.Join(root, "runs"), Compaction: compaction,
			EventSink: "file", HostRunsDir: filepath.Join(root, "runs"), CVEEnabled: false,
			PriceInputPerMTok: &input, PriceCachedInputPerMTok: &cached, PriceOutputPerMTok: &output,
			MaxTotalAgents: 4, MaxAgentDepth: 1, MaxConcurrentAgents: 2, MaxChildTurns: 8,
		},
		Stdout: io.Discard, Stderr: io.Discard,
		Env: func(string) string { return "" },
	}
	variant.Apply(&opts.Settings)
	result, err := agent.RunHeadless(ctx, opts)
	entry.ExitCode = result.ExitCode
	entry.Reason = result.Reason
	if err != nil {
		entry.Error = err.Error()
	}
	resultDir := result.RunDir
	if resultDir == "" {
		resultDir = filepath.Join(root, "runs", runName)
	}
	entry.inspect(resultDir, fixture)
	return entry
}
