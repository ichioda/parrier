// Command parrier-bench runs the offline scripted benchmark and can fail CI when
// a checked-in baseline regresses. It never contacts a live model: each fixture
// provides its own provider replies.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"parrier/internal/bench"
	"parrier/internal/config"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("parrier-bench", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var (
		fixturesPath = fs.String("fixtures", "benchmarks/fixtures/scripted.json", "fixture JSON file or directory")
		modesRaw     = fs.String("modes", "lite,standard,high", "comma-separated effort modes")
		compactRaw   = fs.String("compaction", "on,off", "comma-separated compaction states: on,off")
		jsonOut      = fs.Bool("json", false, "print scoreboard JSON instead of Markdown")
		baselinePath = fs.String("baseline", "", "optional baseline scoreboard JSON; exit 1 on regression")
		scorePath    = fs.String("scoreboard", "", "optional path to write the current scoreboard JSON")
		workRoot     = fs.String("workdir", "", "optional work directory (kept when set)")
		timeout      = fs.Duration("timeout", 30*time.Second, "per-run timeout")
		harnessRaw   = fs.String("harness", "full", "comma-separated harness variants: baseline, full, or -state,-loop,-review,+sessions,+toolmask,+lessons (ablations of full)")
		trials       = fs.Int("trials", 1, "repeat every cell N times; reports pass@k and pass^k")

		liveAuthorized    = fs.Bool("authorize-live-targets", false, "explicitly authorize the live benchmark for the targets you may test")
		liveAllowExternal = fs.Bool("allow-external-live-targets", false, "allow non-loopback/private live targets (operator responsibility)")
		liveModel         = fs.Bool("live-model", false, "use the configured model instead of the deterministic scripted model")
		liveTimeout       = fs.Duration("live-timeout", 120*time.Second, "per-live-run timeout")
		liveBaselinePath  = fs.String("live-baseline", "", "optional live baseline scoreboard JSON")
		liveScorePath     = fs.String("live-scoreboard", "", "optional path to write the live scoreboard JSON")
	)
	var liveTargets stringList
	fs.Var(&liveTargets, "live-target", "operator-supplied authorized live target URL (repeatable)")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	fixtures, err := loadFixtures(*fixturesPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "parrier-bench: "+err.Error())
		return 1
	}
	modes, err := parseModes(*modesRaw)
	if err != nil {
		fmt.Fprintln(os.Stderr, "parrier-bench: "+err.Error())
		return 1
	}
	compactions, err := parseCompactions(*compactRaw)
	if err != nil {
		fmt.Fprintln(os.Stderr, "parrier-bench: "+err.Error())
		return 1
	}
	variants, err := bench.ParseVariants(*harnessRaw)
	if err != nil {
		fmt.Fprintln(os.Stderr, "parrier-bench: "+err.Error())
		return 1
	}
	if *trials < 1 {
		fmt.Fprintln(os.Stderr, "parrier-bench: --trials must be >= 1")
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	board, err := bench.Run(ctx, fixtures, bench.Options{Modes: modes, Compactions: compactions, Variants: variants, Trials: *trials, WorkRoot: *workRoot, Timeout: *timeout})
	if err != nil {
		fmt.Fprintln(os.Stderr, "parrier-bench: "+err.Error())
		return 1
	}
	if *scorePath != "" {
		data, _ := json.MarshalIndent(board, "", "  ")
		data = append(data, '\n')
		if err := os.MkdirAll(filepath.Dir(*scorePath), 0o755); err != nil {
			fmt.Fprintln(os.Stderr, "parrier-bench: "+err.Error())
			return 1
		}
		if err := os.WriteFile(*scorePath, data, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "parrier-bench: "+err.Error())
			return 1
		}
	}
	if *jsonOut {
		data, _ := json.MarshalIndent(board, "", "  ")
		fmt.Println(string(data))
	} else {
		fmt.Print(bench.Markdown(board))
		if len(variants) > 1 || *trials > 1 {
			fmt.Print(bench.VariantMarkdown(board))
		}
	}
	if *liveAuthorized || len(liveTargets) > 0 {
		if len(liveTargets) > 0 && !*liveAuthorized {
			fmt.Fprintln(os.Stderr, "parrier-bench: --live-target requires --authorize-live-targets")
			return 1
		}
		liveBoard, err := bench.RunLive(ctx, bench.LiveOptions{
			Targets: liveTargets, Authorized: *liveAuthorized, AllowExternal: *liveAllowExternal,
			Modes: modes, WorkRoot: *workRoot, Timeout: *liveTimeout, UseConfiguredModel: *liveModel,
			Variants: variants, Trials: *trials,
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, "parrier-bench: live: "+err.Error())
			return 1
		}
		if *liveScorePath != "" {
			data, _ := json.MarshalIndent(liveBoard, "", "  ")
			if err := os.MkdirAll(filepath.Dir(*liveScorePath), 0o755); err != nil {
				fmt.Fprintln(os.Stderr, "parrier-bench: "+err.Error())
				return 1
			}
			if err := os.WriteFile(*liveScorePath, append(data, '\n'), 0o644); err != nil {
				fmt.Fprintln(os.Stderr, "parrier-bench: "+err.Error())
				return 1
			}
		}
		fmt.Print(bench.LiveMarkdown(liveBoard))
		if len(variants) > 1 || *trials > 1 {
			fmt.Print(bench.LiveVariantMarkdown(liveBoard))
		}
		if *liveBaselinePath != "" {
			baseline, err := loadLiveScoreboard(*liveBaselinePath)
			if err != nil {
				fmt.Fprintln(os.Stderr, "parrier-bench: "+err.Error())
				return 1
			}
			problems := bench.CheckLiveBaseline(liveBoard, baseline)
			if len(problems) > 0 {
				fmt.Fprintln(os.Stderr, "parrier-bench: live baseline regressions:")
				for _, problem := range problems {
					fmt.Fprintln(os.Stderr, "  - "+problem)
				}
				return 1
			}
			fmt.Fprintln(os.Stderr, "parrier-bench: live baseline checks passed")
		}
	}

	if *baselinePath != "" {
		baseline, err := loadScoreboard(*baselinePath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "parrier-bench: "+err.Error())
			return 1
		}
		problems := bench.CheckBaseline(board, baseline)
		if len(problems) > 0 {
			fmt.Fprintln(os.Stderr, "parrier-bench: baseline regressions:")
			for _, problem := range problems {
				fmt.Fprintln(os.Stderr, "  - "+problem)
			}
			return 1
		}
		fmt.Fprintln(os.Stderr, "parrier-bench: baseline checks passed")
	}
	return 0
}

func loadFixtures(path string) ([]bench.Fixture, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return bench.LoadFixtures(path)
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(strings.ToLower(entry.Name()), ".json") {
			files = append(files, filepath.Join(path, entry.Name()))
		}
	}
	sort.Strings(files)
	var out []bench.Fixture
	for _, file := range files {
		fixtures, err := bench.LoadFixtures(file)
		if err != nil {
			return nil, err
		}
		out = append(out, fixtures...)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no fixture JSON files in %s", path)
	}
	return out, nil
}

func parseModes(raw string) ([]config.Effort, error) {
	var out []config.Effort
	for _, part := range strings.Split(raw, ",") {
		switch strings.ToLower(strings.TrimSpace(part)) {
		case "lite":
			out = append(out, config.EffortLite)
		case "standard":
			out = append(out, config.EffortStandard)
		case "high":
			out = append(out, config.EffortHigh)
		case "":
		default:
			return nil, fmt.Errorf("unknown mode %q (want lite,standard,high)", part)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no modes selected")
	}
	return out, nil
}

func parseCompactions(raw string) ([]bool, error) {
	var out []bool
	for _, part := range strings.Split(raw, ",") {
		switch strings.ToLower(strings.TrimSpace(part)) {
		case "on", "true", "1":
			out = append(out, true)
		case "off", "false", "0":
			out = append(out, false)
		case "":
		default:
			return nil, fmt.Errorf("unknown compaction state %q (want on,off)", part)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no compaction states selected")
	}
	return out, nil
}

// stringList is a repeatable string flag.
type stringList []string

func (l *stringList) String() string { return strings.Join(*l, ",") }

func (l *stringList) Set(value string) error {
	*l = append(*l, value)
	return nil
}

func loadLiveScoreboard(path string) (bench.LiveScoreboard, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return bench.LiveScoreboard{}, err
	}
	var board bench.LiveScoreboard
	if err := json.Unmarshal(data, &board); err != nil {
		return bench.LiveScoreboard{}, fmt.Errorf("live baseline %s: %w", path, err)
	}
	return board, nil
}

func loadScoreboard(path string) (bench.Scoreboard, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return bench.Scoreboard{}, err
	}
	var board bench.Scoreboard
	if err := json.Unmarshal(data, &board); err != nil {
		return bench.Scoreboard{}, fmt.Errorf("baseline %s: %w", path, err)
	}
	return board, nil
}
