// Command parrier is Parrier's headless pentest entry point.
//
//	stdout: NDJSON events (schema_version 2)
//	stderr: logs and notices
//
// Exit codes: 0 clean, 1 fatal/config/no-model, 2 vulnerabilities found,
// 3 stopped early (seize, max turns, budget).
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"parrier/internal/agent"
	"parrier/internal/android"
	"parrier/internal/config"
	"parrier/internal/tui"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) > 0 && args[0] == "chat" {
		return tui.Run(args[1:])
	}
	if len(args) > 0 && (args[0] == "android" || args[0] == "devices") {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return android.Run(ctx, args[1:], android.Env{})
	}
	if len(args) > 0 && args[0] == "apk" {
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "parrier: apk requires a path: parrier apk <app.apk>")
			return 1
		}
		args = append([]string{"-t", args[1]}, args[2:]...)
	}
	fs := flag.NewFlagSet("parrier", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var (
		nonInteractive bool
		target         string
		resumeDir      string
		scanMode       string
		maxBudget      float64
		maxTurns       int
		model          string
		objective      string
		runName        string
		outputDir      string
		instruction    string
		version        bool
		liveTargets    stringList
		attach         stringList
		prior          string
	)
	fs.BoolVar(&nonInteractive, "n", false, "non-interactive headless mode (the only mode implemented)")
	fs.StringVar(&target, "t", "", "target: URL, host, IP, android:// package or app file (optional with --resume)")
	fs.StringVar(&resumeDir, "resume", "", "resume a run directory (settled-history resume)")
	fs.StringVar(&scanMode, "scan-mode", "", "scan mode: quick, standard, or deep (default quick; restored on resume)")
	fs.Float64Var(&maxBudget, "max-budget", 0, "shared budget cap in USD (0 disables the cap; positive requires complete pricing)")
	fs.IntVar(&maxTurns, "max-turns", 0, "maximum model turns (0 uses the effort preset)")
	fs.StringVar(&model, "model", "", "model id override (e.g. deepseek/deepseek-chat)")
	fs.StringVar(&objective, "objective", "", "optional regex one recorded finding must match before finish_scan")
	fs.StringVar(&runName, "run-name", "", "run directory name (default: <slug>_<hex>)")
	fs.StringVar(&outputDir, "output", "", "runs directory (default: parrier_runs)")
	fs.StringVar(&instruction, "instruction", "", "operator scope/focus for the engagement")
	fs.Var(&liveTargets, "live-target", "authorized live target for dynamic follow-up after static APK analysis (repeatable)")
	fs.Var(&attach, "attach", "operator file staged into the run workspace for the agents (repeatable)")
	fs.StringVar(&prior, "prior", "", "previous run directory whose findings/coverage/report are staged into this run (the extension flow)")
	fs.BoolVar(&version, "version", false, "print version and exit")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if version {
		fmt.Fprintln(os.Stdout, "parrier "+agent.Version)
		return 0
	}
	_ = nonInteractive // headless is the only mode; -n is accepted for compatibility.
	if strings.TrimSpace(target) == "" && strings.TrimSpace(resumeDir) == "" {
		fmt.Fprintln(os.Stderr, "parrier: -t <target> is required (or --resume <run-dir>)")
		fs.Usage()
		return 1
	}
	if strings.TrimSpace(scanMode) == "" && strings.TrimSpace(resumeDir) == "" {
		scanMode = "quick"
	}

	settings, err := config.Load(os.Getenv)
	if err != nil {
		fmt.Fprintf(os.Stderr, "parrier: config: %v\n", err)
		return 1
	}
	effort, ok := effortForScanMode(scanMode)
	if !ok {
		fmt.Fprintf(os.Stderr, "parrier: invalid --scan-mode %q (want quick, standard, or deep)\n", scanMode)
		return 1
	}
	settings.ApplyEffort(effort)
	if model != "" {
		settings.Model = model
	}
	if objective != "" {
		settings.Objective = objective
	}
	if runName != "" {
		settings.RunName = runName
	}
	if outputDir != "" {
		settings.OutputDir = outputDir
	}
	visited := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })
	if visited["max-budget"] {
		settings.BudgetUSD = maxBudget
	}
	if visited["max-turns"] {
		if maxTurns <= 0 {
			fmt.Fprintln(os.Stderr, "parrier: --max-turns must be > 0")
			return 1
		}
		settings.MaxTurns = maxTurns
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// The TUI forwards the operator brief via env (Windows caps argv near 32k
	// and briefs can run long); the flag still wins when set directly.
	if strings.TrimSpace(instruction) == "" {
		instruction = os.Getenv("PARRIER_INSTRUCTION")
	}
	result, err := agent.RunHeadless(ctx, agent.Options{
		Target:      target,
		Instruction: instruction,
		LiveTargets: liveTargets,
		Attachments: attach,
		ResumeDir:   resumeDir,
		PriorRun:    prior,
		ScanMode:    scanMode,
		BudgetSet:   visited["max-budget"],
		MaxTurnsSet: visited["max-turns"],
		Settings:    settings,
		Stdout:      os.Stdout,
		Stderr:      os.Stderr,
		Stdin:       os.Stdin,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "parrier: %v\n", err)
		if result.ExitCode == 0 {
			return 1
		}
	}
	return result.ExitCode
}

// stringList is a repeatable string flag.
type stringList []string

func (l *stringList) String() string { return strings.Join(*l, ",") }

func (l *stringList) Set(value string) error {
	*l = append(*l, value)
	return nil
}

func effortForScanMode(mode string) (config.Effort, bool) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "quick":
		return config.EffortLite, true
	case "standard":
		return config.EffortStandard, true
	case "deep":
		return config.EffortHigh, true
	default:
		return "", false
	}
}
