package tools

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// ExecInput is the exec_command argument schema.
type ExecInput struct {
	Command     string `json:"command" jsonschema:"description=Shell command to run in the workspace"`
	TimeoutSecs int    `json:"timeout_secs,omitempty" jsonschema:"description=Wall-clock timeout in seconds"`
}

func runExec(ctx context.Context, cfg Config, in *ExecInput) (string, error) {
	if strings.TrimSpace(in.Command) == "" {
		return "", fmt.Errorf("command is required")
	}
	if cfg.Checker != nil {
		if verdict := cfg.Checker.CheckCommand(in.Command); verdict != nil && verdict.Banned && !verdict.Exempt {
			return "", fmt.Errorf("the command targets a restricted host or domain and was not executed")
		}
	}
	if tool := wrappedBinary(in.Command); tool != "" {
		return "", fmt.Errorf("%s has a dedicated tool that enforces scope and bounds; call the %q tool instead of running it through exec_command", tool, tool)
	}
	if adbBackup.MatchString(in.Command) {
		return "", fmt.Errorf("adb backup/restore is refused: it opens a com.android.backupconfirm dialog on the device that stays up after adb exits and blocks every later UI step. android:allowBackup is already readable from the manifest (apk_inspect). If that dialog is on screen, clear it with `adb shell am force-stop com.android.backupconfirm`")
	}
	timeout := time.Duration(in.TimeoutSecs) * time.Second
	res, err := cfg.Executor.Exec(ctx, in.Command, timeout)
	if res.TimedOut {
		// A timeout is an ordinary outcome like a nonzero exit: one text channel.
		if res.Timeout > 0 {
			timeout = res.Timeout
		}
		out := res.Output
		if strings.TrimSpace(out) == "" {
			out = "(no output)"
		}
		return fmt.Sprintf("timed out after %ds; partial output follows:\n%s", int(timeout.Seconds()), out), nil
	}
	if err != nil {
		return "", withOutput(err, res.Output)
	}
	// A nonzero exit is an ordinary command outcome (ffuf finding no match, curl
	// refused, grep miss), not a failure to invoke the tool. Hand it back as
	// output alongside the exit status so the agent can read stdout/stderr and
	// judge for itself — raising a Go error here would surface to the agent
	// harness as "failed to invoke tool".
	if res.ExitCode != 0 {
		out := res.Output
		if strings.TrimSpace(out) == "" {
			out = "(no output)"
		}
		return fmt.Sprintf("exit status %d (nonzero); captured output follows:\n%s", res.ExitCode, out), nil
	}
	if strings.TrimSpace(res.Output) == "" {
		return "(no output)", nil
	}
	return res.Output, nil
}

// adbBackup matches `adb [global options] backup|restore` and the shell form
// `adb shell bu backup`: the subcommand position, not any later "backup" word.
var adbBackup = regexp.MustCompile(`\badb(?:\s+-[A-Za-z]+(?:\s+[^-\s]\S*)?)*\s+(?:shell\s+["']?bu\s+)?(?:backup|restore)\b`)

// wrappedBinaries are tools that have a dedicated, guard-rail-enforcing tool;
// exec_command refuses them so the bounds cannot be bypassed by shelling out.
var wrappedBinaries = map[string]bool{"sqlmap": true, "nuclei": true, "jwt_tool": true}

// wrappedBinary returns the wrapped tool a command's first real token invokes,
// or "" when none. It skips a leading sudo/env and VAR=value assignments, then
// matches the program's basename — so "sqlmap", "/usr/bin/sqlmap" and
// "FOO=1 sqlmap" all match, while "mysqlmap" or a later pipeline stage does not.
func wrappedBinary(command string) string {
	for _, raw := range strings.Fields(command) {
		tok := strings.Trim(raw, `"'()`+"`")
		if tok == "sudo" || tok == "env" {
			continue
		}
		if strings.Contains(tok, "=") && !strings.HasPrefix(tok, "-") {
			continue
		}
		if i := strings.LastIndexAny(tok, `/\`); i >= 0 {
			tok = tok[i+1:]
		}
		if wrappedBinaries[tok] {
			return tok
		}
		return ""
	}
	return ""
}

func withOutput(err error, output string) error {
	if strings.TrimSpace(output) == "" {
		return err
	}
	return fmt.Errorf("%w\n%s", err, output)
}
