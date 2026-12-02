package tools

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"

	"parrier/internal/policy"
)

// SQLMapInput is the sqlmap tool schema.
type SQLMapInput struct {
	URL         string   `json:"url" jsonschema:"description=Target URL including parameters, e.g. https://t/item?id=1"`
	Data        string   `json:"data,omitempty" jsonschema:"description=Optional POST body (enables POST testing)"`
	ExtraArgs   []string `json:"extra_args,omitempty" jsonschema:"description=Extra benign sqlmap flags such as -p, --dbms, --technique, --tamper, --level (max 3), --risk (max 2), --threads (max 5)"`
	TimeoutSecs int      `json:"timeout_secs,omitempty" jsonschema:"description=Wall-clock timeout in seconds (default 180, max 600)"`
}

const (
	sqlmapMaxOutput = 6000
	sqlmapMaxLevel  = 3
	sqlmapMaxRisk   = 2
	sqlmapMaxThread = 5
)

// sqlmapRefused are flags that touch the host, exfiltrate bulk data or crawl.
var sqlmapRefused = map[string]bool{
	"--os-shell": true, "--os-pwn": true, "--os-cmd": true, "--os-bof": true,
	"--file-read": true, "--file-write": true, "--file-dest": true,
	"--sql-shell": true, "--sql-query": true, "--reg-write": true, "--reg-del": true,
	"--eval": true, "--all": true, "--dump-all": true, "--priv-esc": true, "--crawl": true,
}

var (
	sqlmapParamRe = regexp.MustCompile(`(?m)^\s*Parameter:\s*(.+?)\s*$`)
	sqlmapTypeRe  = regexp.MustCompile(`(?m)^\s*Type:\s*(.+?)\s*$`)
	sqlmapDBMSRe  = regexp.MustCompile(`(?mi)back-end DBMS:\s*(.+?)\s*$`)
)

// sqlmapArgs validates extra_args and returns the argv tail. level/risk/threads
// are clamped here, so the caller only appends the returned flags.
func sqlmapArgs(extra []string) (argv []string, level, risk int, err error) {
	level, risk = 1, 1
	bounded := map[string]struct {
		dst *int
		max int
	}{"--level": {&level, sqlmapMaxLevel}, "--risk": {&risk, sqlmapMaxRisk}}
	threads := 0
	bounded["--threads"] = struct {
		dst *int
		max int
	}{&threads, sqlmapMaxThread}
	for i := 0; i < len(extra); i++ {
		tok := strings.TrimSpace(extra[i])
		flag, val, hasVal := strings.Cut(strings.ToLower(tok), "=")
		if sqlmapRefused[flag] {
			return nil, 0, 0, fmt.Errorf("sqlmap flag %s is refused (destructive or host-touching)", flag)
		}
		b, ok := bounded[flag]
		if !ok {
			argv = append(argv, tok)
			continue
		}
		if !hasVal {
			if i+1 >= len(extra) {
				return nil, 0, 0, fmt.Errorf("%s needs a value", flag)
			}
			i++
			val = strings.TrimSpace(extra[i])
		}
		n, convErr := strconv.Atoi(val)
		if convErr != nil || n < 0 || n > b.max {
			return nil, 0, 0, fmt.Errorf("%s=%s is out of bounds (max %d)", flag, val, b.max)
		}
		*b.dst = n
	}
	if threads > 0 {
		argv = append(argv, "--threads="+strconv.Itoa(threads))
	}
	return argv, level, risk, nil
}

// sqlmapSummary distills sqlmap's stdout into an injectability verdict.
func sqlmapSummary(out string) string {
	params := sqlmapParamRe.FindAllStringSubmatch(out, -1)
	if len(params) == 0 {
		return "sqlmap summary: no injectable parameter found."
	}
	var names []string
	for _, m := range params {
		names = append(names, m[1])
	}
	techs := ""
	for _, m := range sqlmapTypeRe.FindAllStringSubmatch(out, -1) {
		t := strings.ToLower(m[1])
		for _, c := range []struct{ key, letter string }{
			{"boolean", "B"}, {"error", "E"}, {"union", "U"}, {"stacked", "S"}, {"time", "T"}, {"inline", "Q"},
		} {
			if strings.Contains(t, c.key) && !strings.Contains(techs, c.letter) {
				techs += c.letter
			}
		}
	}
	dbms := "unknown"
	if m := sqlmapDBMSRe.FindStringSubmatch(out); m != nil {
		dbms = m[1]
	}
	if techs == "" {
		techs = "unknown"
	}
	return fmt.Sprintf("sqlmap summary: INJECTABLE parameter(s): %s; back-end DBMS: %s; techniques: %s (lead to confirm, not a finding).",
		strings.Join(names, ", "), dbms, techs)
}

// newSQLMapTool builds the bounded, non-interactive sqlmap wrapper.
func newSQLMapTool(runner ArgvRunner, checker *policy.Checker) (tool.InvokableTool, error) {
	return utils.InferTool("sqlmap",
		"Run sqlmap in the sandbox against one target URL with bounded level/risk (default 1/1, max 3/2) in non-interactive batch mode. Destructive, file, OS, shell and crawl modes are refused. Returns a short summary of injectable parameters, back-end DBMS and technique letters plus the output tail. Results are leads to confirm, not automatic findings. Target bans apply.",
		func(ctx context.Context, in *SQLMapInput) (string, error) {
			target := strings.TrimSpace(in.URL)
			if target == "" {
				return "", fmt.Errorf("url is required")
			}
			if checker != nil {
				if v := checker.CheckTargetString(target); v.Banned && !v.Exempt {
					return "", fmt.Errorf("the target is restricted and was not scanned")
				}
			}
			extra, level, risk, err := sqlmapArgs(in.ExtraArgs)
			if err != nil {
				return "", err
			}
			argv := []string{"-u", target}
			if in.Data != "" {
				argv = append(argv, "--data", in.Data)
			}
			argv = append(argv, "--batch", "--disable-coloring",
				"--level="+strconv.Itoa(level), "--risk="+strconv.Itoa(risk),
				"--timeout=30", "--retries=1")
			argv = append(argv, extra...)

			secs := in.TimeoutSecs
			if secs <= 0 {
				secs = 180
			}
			secs = min(secs, 600)
			res, err := runner.ExecArgv(ctx, "sqlmap", argv, time.Duration(secs)*time.Second)
			low := strings.ToLower(res.Output)
			if errors.Is(err, exec.ErrNotFound) ||
				(err != nil && strings.Contains(strings.ToLower(err.Error()), "not found")) ||
				(res.ExitCode == 127 && strings.Contains(low, "not found")) {
				return "", fmt.Errorf("sqlmap is not installed or not on PATH in the sandbox image")
			}
			if err != nil {
				return "", withOutput(err, res.Output)
			}
			out := strings.TrimSpace(res.Output)
			if out == "" {
				return "(no output)", nil
			}
			tail := out
			if len(tail) > sqlmapMaxOutput {
				tail = "...[truncated]\n" + tail[len(tail)-sqlmapMaxOutput:]
			}
			head := sqlmapSummary(out)
			if res.ExitCode != 0 {
				head += fmt.Sprintf(" (sqlmap exited with status %d)", res.ExitCode)
			}
			return head + "\n\n" + tail, nil
		})
}
