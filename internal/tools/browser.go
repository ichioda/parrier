package tools

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"

	"parrier/internal/policy"
	"parrier/internal/sandbox"
)

// ArgvRunner is the direct-argv side of the sandbox runner.
type ArgvRunner interface {
	ExecArgv(ctx context.Context, program string, args []string, timeout time.Duration) (sandbox.Result, error)
}

// BrowserInput is the browser tool schema.
type BrowserInput struct {
	Args        []string `json:"args" jsonschema:"description=agent-browser CLI arguments, e.g. [\"open\",\"https://target/\"] or [\"snapshot\"]"`
	TimeoutSecs int      `json:"timeout_secs,omitempty" jsonschema:"description=Wall-clock timeout in seconds"`
}

// newBrowserTool builds the browser tool. When session is non-nil, every
// call is dispatched to that one persistent broker container, so the
// agent-browser daemon and its page/cookies/localStorage survive across
// separate tool calls (see browser_session.go). session nil keeps the old
// fresh-container-per-call behavior via runner.ExecArgv, for fake/test
// runners and any executor that cannot hold a session container.
// When agentName is non-empty, calls are automatically isolated via
// --session <agent> unless --session is already passed or the command is
// close --all.
func newBrowserTool(runner ArgvRunner, checker *policy.Checker, binary string, session *browserSession, agentName string) (tool.InvokableTool, error) {
	if strings.TrimSpace(binary) == "" {
		binary = "agent-browser"
	}
	return utils.InferTool("browser",
		"Drive the agent-browser sidecar inside the execution boundary via one persistent per-run session: page state, cookies and localStorage survive across separate calls. Per-agent `--session` isolation is automatic so parallel workers do not clobber each other; pass `--session` explicitly only to share or switch sessions. Use this tool (not exec_command) for multi-step browser flows; exec_command runs in a fresh container per call and loses the daemon. Pass CLI arguments as an array (no shell). If the sidecar is not installed the tool fails honestly; there is no synthetic browser. Target bans apply.",
		func(ctx context.Context, in *BrowserInput) (string, error) {
			if len(in.Args) == 0 {
				return "", fmt.Errorf("args are required")
			}
			args := withBrowserSession(in.Args, agentName)
			if checker != nil {
				if v := checker.CheckCommand("agent-browser " + strings.Join(args, " ")); v != nil && v.Banned && !v.Exempt {
					return "", fmt.Errorf("the browser command targets a restricted host or domain")
				}
			}
			timeout := time.Duration(in.TimeoutSecs) * time.Second
			var res sandbox.Result
			var err error
			if session != nil {
				res, err = session.do(ctx, args, timeout)
			} else {
				res, err = runner.ExecArgv(ctx, binary, args, timeout)
			}
			if err != nil {
				if errors.Is(err, exec.ErrNotFound) || strings.Contains(strings.ToLower(err.Error()), "not found") || strings.Contains(strings.ToLower(err.Error()), "cannot find") {
					return "", fmt.Errorf("agent-browser sidecar is not installed or not on PATH in the sandbox image; browser automation is unavailable")
				}
				return "", withOutput(err, res.Output)
			}
			if res.ExitCode != 0 {
				return "", withOutput(fmt.Errorf("agent-browser exited with status %d", res.ExitCode), res.Output)
			}
			if strings.TrimSpace(res.Output) == "" {
				return "(no output)", nil
			}
			return res.Output, nil
		})
}

// withBrowserSession prepends --session <agent> unless agentName is empty,
// args already specifies --session, or the command is close --all.
func withBrowserSession(args []string, agentName string) []string {
	if len(args) == 0 || strings.TrimSpace(agentName) == "" {
		return args
	}
	for _, a := range args {
		if a == "--session" || strings.HasPrefix(a, "--session=") {
			return args
		}
	}
	if args[0] == "close" && slices.Contains(args[1:], "--all") {
		return args
	}
	sess := sanitizeSessionName(agentName)
	if sess == "" {
		return args
	}
	out := make([]string, 0, 2+len(args))
	out = append(out, "--session", sess)
	out = append(out, args...)
	return out
}

func sanitizeSessionName(agentName string) string {
	var b strings.Builder
	b.Grow(len(agentName))
	for _, r := range strings.TrimSpace(agentName) {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-")
}
