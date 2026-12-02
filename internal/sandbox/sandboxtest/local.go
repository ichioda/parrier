// Package sandboxtest provides a sandbox.Runner that runs commands on the test
// machine, so tool and engine tests need no Docker daemon.
//
// It is test-only. Production code must never import it: every command the
// agents run goes into a sandbox container. guard_test.go enforces that.
package sandboxtest

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"runtime"
	"time"

	"parrier/internal/sandbox"
)

// LocalRunner runs commands in Dir on the machine running the tests.
type LocalRunner struct {
	Dir string
}

var _ sandbox.Runner = LocalRunner{}

// ModeDescription names the runner so a test that prints it cannot mistake it
// for the sandbox.
func (l LocalRunner) ModeDescription() string { return "test-only local runner (no sandbox)" }

// Exec runs a shell command through the platform shell.
func (l LocalRunner) Exec(ctx context.Context, command string, timeout time.Duration) (sandbox.Result, error) {
	if runtime.GOOS == "windows" {
		return l.run(ctx, timeout, "cmd.exe", "/C", command)
	}
	return l.run(ctx, timeout, "sh", "-c", command)
}

// ExecArgv runs one program without a shell.
func (l LocalRunner) ExecArgv(ctx context.Context, program string, args []string, timeout time.Duration) (sandbox.Result, error) {
	return l.run(ctx, timeout, program, args...)
}

func (l LocalRunner) run(ctx context.Context, timeout time.Duration, program string, args ...string) (sandbox.Result, error) {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, program, args...)
	cmd.Dir = l.Dir
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	cmd.WaitDelay = 2 * time.Second
	err := cmd.Run()
	res := sandbox.Result{Output: sandbox.BoundOutput(l.Dir, out.String())}
	if cmd.ProcessState != nil {
		res.ExitCode = cmd.ProcessState.ExitCode()
	}
	if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		res.TimedOut = true
		return res, errors.New("command timed out")
	}
	if err != nil && res.ExitCode < 0 {
		return res, err
	}
	return res, nil
}
