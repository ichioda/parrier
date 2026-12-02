//go:build !windows

package tui

import (
	"os/exec"
	"syscall"
)

// newProcessGroup puts the child in its own process group so Ctrl+C in the TUI
// never reaches the run and a TUI crash leaves it running (phase 2a resilience
// contract).
func newProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}
