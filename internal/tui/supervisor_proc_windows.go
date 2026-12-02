//go:build windows

package tui

import (
	"os/exec"
	"syscall"
)

// newProcessGroup detaches the child from the TUI's console group so Ctrl+C in
// the TUI never kills the run, and a TUI crash leaves it running (phase 2a
// resilience contract). CREATE_NEW_PROCESS_GROUP also blocks console Ctrl+C
// propagation to the child.
func newProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP}
}
