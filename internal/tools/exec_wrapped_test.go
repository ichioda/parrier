package tools

import (
	"context"
	"strings"
	"testing"

	"time"

	"parrier/internal/sandbox"
)

// Minimal sandbox.Runner for exec: Exec + ExecArgv.
type fakeExec struct{ ran bool }

func (f *fakeExec) Backend() string         { return "fake" }
func (f *fakeExec) ModeDescription() string { return "fake sandbox" }
func (f *fakeExec) Exec(_ context.Context, _ string, _ time.Duration) (sandbox.Result, error) {
	f.ran = true
	return sandbox.Result{Output: "ok"}, nil
}
func (f *fakeExec) ExecArgv(_ context.Context, _ string, _ []string, _ time.Duration) (sandbox.Result, error) {
	f.ran = true
	return sandbox.Result{Output: "ok"}, nil
}

func TestExecRefusesWrappedBinaries(t *testing.T) {
	for _, c := range []struct {
		cmd     string
		refused bool
	}{
		{"sqlmap -u https://t/", true},
		{"/usr/bin/nuclei -u https://t/", true},
		{"FOO=1 jwt_tool token", true},
		{"sudo sqlmap -u https://t/", true},
		{"mysqlmapper --help", false},
		{"echo sqlmap", false},
		{"curl https://t/ | nuclei", false}, // nuclei is a later stage, not the program
	} {
		fx := &fakeExec{}
		cfg := Config{Executor: fx}
		_, err := runExec(context.Background(), cfg, &ExecInput{Command: c.cmd})
		if c.refused {
			if err == nil || !strings.Contains(err.Error(), "dedicated tool") {
				t.Fatalf("%q: want refusal, got err=%v", c.cmd, err)
			}
			if fx.ran {
				t.Fatalf("%q: reached the executor despite refusal", c.cmd)
			}
		} else if err != nil && strings.Contains(err.Error(), "dedicated tool") {
			t.Fatalf("%q: wrongly refused", c.cmd)
		}
	}
}

func TestExecRefusesAdbBackup(t *testing.T) {
	for cmd, refused := range map[string]bool{
		"adb backup -noapk -f /tmp/x.ab owasp.app":                           true,
		"timeout 25 adb -s emulator-5554 backup -f /tmp/x.ab pkg":            true,
		"cd /workspace && adb -d restore x.ab":                               true,
		"adb -s emulator-5554 shell bu backup pkg":                           true,
		"adb -s emulator-5554 shell ls /sdcard/backup":                       false,
		"adb shell dumpsys package pkg | grep -i backup":                     false,
		"adb -s emulator-5554 shell am force-stop com.android.backupconfirm": false,
	} {
		fx := &fakeExec{}
		_, err := runExec(context.Background(), Config{Executor: fx}, &ExecInput{Command: cmd})
		if got := err != nil && strings.Contains(err.Error(), "backupconfirm"); got != refused || fx.ran == refused {
			t.Fatalf("%q: refused=%v ran=%v, want refused=%v", cmd, got, fx.ran, refused)
		}
	}
}
