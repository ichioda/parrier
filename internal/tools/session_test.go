package tools

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/cloudwego/eino/components/tool"

	"parrier/internal/sandbox/sandboxtest"
)

// fakeSessionRunner runs the broker locally (workspace path rewritten) instead
// of in a container.
type fakeSessionRunner struct {
	sandboxtest.LocalRunner
	mu      sync.Mutex
	procs   map[string]*exec.Cmd
	stopped []string
}

func (f *fakeSessionRunner) SessionContainerName(id string) string { return "parrier-t-s" + id }

func (f *fakeSessionRunner) StartSession(ctx context.Context, name, program string, args ...string) error {
	script := strings.Replace(args[0], "/workspace", f.Dir, 1)
	b, err := os.ReadFile(script)
	if err != nil {
		return err
	}
	// ToSlash: on a Windows host the broker runs under Git bash, which strips
	// unquoted backslashes from C:\... but accepts C:/...
	cmd := exec.Command("bash", "-c", strings.ReplaceAll(string(b), "/workspace", filepath.ToSlash(f.Dir)))
	if err := cmd.Start(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.procs == nil {
		f.procs = map[string]*exec.Cmd{}
	}
	f.procs[name] = cmd
	return nil
}

func (f *fakeSessionRunner) StopSession(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopped = append(f.stopped, name)
	if c := f.procs[name]; c != nil {
		_ = c.Process.Kill()
	}
}

func sessionTools(t *testing.T) (map[string]tool.InvokableTool, *fakeSessionRunner, *SharedState) {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash unavailable")
	}
	ws, err := NewWorkspace(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fr := &fakeSessionRunner{LocalRunner: sandboxtest.LocalRunner{Dir: ws.Root}}
	shared := &SharedState{}
	built, err := Build(Config{Workspace: ws, Executor: fr, Shared: shared, Sessions: true})
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]tool.InvokableTool{}
	for _, tl := range built {
		info, _ := tl.Info(context.Background())
		by[info.Name] = tl
	}
	t.Cleanup(shared.CloseAllSessions)
	return by, fr, shared
}

func TestSessionRoundTrip(t *testing.T) {
	by, fr, shared := sessionTools(t)
	ctx := context.Background()
	out, err := by["session_start"].InvokableRun(ctx, `{"command":"while read l; do echo got:$l; done"}`)
	if err != nil || !strings.Contains(out, "session 1 started") {
		t.Fatalf("start: %q %v", out, err)
	}
	out, err = by["session_send"].InvokableRun(ctx, `{"id":"1","input":"hello","wait_ms":3000}`)
	if err != nil || !strings.Contains(out, "got:hello") {
		t.Fatalf("send: %q %v", out, err)
	}
	out, _ = by["session_read"].InvokableRun(ctx, `{"id":"1","wait_ms":200}`)
	if !strings.Contains(out, "no new output") {
		t.Fatalf("offset not advanced: %q", out)
	}
	if out, _ = by["session_list"].InvokableRun(ctx, `{}`); !strings.Contains(out, "1:") {
		t.Fatalf("list: %q", out)
	}
	if _, err = by["session_close"].InvokableRun(ctx, `{"id":"1"}`); err != nil {
		t.Fatal(err)
	}
	if len(fr.stopped) != 1 || fr.stopped[0] != "parrier-t-s1" {
		t.Fatalf("stopped = %v", fr.stopped)
	}
	if _, err = by["session_send"].InvokableRun(ctx, `{"id":"1","input":"x"}`); err == nil {
		t.Fatal("send to closed session accepted")
	}
	_ = shared
}

func TestSessionLimitAndCloseAll(t *testing.T) {
	by, fr, shared := sessionTools(t)
	ctx := context.Background()
	for i := 0; i < maxSessions; i++ {
		if _, err := by["session_start"].InvokableRun(ctx, `{"command":"cat"}`); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := by["session_start"].InvokableRun(ctx, `{"command":"cat"}`); err == nil {
		t.Fatal("fifth session accepted")
	}
	shared.CloseAllSessions()
	if len(fr.stopped) != maxSessions {
		t.Fatalf("CloseAllSessions stopped %d", len(fr.stopped))
	}
}

func TestSessionsOffByDefaultAndNeedRunner(t *testing.T) {
	_, _, by := newToolSet(t)
	if by["session_start"] != nil {
		t.Fatal("session tools registered without Sessions")
	}
	ws, _ := NewWorkspace(t.TempDir())
	if _, err := Build(Config{Workspace: ws, Executor: sandboxtest.LocalRunner{Dir: ws.Root}, Sessions: true}); err == nil {
		t.Fatal("Sessions with a non-session executor must error")
	}
}

func TestExecTimeoutIsText(t *testing.T) {
	_, _, by := newToolSet(t)
	// The test double runs the platform shell; the real sandbox is always sh.
	cmd := "echo partial; sleep 5"
	if runtime.GOOS == "windows" {
		// cmd.exe has no `;` separator or sleep; an in-shell loop, not a child
		// process, so the kill leaves nothing holding the temp dir open.
		cmd = "echo partial& for /l %i in (0,0,1) do @rem"
	}
	out, err := by["exec_command"].InvokableRun(context.Background(), `{"command":"`+cmd+`","timeout_secs":1}`)
	if err != nil {
		t.Fatalf("timeout must not be an error: %v", err)
	}
	if !strings.HasPrefix(out, "timed out after 1s; partial output follows:") {
		t.Fatalf("out = %q", out)
	}
}

func TestToolMask(t *testing.T) {
	names := func(c Config) map[string]bool {
		ws, _ := NewWorkspace(t.TempDir())
		c.Workspace, c.Executor = ws, sandboxtest.LocalRunner{Dir: ws.Root}
		c.Frida.Enabled, c.Hermes.Enabled, c.AndroidProxy.Enabled = true, true, true
		built, err := Build(c)
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]bool{}
		for _, tl := range built {
			info, _ := tl.Info(context.Background())
			m[info.Name] = true
		}
		return m
	}
	hasAny := func(m map[string]bool, prefixes ...string) bool {
		for n := range m {
			for _, p := range prefixes {
				if strings.HasPrefix(n, p) {
					return true
				}
			}
		}
		return false
	}
	android := []string{"frida", "hermes", "pull_apk", "setup_android", "apk_"}
	host := []string{"shodan_", "net_exposure"}
	all := names(Config{})
	if !hasAny(all, android...) || !hasAny(all, host...) {
		t.Fatalf("unmasked set lacks groups: %v", all)
	}
	if m := names(Config{ToolMask: true}); len(m) != len(all) {
		t.Fatal("mask with empty TargetType must keep everything")
	}
	if m := names(Config{ToolMask: true, TargetType: "web_application"}); hasAny(m, android...) || !hasAny(m, host...) {
		t.Fatalf("web mask wrong: %v", m)
	}
	if m := names(Config{ToolMask: true, TargetType: "android_app"}); !hasAny(m, android...) || hasAny(m, host...) {
		t.Fatalf("android mask wrong: %v", m)
	}
	if m := names(Config{TargetType: "android_app"}); len(m) != len(all) {
		t.Fatal("TargetType without ToolMask must not mask")
	}
}
