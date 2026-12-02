package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"parrier/internal/sandbox"
)

// fakeBrowserRunner stands in for sandbox.Executor's SessionRunner without
// Docker/bash/python: it serves the same in.log/out JSON protocol in a
// goroutine. That is enough to prove the browser session is persistent (one
// StartSession for sequential tool calls), survives a restart, serializes
// calls and closes idempotently.
type fakeBrowserRunner struct {
	root string

	mu     sync.Mutex
	starts int
	stops  int
	done   chan struct{}
}

func (f *fakeBrowserRunner) SessionContainerName(id string) string { return "fake-browser-" + id }

func (f *fakeBrowserRunner) StartSession(_ context.Context, _ string, _ string, _ ...string) error {
	f.mu.Lock()
	f.starts++
	done := make(chan struct{})
	f.done = done
	f.mu.Unlock()
	go f.serve(done)
	return nil
}

func (f *fakeBrowserRunner) StopSession(string) {
	f.mu.Lock()
	done := f.done
	f.done = nil
	if done != nil {
		f.stops++
	}
	f.mu.Unlock()
	if done != nil {
		close(done)
	}
}

func (f *fakeBrowserRunner) ExecArgv(context.Context, string, []string, time.Duration) (sandbox.Result, error) {
	return sandbox.Result{}, fmt.Errorf("ExecArgv must not be used when a session is available")
}

func (f *fakeBrowserRunner) counts() (int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.starts, f.stops
}

func (f *fakeBrowserRunner) serve(done <-chan struct{}) {
	dir := filepath.Join(f.root, browserDirName)
	in := filepath.Join(dir, "in.log")
	out := filepath.Join(dir, "out")
	state := filepath.Join(dir, "state")
	_ = os.WriteFile(out, []byte("{\"ready\":true}\n"), 0o644)
	var offset int64
	for {
		select {
		case <-done:
			return
		default:
		}
		data, err := os.ReadFile(in)
		if err == nil && int64(len(data)) > offset {
			lines := strings.Split(string(data[offset:]), "\n")
			for _, line := range lines {
				if strings.TrimSpace(line) == "" {
					continue
				}
				offset += int64(len(line)) + 1
				var req struct {
					ID   int64    `json:"id"`
					Argv []string `json:"argv"`
				}
				if json.Unmarshal([]byte(line), &req) != nil || len(req.Argv) == 0 {
					continue
				}
				code, body := 0, ""
				switch req.Argv[0] {
				case "set":
					body = "set:" + strings.Join(req.Argv[1:], " ")
					_ = os.WriteFile(state, []byte(strings.Join(req.Argv[1:], " ")), 0o644)
				case "get":
					b, _ := os.ReadFile(state)
					body = string(b)
				case "echoargs":
					body = strings.Join(req.Argv[1:], "|")
				case "sleep":
					ms, _ := strconv.Atoi(req.Argv[1])
					time.Sleep(time.Duration(ms) * time.Millisecond)
					body = "slept"
				default:
					code, body = 2, "unknown:"+req.Argv[0]
				}
				resp, _ := json.Marshal(map[string]any{"id": req.ID, "code": code, "out": body, "err": ""})
				fd, err := os.OpenFile(out, os.O_WRONLY|os.O_APPEND, 0o644)
				if err == nil {
					_, _ = fd.Write(append(resp, '\n'))
					_ = fd.Close()
				}
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func newTestBrowserSession(t *testing.T) (*browserSession, *fakeBrowserRunner) {
	t.Helper()
	root := t.TempDir()
	fr := &fakeBrowserRunner{root: root}
	bs := newBrowserSession(fr, root, "fake-agent-browser")
	bs.readyWait = time.Second
	bs.pollStep = 5 * time.Millisecond
	bs.respGrace = 100 * time.Millisecond
	t.Cleanup(bs.Close)
	return bs, fr
}

func TestBrowserSessionPersistsAcrossCalls(t *testing.T) {
	bs, fr := newTestBrowserSession(t)
	out, err := bs.do(context.Background(), []string{"set", "alpha"}, time.Second)
	if err != nil || out.ExitCode != 0 || !strings.Contains(out.Output, "set:alpha") {
		t.Fatalf("set: %+v err=%v", out, err)
	}
	out, err = bs.do(context.Background(), []string{"get"}, time.Second)
	if err != nil || out.Output != "alpha" {
		t.Fatalf("get after a separate call: %+v err=%v (state did not survive)", out, err)
	}
	starts, _ := fr.counts()
	if starts != 1 {
		t.Fatalf("StartSession called %d times, want 1 persistent session", starts)
	}
	bs.Close()
	bs.Close()
	_, stops := fr.counts()
	if stops != 1 {
		t.Fatalf("StopSession called %d times, want 1 idempotent close", stops)
	}
}

func TestBrowserSessionArgsStayLiteral(t *testing.T) {
	bs, _ := newTestBrowserSession(t)
	payload := "https://target/; touch pwn"
	out, err := bs.do(context.Background(), []string{"echoargs", payload}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if out.Output != payload {
		t.Fatalf("argv changed: %q, want %q", out.Output, payload)
	}
	if !strings.Contains(browserBrokerPy, "shell=False") {
		t.Fatal("broker must exec argv with shell=False")
	}
	if _, err := os.Stat(filepath.Join(bs.root, "pwn")); !os.IsNotExist(err) {
		t.Fatal("argv was interpreted by a shell")
	}
}

func TestBrowserSessionTimeoutRestarts(t *testing.T) {
	bs, fr := newTestBrowserSession(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	start := time.Now()
	if _, err := bs.do(ctx, []string{"sleep", "400"}, 30*time.Millisecond); err == nil {
		t.Fatal("expected timeout")
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatalf("timeout took %s; should be bounded", time.Since(start))
	}
	out, err := bs.do(context.Background(), []string{"get"}, time.Second)
	if err != nil {
		t.Fatalf("restart: %v", err)
	}
	if out.Output != "" {
		t.Fatalf("fresh session state=%q, want empty", out.Output)
	}
	starts, _ := fr.counts()
	if starts != 2 {
		t.Fatalf("StartSession=%d, want 2 after a dead session", starts)
	}
}

func TestBrowserToolUsesPersistentSession(t *testing.T) {
	bs, fr := newTestBrowserSession(t)
	tl, err := newBrowserTool(fr, nil, "fake-agent-browser", bs)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := tl.InvokableRun(context.Background(), `{"args":["set","beta"]}`); err != nil || !strings.Contains(out, "set:beta") {
		t.Fatalf("set via browser tool: %q err=%v", out, err)
	}
	if out, err := tl.InvokableRun(context.Background(), `{"args":["get"]}`); err != nil || out != "beta" {
		t.Fatalf("get via a separate browser tool call: %q err=%v", out, err)
	}
	starts, _ := fr.counts()
	if starts != 1 {
		t.Fatalf("browser tool started %d sessions, want one persistent session", starts)
	}
}

func TestBrowserBrokerScriptCompiles(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		py, err = exec.LookPath("python")
		if err != nil {
			t.Skip("python unavailable")
		}
	}
	path := filepath.Join(t.TempDir(), "broker.py")
	if err := os.WriteFile(path, []byte(browserBrokerPy), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(py, "-m", "py_compile", path).CombinedOutput(); err != nil {
		t.Fatalf("broker.py does not compile: %v\n%s", err, out)
	}
}
