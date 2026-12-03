package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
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
					ID     int64    `json:"id"`
					Binary string   `json:"binary"`
					Argv   []string `json:"argv"`
				}
				if json.Unmarshal([]byte(line), &req) != nil || len(req.Argv) == 0 {
					continue
				}
				code, body, errOut := 0, "", ""
				if req.Binary == "missing-agent-browser" {
					code = -1
					errOut = "broker: binary not found: " + req.Binary
				} else {
					argv := req.Argv
					sess := "default"
					if len(argv) >= 2 && argv[0] == "--session" {
						sess = argv[1]
						argv = argv[2:]
					}
					state := filepath.Join(dir, "state-"+sess)
					if len(argv) == 0 {
						code, body = 2, "missing subcommand"
					} else {
						switch argv[0] {
						case "set":
							body = "set:" + strings.Join(argv[1:], " ")
							_ = os.WriteFile(state, []byte(strings.Join(argv[1:], " ")), 0o644)
						case "get":
							b, _ := os.ReadFile(state)
							body = string(b)
						case "echoargs":
							body = strings.Join(argv[1:], "|")
						case "sleep":
							ms, _ := strconv.Atoi(argv[1])
							select {
							case <-done:
								return
							case <-time.After(time.Duration(ms) * time.Millisecond):
							}
							body = "slept"
						default:
							code, body = 2, "unknown:"+argv[0]
						}
					}
				}
				resp, _ := json.Marshal(map[string]any{"id": req.ID, "code": code, "out": body, "err": errOut})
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
	starts, stops := fr.counts()
	if starts != 1 || stops != 1 {
		t.Fatalf("after timeout before next do(): starts=%d stops=%d, want 1 and 1 (immediate stop)", starts, stops)
	}
	out, err := bs.do(context.Background(), []string{"get"}, time.Second)
	if err != nil {
		t.Fatalf("restart: %v", err)
	}
	if out.Output != "" {
		t.Fatalf("fresh session state=%q, want empty", out.Output)
	}
	starts, _ = fr.counts()
	if starts != 2 {
		t.Fatalf("StartSession=%d, want 2 after a dead session", starts)
	}
}

func TestBrowserToolUsesPersistentSession(t *testing.T) {
	bs, fr := newTestBrowserSession(t)
	tl, err := newBrowserTool(fr, nil, "fake-agent-browser", bs, "")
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

func TestBrowserToolIsolatesParallelAgentsOnSharedSession(t *testing.T) {
	bs, fr := newTestBrowserSession(t)
	tlA, err := newBrowserTool(fr, nil, "fake-agent-browser", bs, "worker/a")
	if err != nil {
		t.Fatal(err)
	}
	tlB, err := newBrowserTool(fr, nil, "fake-agent-browser", bs, "worker/b")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tlA.InvokableRun(context.Background(), `{"args":["set","alpha"]}`); err != nil {
		t.Fatal(err)
	}
	if _, err := tlB.InvokableRun(context.Background(), `{"args":["set","beta"]}`); err != nil {
		t.Fatal(err)
	}
	if out, err := tlA.InvokableRun(context.Background(), `{"args":["get"]}`); err != nil || out != "alpha" {
		t.Fatalf("worker/a state=%q err=%v, want alpha", out, err)
	}
	if out, err := tlB.InvokableRun(context.Background(), `{"args":["get"]}`); err != nil || out != "beta" {
		t.Fatalf("worker/b state=%q err=%v, want beta", out, err)
	}
	starts, _ := fr.counts()
	if starts != 1 {
		t.Fatalf("shared persistent session started %d times, want 1", starts)
	}
}

func TestBrowserWithSession(t *testing.T) {
	cases := []struct {
		name  string
		args  []string
		agent string
		want  []string
	}{
		{
			name:  "auto_injects_session",
			args:  []string{"open", "https://example.com/"},
			agent: "recon-1",
			want:  []string{"--session", "recon-1", "open", "https://example.com/"},
		},
		{
			name:  "respects_explicit_session_flag",
			args:  []string{"--session", "shared", "snapshot"},
			agent: "recon-1",
			want:  []string{"--session", "shared", "snapshot"},
		},
		{
			name:  "respects_explicit_session_equals_flag",
			args:  []string{"--session=shared", "snapshot"},
			agent: "recon-1",
			want:  []string{"--session=shared", "snapshot"},
		},
		{
			name:  "does_not_treat_session_name_as_session",
			args:  []string{"--session-name", "saved", "open", "https://example.com/"},
			agent: "recon-1",
			want:  []string{"--session", "recon-1", "--session-name", "saved", "open", "https://example.com/"},
		},
		{
			name:  "skips_close_all",
			args:  []string{"close", "--all"},
			agent: "recon-1",
			want:  []string{"close", "--all"},
		},
		{
			name:  "isolates_plain_close",
			args:  []string{"close"},
			agent: "recon-1",
			want:  []string{"--session", "recon-1", "close"},
		},
		{
			name:  "empty_agent_name_unchanged",
			args:  []string{"open", "https://example.com/"},
			agent: "",
			want:  []string{"open", "https://example.com/"},
		},
		{
			name:  "whitespace_agent_name_unchanged",
			args:  []string{"open", "https://example.com/"},
			agent: "   ",
			want:  []string{"open", "https://example.com/"},
		},
		{
			name:  "sanitizes_special_chars_and_trims_dashes",
			args:  []string{"snapshot"},
			agent: " -worker/auth:1_a.test- ",
			want:  []string{"--session", "worker-auth-1_a-test", "snapshot"},
		},
		{
			name:  "only_special_chars_sanitizes_to_empty_and_leaves_unchanged",
			args:  []string{"snapshot"},
			agent: "---///",
			want:  []string{"snapshot"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			orig := make([]string, len(tc.args), len(tc.args)+4)
			copy(orig, tc.args)
			got := withBrowserSession(orig, tc.agent)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("withBrowserSession(%v, %q) = %v, want %v", tc.args, tc.agent, got, tc.want)
			}
			if !reflect.DeepEqual(orig, tc.args) {
				t.Fatalf("input slice mutated: got %v, want %v", orig, tc.args)
			}
		})
	}

	// Verify mutating returned slice does not affect input slice.
	input := []string{"open", "https://example.com/"}
	out := withBrowserSession(input, "recon-2")
	out[2] = "close"
	if input[0] != "open" {
		t.Fatalf("mutating output affected input slice: %v", input)
	}
}

func TestBrowserSessionMissingBinary(t *testing.T) {
	root := t.TempDir()
	fr := &fakeBrowserRunner{root: root}
	bs := newBrowserSession(fr, root, "missing-agent-browser")
	bs.readyWait = time.Second
	bs.pollStep = 5 * time.Millisecond
	bs.respGrace = 100 * time.Millisecond
	t.Cleanup(bs.Close)

	if _, err := bs.do(context.Background(), []string{"snapshot"}, time.Second); !errors.Is(err, exec.ErrNotFound) {
		t.Fatalf("bs.do error = %v, want errors.Is(exec.ErrNotFound)", err)
	}

	tl, err := newBrowserTool(fr, nil, "missing-agent-browser", bs, "recon-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tl.InvokableRun(context.Background(), `{"args":["snapshot"]}`); err == nil || !strings.Contains(err.Error(), "agent-browser sidecar is not installed") {
		t.Fatalf("browser tool error = %v, want unavailable message", err)
	}
}

func TestBrowserSessionContextCancelStopsImmediately(t *testing.T) {
	bs, fr := newTestBrowserSession(t)
	if _, err := bs.do(context.Background(), []string{"echoargs", "ready"}, time.Second); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(20*time.Millisecond, cancel)

	_, err := bs.do(ctx, []string{"sleep", "400"}, time.Second)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("bs.do error = %v, want context.Canceled", err)
	}
	starts, stops := fr.counts()
	if starts != 1 || stops != 1 {
		t.Fatalf("after ctx cancel before Close/next do: starts=%d stops=%d, want 1 and 1", starts, stops)
	}
	bs.Close()
	_, stopsAfterClose := fr.counts()
	if stopsAfterClose != 1 {
		t.Fatalf("Close after markDead called StopSession again: stops=%d, want 1", stopsAfterClose)
	}
	if _, err := bs.do(context.Background(), []string{"get"}, time.Second); err != nil {
		t.Fatalf("restart after cancel: %v", err)
	}
	starts, _ = fr.counts()
	if starts != 2 {
		t.Fatalf("StartSession=%d, want 2 after canceled session", starts)
	}
}

func TestBrowserSessionSubSecondTimeoutSendsAtLeastOneSecond(t *testing.T) {
	bs, _ := newTestBrowserSession(t)
	if _, err := bs.do(context.Background(), []string{"echoargs", "ok"}, 500*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if _, err := bs.do(context.Background(), []string{"echoargs", "ok2"}, 1500*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(bs.root, browserDirName, "in.log"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 {
		t.Fatalf("in.log lines = %d, want 2: %q", len(lines), string(data))
	}
	var req1, req2 struct {
		Timeout int `json:"timeout"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &req1); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &req2); err != nil {
		t.Fatal(err)
	}
	if req1.Timeout != 1 {
		t.Fatalf("500ms timeout serialized as %d, want 1", req1.Timeout)
	}
	if req2.Timeout != 2 {
		t.Fatalf("1500ms timeout serialized as %d, want 2", req2.Timeout)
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
