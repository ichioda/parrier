package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"parrier/internal/sandbox"
)

// Browser state (page, cookies, localStorage, the agent-browser daemon
// itself) lives in one sandbox container's memory and /tmp, not in the
// bind-mounted workspace. sandbox.Executor.ExecArgv creates a fresh container
// per call, so that state died at the end of every browser tool call even
// though the same shell chain inside one exec_command call kept it alive.
// session.go already solved this for session_start/session_send: one
// long-lived container, a broker script fed through the workspace bind. This
// file applies the same pattern to the browser tool specifically, as a
// single always-on session rather than an id the model manages.
//
// Broker protocol: the broker is a small Python 3 process (subprocess.run has
// no shell-injection surface and is already on the sandbox image per the
// observed run) started once, reading newline-delimited JSON requests from
// in.log (fed by `tail -f`, matching session.go's broker) and writing one
// newline-delimited JSON response per request to stdout (redirected to out):
//
//	request:  {"id":1,"binary":"agent-browser","argv":["open","https://x/"],"timeout":30}
//	response: {"id":1,"code":0,"out":"...","err":"..."}
//	startup:  {"ready":true}
//
// args is always exec'd as argv (subprocess.run(..., shell=False)): shell
// metacharacters in an argument are inert, never interpreted.

const (
	browserDirName = ".browser"

	browserDefaultTimeout = 60 * time.Second
	browserMaxTimeout     = 10 * time.Minute
	browserReadyWait      = 10 * time.Second
	browserPollStep       = 100 * time.Millisecond
	browserRespGrace      = 10 * time.Second
	// browserOutCap bounds the host-side out file this process will read in
	// one poll; the broker caps each response body separately (256 KiB) so a
	// chatty browser session cannot grow this past a few responses' worth.
	browserOutCap = 4 * 1024 * 1024
)

// browserBrokerPy is written into the workspace and run as the session's
// program. It never interprets args: subprocess.run with a list and
// shell=False execs argv[0] directly.
const browserBrokerPy = `import json, subprocess, sys

CAP = 256 * 1024

def cap(s):
    b = s.encode("utf-8", "replace")
    if len(b) > CAP:
        b = b[:CAP]
    return b.decode("utf-8", "replace")

sys.stdout.write(json.dumps({"ready": True}) + "\n")
sys.stdout.flush()

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        req = json.loads(line)
    except Exception as e:
        sys.stdout.write(json.dumps({"id": None, "code": -1, "out": "", "err": "broker: bad request: %s" % e}) + "\n")
        sys.stdout.flush()
        continue
    rid = req.get("id")
    binary = req.get("binary") or ""
    argv = req.get("argv") or []
    timeout = req.get("timeout") or 60
    cmd = [binary] + list(argv)
    try:
        p = subprocess.run(cmd, shell=False, capture_output=True, timeout=timeout)
        resp = {"id": rid, "code": p.returncode, "out": cap(p.stdout.decode("utf-8", "replace")), "err": cap(p.stderr.decode("utf-8", "replace"))}
    except subprocess.TimeoutExpired as e:
        out = e.stdout.decode("utf-8", "replace") if e.stdout else ""
        err = e.stderr.decode("utf-8", "replace") if e.stderr else ""
        resp = {"id": rid, "code": -1, "out": cap(out), "err": cap(err + ("\n[broker: timed out after %ss]" % timeout))}
    except FileNotFoundError:
        resp = {"id": rid, "code": -1, "out": "", "err": "broker: binary not found: %s" % binary}
    except Exception as e:
        resp = {"id": rid, "code": -1, "out": "", "err": "broker: error: %s" % e}
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
`

// brokerResponse is one line of the broker's stdout.
type brokerResponse struct {
	ID   int64  `json:"id"`
	Code int    `json:"code"`
	Out  string `json:"out"`
	Err  string `json:"err"`
}

// browserSession is one persistent sandbox container running the broker, so
// every browser tool call across the whole run reaches the same agent-browser
// daemon. Requests are serialized through mu: the broker reads one line at a
// time, so two in-flight requests would race on which response is whose.
type browserSession struct {
	mu     sync.Mutex
	runner sandbox.SessionRunner
	root   string // workspace root, host path
	binary string
	name   string // session container name

	started bool
	dead    string // non-empty: why the session is considered dead; next call restarts

	offset int64 // bytes of the out file already consumed
	nextID atomic.Int64

	// Overridable only by tests, so a dead/never-ready broker can be proven
	// without the real-world wait.
	readyWait time.Duration
	pollStep  time.Duration
	respGrace time.Duration
}

func newBrowserSession(runner sandbox.SessionRunner, workspaceRoot, binary string) *browserSession {
	if strings.TrimSpace(binary) == "" {
		binary = "agent-browser"
	}
	return &browserSession{
		runner: runner, root: workspaceRoot, binary: binary,
		name:      runner.SessionContainerName("browser"),
		readyWait: browserReadyWait, pollStep: browserPollStep, respGrace: browserRespGrace,
	}
}

func (b *browserSession) dir() string { return filepath.Join(b.root, browserDirName) }

func (b *browserSession) openFile(name string, flag int) (*os.File, error) {
	d := b.dir()
	return openGuardedFile([]string{d}, d, name, flag)
}

// do sends one request to the broker and waits for its matching response.
// Not safe to call concurrently with itself except through this method, which
// serializes internally — callers never need their own lock.
func (b *browserSession) do(ctx context.Context, args []string, timeout time.Duration) (sandbox.Result, error) {
	if timeout <= 0 {
		timeout = browserDefaultTimeout
	}
	if timeout > browserMaxTimeout {
		timeout = browserMaxTimeout
	}
	b.mu.Lock()
	defer b.mu.Unlock()

	if err := b.ensureStarted(ctx); err != nil {
		return sandbox.Result{}, fmt.Errorf("browser session: %w", err)
	}

	id := b.nextID.Add(1)
	req, err := json.Marshal(map[string]any{
		"id":      id,
		"binary":  b.binary,
		"argv":    args,
		"timeout": max(1, int(math.Ceil(timeout.Seconds()))),
	})
	if err != nil {
		return sandbox.Result{}, err
	}
	if err := b.appendLine(req); err != nil {
		b.markDead("writing request: " + err.Error())
		return sandbox.Result{}, fmt.Errorf("browser session: %w", err)
	}

	deadline := time.Now().Add(timeout + b.respGrace)
	for {
		line, next, ok, rerr := b.readLineAfter(b.offset)
		if rerr != nil {
			b.markDead(rerr.Error())
			return sandbox.Result{}, fmt.Errorf("browser session: %w", rerr)
		}
		if ok {
			b.offset = next
			var resp brokerResponse
			if json.Unmarshal([]byte(line), &resp) != nil || resp.ID != id {
				continue // stray or stale line; keep waiting for ours
			}
			if resp.Code == -1 && strings.HasPrefix(resp.Err, "broker: binary not found:") {
				return sandbox.Result{}, fmt.Errorf("%w: %s", exec.ErrNotFound, resp.Err)
			}
			out := resp.Out
			if resp.Err != "" {
				if out != "" && !strings.HasSuffix(out, "\n") {
					out += "\n"
				}
				out += resp.Err
			}
			return sandbox.Result{Output: sandbox.BoundOutput(b.root, out), ExitCode: resp.Code}, nil
		}
		if time.Now().After(deadline) {
			b.markDead("no response within timeout")
			return sandbox.Result{}, fmt.Errorf("browser session: no response after %s; session will restart on the next call", timeout)
		}
		select {
		case <-ctx.Done():
			b.markDead("context canceled")
			return sandbox.Result{}, ctx.Err()
		case <-time.After(b.pollStep):
		}
	}
}

// markDead flags the session so the next do() restarts it, and immediately
// stops any running container so a wedged or canceled Chromium process does
// not linger until the next call. Called with mu held (from do/ensureStarted).
func (b *browserSession) markDead(reason string) {
	b.dead = reason
	if b.started {
		b.runner.StopSession(b.name)
		b.started = false
	}
}

// ensureStarted lays out .browser/ and starts the broker container if it is
// not already known-healthy. Called with mu held.
func (b *browserSession) ensureStarted(ctx context.Context) error {
	if b.started && b.dead == "" {
		return nil
	}
	// StopSession force-removes; idempotent against a container that already
	// exited or was never created, so it is safe to call unconditionally here.
	b.runner.StopSession(b.name)
	b.started, b.dead = false, ""

	dir := b.dir()
	if fi, err := os.Lstat(dir); err == nil && (fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir()) {
		if err := os.Remove(dir); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(dir, 0o777); err != nil {
		return err
	}
	_ = os.Chmod(dir, 0o777)
	if err := checkRealDir(dir); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "broker.py"), []byte(browserBrokerPy), 0o644); err != nil {
		return err
	}
	for _, name := range []string{"in.log", "out"} {
		f, err := b.openFile(name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
		if err != nil {
			return err
		}
		f.Close()
	}
	b.offset = 0

	remote := sandbox.WorkspaceMount + "/" + browserDirName
	cmdline := "tail -n +1 -f " + remote + "/in.log | python3 " + remote + "/broker.py >> " + remote + "/out"
	if err := b.runner.StartSession(ctx, b.name, "bash", "-c", cmdline); err != nil {
		return fmt.Errorf("session container did not start: %w", err)
	}
	if err := b.waitReady(ctx); err != nil {
		b.runner.StopSession(b.name)
		return err
	}
	b.started = true
	return nil
}

// waitReady blocks until the broker's startup line appears, advancing offset
// past it (and past anything stray that precedes it).
func (b *browserSession) waitReady(ctx context.Context) error {
	deadline := time.Now().Add(b.readyWait)
	for {
		line, next, ok, err := b.readLineAfter(b.offset)
		if err != nil {
			return err
		}
		if ok {
			b.offset = next
			var resp map[string]any
			if json.Unmarshal([]byte(line), &resp) == nil {
				if ready, _ := resp["ready"].(bool); ready {
					return nil
				}
			}
			continue
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("did not become ready within %s", b.readyWait)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(b.pollStep):
		}
	}
}

// readLineAfter returns the first complete newline-terminated line in out
// starting at offset, or ok=false if none has arrived yet.
func (b *browserSession) readLineAfter(offset int64) (line string, next int64, ok bool, err error) {
	f, err := b.openFile("out", os.O_RDONLY)
	if err != nil {
		return "", offset, false, err
	}
	defer f.Close()
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return "", offset, false, err
	}
	data, err := io.ReadAll(io.LimitReader(f, browserOutCap))
	if err != nil {
		return "", offset, false, err
	}
	idx := bytes.IndexByte(data, '\n')
	if idx < 0 {
		return "", offset, false, nil
	}
	return string(data[:idx]), offset + int64(idx) + 1, true, nil
}

func (b *browserSession) appendLine(data []byte) error {
	f, err := b.openFile("in.log", os.O_WRONLY|os.O_APPEND)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(append([]byte(nil), data...), '\n'))
	return err
}

// Close stops the session container, if one was ever started. Idempotent:
// callable any number of times, including on a session that was constructed
// (cfg.Shared.browserSess) but whose do() was never called because no
// browser tool call happened this run.
func (b *browserSession) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.started {
		return
	}
	b.runner.StopSession(b.name)
	b.started, b.dead = false, ""
}
