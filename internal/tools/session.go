package tools

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"

	"parrier/internal/sandbox"
)

// Interactive sessions: one long-lived sandbox container per session, created
// and started detached through the docker proxy (no exec, no attach). A broker
// script written into the run workspace runs the program with stdin fed from
// in.log (tail -f) and stdout+stderr appended to out. Go appends input to in.log
// and reads out by offset, both through the shared workspace bind.

const (
	maxSessions     = 4
	maxSessionWait  = 10 * time.Second
	sessionPollStep = 100 * time.Millisecond
	sessionQuiet    = 300 * time.Millisecond
	sessionsDir     = ".sessions"
	// maxSessionOut stops a session whose out file passes this size: the
	// workspace bind has no quota, so a chatty program could fill the disk.
	maxSessionOut = 64 * 1024 * 1024
	// bannedTail is how much previously sent input is re-checked with each
	// send, so a restricted host split across two sends is still caught.
	bannedTail = 512
)

type session struct {
	id, name, command string
	dir               string // host path of <workspace>/.sessions/<id>
	mu                sync.Mutex
	offset            int64
	sent              string // tail of input already sent, for the banned check
}

// The sandbox can write the workspace, so anything under .sessions may be a
// planted symlink or FIFO. Session I/O never follows a link or opens a
// non-regular file: a link could redirect host-side writes/reads outside the
// workspace, a FIFO would block the Go side forever.

// checkRealDir refuses a symlink or non-directory at p. A missing p is fine.
func checkRealDir(p string) error {
	fi, err := os.Lstat(p)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("session path %s is not a plain directory; refusing", p)
	}
	return nil
}

// openSessionFile opens dir/name only if it is (or, with O_CREATE, will be) a
// regular file reached without symlinks, and re-checks after opening that the
// opened file is the one inspected.
func (m *sessionManager) openSessionFile(dir, name string, flag int) (*os.File, error) {
	return openGuardedFile([]string{filepath.Join(m.root, sessionsDir), dir}, dir, name, flag)
}

// openGuardedFile opens dir/name only if every directory in guardDirs (and
// dir itself) is a plain directory reached without symlinks, and the target
// is (or, with O_CREATE, will be) a regular file reached without symlinks,
// re-checked after opening. The sandbox can write the shared workspace, so a
// planted symlink or FIFO at any of these paths must never be followed: a
// link could redirect a host-side write/read outside the workspace, a FIFO
// would block the host side forever.
// ponytail: Lstat→Open leaves a small swap window; O_NOFOLLOW|O_NONBLOCK via
// syscall would close it but is Linux-only — add a build-tagged opener if needed.
func openGuardedFile(guardDirs []string, dir, name string, flag int) (*os.File, error) {
	for _, d := range guardDirs {
		if err := checkRealDir(d); err != nil {
			return nil, err
		}
	}
	p := filepath.Join(dir, name)
	before, err := os.Lstat(p)
	switch {
	case os.IsNotExist(err) && flag&os.O_CREATE != 0:
		before = nil
	case err != nil:
		return nil, err
	case !before.Mode().IsRegular():
		return nil, fmt.Errorf("session file %s is not a regular file; refusing", p)
	}
	f, err := os.OpenFile(p, flag, 0o666)
	if err != nil {
		return nil, err
	}
	after, err := f.Stat()
	if err != nil || !after.Mode().IsRegular() || (before != nil && !os.SameFile(before, after)) {
		f.Close()
		return nil, fmt.Errorf("session file %s changed while opening; refusing", p)
	}
	return f, nil
}

type sessionManager struct {
	runner sandbox.SessionRunner
	root   string // workspace root
	mu     sync.Mutex
	next   int
	byID   map[string]*session
}

func (s *SharedState) sessionMgr(cfg Config) (*sessionManager, error) {
	r, ok := cfg.Executor.(sandbox.SessionRunner)
	if !ok {
		return nil, fmt.Errorf("sessions need a sandbox executor that can hold containers")
	}
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	if s.sessions == nil {
		s.sessions = &sessionManager{runner: r, root: cfg.Workspace.Root, byID: map[string]*session{}}
	}
	return s.sessions, nil
}

// CloseAllSessions removes every session container of the run, including the
// browser session. Call at run end.
func (s *SharedState) CloseAllSessions() {
	s.sessMu.Lock()
	m := s.sessions
	s.sessMu.Unlock()
	if m != nil {
		m.closeAll()
	}
	s.browserMu.Lock()
	b := s.browser
	s.browserMu.Unlock()
	if b != nil {
		b.Close()
	}
}

func (m *sessionManager) closeAll() {
	m.mu.Lock()
	all := m.byID
	m.byID = map[string]*session{}
	m.mu.Unlock()
	for _, s := range all {
		m.runner.StopSession(s.name)
	}
}

const brokerScript = `#!/bin/bash
d=/workspace/.sessions/%s
bash "$d/cmd.sh" < <(tail -n +1 -f "$d/in.log") >> "$d/out" 2>&1
echo "[session program exited with status $?]" >> "$d/out"
`

func (m *sessionManager) start(ctx context.Context, command string) (string, error) {
	m.mu.Lock()
	if len(m.byID) >= maxSessions {
		m.mu.Unlock()
		return "", fmt.Errorf("at most %d concurrent sessions; close one with session_close", maxSessions)
	}
	m.next++
	id := strconv.Itoa(m.next)
	name := m.runner.SessionContainerName(id)
	dir := filepath.Join(m.root, sessionsDir, id)
	s := &session{id: id, name: name, command: command, dir: dir}
	m.byID[id] = s // reserve the slot now so parallel starts cannot pass the cap
	m.mu.Unlock()

	if err := m.prepare(s); err != nil {
		m.drop(id)
		return "", err
	}
	if err := m.runner.StartSession(ctx, name, "bash", sandbox.WorkspaceMount+"/"+sessionsDir+"/"+id+"/broker.sh"); err != nil {
		m.drop(id)
		m.runner.StopSession(name) // docker may have created it before the error
		return "", err
	}
	return id, nil
}

func (m *sessionManager) drop(id string) {
	m.mu.Lock()
	delete(m.byID, id)
	m.mu.Unlock()
}

// prepare lays out a fresh .sessions/<id>. Whatever the sandbox left at that
// path is removed first; a planted .sessions symlink is unlinked, never followed.
func (m *sessionManager) prepare(s *session) error {
	base := filepath.Join(m.root, sessionsDir)
	if fi, err := os.Lstat(base); err == nil && (fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir()) {
		if err := os.Remove(base); err != nil {
			return err
		}
	}
	if err := os.Mkdir(base, 0o777); err != nil && !os.IsExist(err) {
		return err
	}
	if err := checkRealDir(base); err != nil {
		return err
	}
	if err := os.RemoveAll(s.dir); err != nil { // RemoveAll unlinks links, never follows them
		return err
	}
	if err := os.Mkdir(s.dir, 0o777); err != nil {
		return err
	}
	_ = os.Chmod(s.dir, 0o777)
	files := map[string]string{
		"cmd.sh": s.command + "\n", "broker.sh": fmt.Sprintf(brokerScript, s.id), "in.log": "", "out": "",
	}
	for n, body := range files {
		f, err := m.openSessionFile(s.dir, n, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
		if err != nil {
			return err
		}
		_, err = f.WriteString(body)
		f.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func (m *sessionManager) get(id string) (*session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.byID[strings.TrimSpace(id)]
	if s == nil {
		return nil, fmt.Errorf("no open session %q (see session_list)", id)
	}
	return s, nil
}

// collect waits up to wait for output past the read offset, returning early once
// output has arrived and stayed quiet, and returns it bounded.
func (m *sessionManager) collect(ctx context.Context, s *session, wait time.Duration) string {
	if wait > maxSessionWait {
		wait = maxSessionWait
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	deadline := time.Now().Add(wait)
	size, lastGrow := s.outSize(), time.Now()
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			deadline = time.Now()
		case <-time.After(sessionPollStep):
		}
		if n := s.outSize(); n != size {
			size, lastGrow = n, time.Now()
		} else if size > s.offset && time.Since(lastGrow) >= sessionQuiet {
			break
		}
	}
	if size > maxSessionOut {
		m.drop(s.id)
		m.runner.StopSession(s.name)
		return fmt.Sprintf("(session %s stopped: output passed %d MiB)", s.id, maxSessionOut>>20)
	}
	f, err := m.openSessionFile(s.dir, "out", os.O_RDONLY)
	if err != nil {
		return "(no output: " + err.Error() + ")"
	}
	defer f.Close()
	_, _ = f.Seek(s.offset, io.SeekStart)
	b, _ := io.ReadAll(io.LimitReader(f, 2*1024*1024))
	s.offset += int64(len(b))
	if strings.TrimSpace(string(b)) == "" {
		return "(no new output)"
	}
	return sandbox.BoundOutput(m.root, string(b))
}

func (s *session) outSize() int64 {
	fi, err := os.Lstat(filepath.Join(s.dir, "out")) // Lstat: never follow a planted link
	if err != nil || !fi.Mode().IsRegular() {
		return 0
	}
	return fi.Size()
}

func (m *sessionManager) send(s *session, input string) error {
	f, err := m.openSessionFile(s.dir, "in.log", os.O_APPEND|os.O_WRONLY)
	if err != nil {
		return err
	}
	defer f.Close()
	if !strings.HasSuffix(input, "\n") {
		input += "\n"
	}
	_, err = f.WriteString(input)
	return err
}

// recheck returns the previously sent tail joined with input, so the banned
// check sees a restricted host split across sends.
func (s *session) recheck(input string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sent + input
}

func (s *session) remember(input string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sent += input
	if len(s.sent) > bannedTail {
		s.sent = s.sent[len(s.sent)-bannedTail:]
	}
}

type sessionStartInput struct {
	Command string `json:"command" jsonschema:"description=Program to run interactively (debugger, netcat listener, REPL). Its stdin is fed by session_send."`
}
type sessionSendInput struct {
	ID     string `json:"id" jsonschema:"description=Session id from session_start"`
	Input  string `json:"input" jsonschema:"description=Text sent to the program's stdin; a trailing newline is added"`
	WaitMS int    `json:"wait_ms,omitempty" jsonschema:"description=Milliseconds to wait for output (max 10000)"`
}
type sessionReadInput struct {
	ID     string `json:"id" jsonschema:"description=Session id"`
	WaitMS int    `json:"wait_ms,omitempty" jsonschema:"description=Milliseconds to wait for output (max 10000)"`
}
type sessionIDInput struct {
	ID string `json:"id" jsonschema:"description=Session id"`
}
type sessionListInput struct{}

func newSessionTools(cfg Config) ([]tool.InvokableTool, error) {
	m, err := cfg.Shared.sessionMgr(cfg)
	if err != nil {
		return nil, err
	}
	banned := func(text string) error {
		if cfg.Checker != nil {
			if v := cfg.Checker.CheckCommand(text); v != nil && v.Banned && !v.Exempt {
				return fmt.Errorf("the text targets a restricted host or domain and was not used")
			}
		}
		return nil
	}
	mode := cfg.Executor.ModeDescription()
	start, err := utils.InferTool("session_start", "Start a long-lived interactive program (debugger, nc listener/client, REPL) in its own sandbox container and return a session id. Drive it with session_send/session_read. Max 4 sessions. Backend: "+mode, func(ctx context.Context, in *sessionStartInput) (string, error) {
		if strings.TrimSpace(in.Command) == "" {
			return "", fmt.Errorf("command is required")
		}
		if err := banned(in.Command); err != nil {
			return "", err
		}
		id, err := m.start(ctx, in.Command)
		if err != nil {
			return "", err
		}
		s, _ := m.get(id)
		return fmt.Sprintf("session %s started\n%s", id, m.collect(ctx, s, time.Second)), nil
	})
	if err != nil {
		return nil, err
	}
	send, err := utils.InferTool("session_send", "Send input to a session's stdin, wait up to wait_ms (max 10000) and return new output.", func(ctx context.Context, in *sessionSendInput) (string, error) {
		s, err := m.get(in.ID)
		if err != nil {
			return "", err
		}
		if err := banned(s.recheck(in.Input)); err != nil {
			return "", err
		}
		if err := m.send(s, in.Input); err != nil {
			return "", err
		}
		s.remember(in.Input)
		return m.collect(ctx, s, time.Duration(in.WaitMS)*time.Millisecond), nil
	})
	if err != nil {
		return nil, err
	}
	read, err := utils.InferTool("session_read", "Return output a session produced since the last read, waiting up to wait_ms (max 10000).", func(ctx context.Context, in *sessionReadInput) (string, error) {
		s, err := m.get(in.ID)
		if err != nil {
			return "", err
		}
		return m.collect(ctx, s, time.Duration(in.WaitMS)*time.Millisecond), nil
	})
	if err != nil {
		return nil, err
	}
	list, err := utils.InferTool("session_list", "List open interactive sessions.", func(ctx context.Context, in *sessionListInput) (string, error) {
		m.mu.Lock()
		defer m.mu.Unlock()
		if len(m.byID) == 0 {
			return "(no open sessions)", nil
		}
		ids := make([]string, 0, len(m.byID))
		for id := range m.byID {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		var b strings.Builder
		for _, id := range ids {
			fmt.Fprintf(&b, "%s: %s\n", id, m.byID[id].command)
		}
		return b.String(), nil
	})
	if err != nil {
		return nil, err
	}
	closeT, err := utils.InferTool("session_close", "Close a session and remove its container.", func(ctx context.Context, in *sessionIDInput) (string, error) {
		s, err := m.get(in.ID)
		if err != nil {
			return "", err
		}
		m.mu.Lock()
		delete(m.byID, s.id)
		m.mu.Unlock()
		m.runner.StopSession(s.name)
		return "session " + s.id + " closed", nil
	})
	if err != nil {
		return nil, err
	}
	return []tool.InvokableTool{start, send, read, list, closeT}, nil
}
