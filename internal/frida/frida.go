// Package frida drives the host frida installation through a small python
// script (driver.py, embedded here and run with the official `frida` module).
//
// There is no cgo and no frida-go: one subprocess call = one bounded session,
// and the only thing crossing the boundary is a single JSON object. The Go
// side never parses frida console output.
package frida

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultTimeout is the message-collection window when a caller omits one.
	DefaultTimeout = 8 * time.Second
	// MaxTimeout bounds one collection window.
	MaxTimeout = 60 * time.Second
	// ServerVersion is the frida-server release pinned to the host frida module.
	// internal/android only installs this version, and only after its published
	// sha256 matches.
	ServerVersion = "17.10.1"
	// maxReportBytes caps captured driver stdout.
	maxReportBytes = 32 << 20
)

// ErrPythonNotFound means no python interpreter that can run driver.py was
// found on PATH.
var ErrPythonNotFound = errors.New("python not found on PATH; install Python 3 with the frida module (pip install frida) or set PARRIER_PYTHON")

//go:embed driver.py
var driverSource []byte

var (
	driverOnce sync.Once
	driverFile string
	driverErr  error
)

// LocatePython resolves the interpreter that runs driver.py: $PARRIER_PYTHON
// when set, else python on PATH, else the Windows py launcher.
func LocatePython(getenv func(string) string, lookPath func(string) (string, error)) (string, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	if override := strings.TrimSpace(getenv("PARRIER_PYTHON")); override != "" {
		path, err := lookPath(override)
		if err != nil {
			return "", fmt.Errorf("PARRIER_PYTHON=%s is not a usable interpreter: %w", override, err)
		}
		return path, nil
	}
	for _, name := range pythonNames() {
		if path, err := lookPath(name); err == nil {
			return path, nil
		}
	}
	return "", ErrPythonNotFound
}

func pythonNames() []string {
	if runtime.GOOS == "windows" {
		return []string{"python.exe", "python", "py.exe", "py"}
	}
	return []string{"python3", "python"}
}

// driverPath writes the embedded driver next to the process temp files once.
// The file lives for the process lifetime; it is a few kilobytes.
func driverPath() (string, error) {
	driverOnce.Do(func() {
		dir, err := os.MkdirTemp("", "parrier-frida")
		if err != nil {
			driverErr = fmt.Errorf("create frida driver directory: %w", err)
			return
		}
		path := filepath.Join(dir, "driver.py")
		if err := os.WriteFile(path, driverSource, 0o600); err != nil {
			driverErr = fmt.Errorf("write frida driver: %w", err)
			return
		}
		driverFile = path
	})
	return driverFile, driverErr
}

// Result is one driver invocation's decoded JSON.
type Result struct {
	OK         bool              `json:"ok"`
	Error      string            `json:"error,omitempty"`
	ErrorClass string            `json:"error_class,omitempty"`
	Hint       string            `json:"hint,omitempty"`
	Messages   []json.RawMessage `json:"messages,omitempty"`
	Items      json.RawMessage   `json:"items,omitempty"`
	Count      int               `json:"count,omitempty"`
	Version    string            `json:"version,omitempty"`
	Host       string            `json:"host,omitempty"`
	Processes  int               `json:"processes,omitempty"`
	Truncated  bool              `json:"truncated,omitempty"`
	// Populated only for spawn/attach sessions (see driver.py step 1/2).
	Session      *Session        `json:"session,omitempty"`
	Timing       *Timing         `json:"timing,omitempty"`
	Prelude      *PreludeSummary `json:"prelude,omitempty"`
	MessageCount int             `json:"message_count,omitempty"`
	ErrorCount   int             `json:"error_count,omitempty"`
}

// PreludeSummary folds canned prelude messages (install.*, skip.*, miss.*,
// hook.*, the bypass.* fires and the bypass detector list) out of
// Result.Messages so they do not bloat the payload or mask a silent custom
// hook.
type PreludeSummary struct {
	Installed          []string               `json:"installed,omitempty"`
	Skipped            []string               `json:"skipped,omitempty"`
	Fired              map[string]PreludeFire `json:"fired,omitempty"`
	DetectorCandidates []string               `json:"detector_candidates,omitempty"`
}

// PreludeFire is one bypass tag: how often it fired and its first payload.
type PreludeFire struct {
	Count int             `json:"count"`
	First json.RawMessage `json:"first,omitempty"`
}

// Session describes how the spawn/attach session was established and why it
// ended. DetachedReason is one of frida's reasons ('process-terminated',
// 'connection-terminated', 'application-requested', 'server-terminated') or
// empty when the session was still attached at window end.
type Session struct {
	Spawned        bool   `json:"spawned"`
	Pid            int    `json:"pid"`
	Resumed        bool   `json:"resumed"`
	DetachedReason string `json:"detached_reason"`
}

// Timing is the monotonic-clock view of the collection window, in seconds.
type Timing struct {
	WindowS    float64 `json:"window_s"`
	ElapsedS   float64 `json:"elapsed_s"`
	FirstMsgS  float64 `json:"first_msg_s"`
	LastMsgS   float64 `json:"last_msg_s"`
	EndedEarly bool    `json:"ended_early"`
}

// Message is one flattened script message. Payload is the send() payload;
// error messages carry description/stack instead.
type Message struct {
	Type          string          `json:"type"`
	Payload       json.RawMessage `json:"payload,omitempty"`
	Description   string          `json:"description,omitempty"`
	Stack         string          `json:"stack,omitempty"`
	FileName      string          `json:"fileName,omitempty"`
	LineNumber    int             `json:"lineNumber,omitempty"`
	ColumnNumber  int             `json:"columnNumber,omitempty"`
	DataBase64    string          `json:"data_base64,omitempty"`
	DataTruncated bool            `json:"data_truncated,omitempty"`
}

// App is one installed application from the driver's --list-apps.
type App struct {
	Identifier string `json:"identifier"`
	Name       string `json:"name"`
	Pid        int    `json:"pid"`
	Running    bool   `json:"running"`
}

// Process is one running process from the driver's --list-procs.
type Process struct {
	Pid  int    `json:"pid"`
	Name string `json:"name"`
}

// RunSpawn spawns pkg, loads js before the main thread resumes, collects
// messages for the window, then detaches. A driver-level failure (no device,
// script error, spawn failure) is returned in Result.Error, not as an error.
func RunSpawn(ctx context.Context, pkg, js string, window time.Duration) (*Result, error) {
	pkg = strings.TrimSpace(pkg)
	if pkg == "" {
		return nil, fmt.Errorf("package is required")
	}
	return runScript(ctx, []string{"--spawn", pkg}, js, window)
}

// RunAttach attaches to a running package id or numeric pid and behaves like
// RunSpawn from there.
func RunAttach(ctx context.Context, target, js string, window time.Duration) (*Result, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return nil, fmt.Errorf("attach target is required")
	}
	return runScript(ctx, []string{"--attach", target}, js, window)
}

func runScript(ctx context.Context, mode []string, js string, window time.Duration) (*Result, error) {
	if strings.TrimSpace(js) == "" {
		return nil, fmt.Errorf("script is required")
	}
	jsPath, cleanup, err := writeScript(js)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	args := append(append([]string{}, mode...), "--script", jsPath)
	return run(ctx, args, clampWindow(window))
}

func writeScript(js string) (string, func(), error) {
	file, err := os.CreateTemp("", "parrier-frida-*.js")
	if err != nil {
		return "", nil, fmt.Errorf("create frida script file: %w", err)
	}
	path := file.Name()
	cleanup := func() { _ = os.Remove(path) }
	if _, err := file.WriteString(js); err != nil {
		file.Close()
		cleanup()
		return "", nil, fmt.Errorf("write frida script file: %w", err)
	}
	if err := file.Close(); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("write frida script file: %w", err)
	}
	return path, cleanup, nil
}

// ListApps lists installed applications on the USB device.
func ListApps(ctx context.Context) ([]App, error) {
	res, err := run(ctx, []string{"--list-apps"}, 0)
	if err != nil {
		return nil, err
	}
	if !res.OK {
		return nil, errors.New(res.Error)
	}
	var apps []App
	if len(res.Items) > 0 {
		if err := json.Unmarshal(res.Items, &apps); err != nil {
			return nil, fmt.Errorf("frida driver returned malformed app list: %w", err)
		}
	}
	return apps, nil
}

// ListProcesses lists running processes on the USB device.
func ListProcesses(ctx context.Context) ([]Process, error) {
	res, err := run(ctx, []string{"--list-procs"}, 0)
	if err != nil {
		return nil, err
	}
	if !res.OK {
		return nil, errors.New(res.Error)
	}
	var procs []Process
	if len(res.Items) > 0 {
		if err := json.Unmarshal(res.Items, &procs); err != nil {
			return nil, fmt.Errorf("frida driver returned malformed process list: %w", err)
		}
	}
	return procs, nil
}

// CheckServer probes that frida-server on the USB device answers RPC. It is
// how EnsureFridaServer waits for a freshly launched server.
func CheckServer(ctx context.Context) error {
	res, err := run(ctx, []string{"--check-server", "--connect-timeout", "3"}, 0)
	if err != nil {
		return err
	}
	if !res.OK {
		return errors.New(res.Error)
	}
	return nil
}

// HostVersion reports the installed frida python module version.
func HostVersion(ctx context.Context) (string, error) {
	res, err := run(ctx, []string{"--version"}, 0)
	if err != nil {
		return "", err
	}
	if !res.OK {
		return "", errors.New(res.Error)
	}
	return res.Version, nil
}

// DecodeMessages flattens the driver's message envelopes.
func (r *Result) DecodeMessages() []Message {
	if r == nil {
		return nil
	}
	out := make([]Message, 0, len(r.Messages))
	for _, raw := range r.Messages {
		var envelope struct {
			Message       json.RawMessage `json:"message"`
			DataBase64    string          `json:"data_base64"`
			DataTruncated bool            `json:"data_truncated"`
		}
		if err := json.Unmarshal(raw, &envelope); err != nil {
			continue
		}
		var msg Message
		if err := json.Unmarshal(envelope.Message, &msg); err != nil {
			continue
		}
		msg.DataBase64 = envelope.DataBase64
		msg.DataTruncated = envelope.DataTruncated
		out = append(out, msg)
	}
	return out
}

func clampWindow(window time.Duration) time.Duration {
	if window <= 0 {
		return DefaultTimeout
	}
	if window > MaxTimeout {
		return MaxTimeout
	}
	return window
}

// run execs driver.py. device connect gets its own budget on top of the
// collection window so a stopped frida-server fails in seconds, not minutes.
func run(ctx context.Context, args []string, window time.Duration) (*Result, error) {
	python, err := LocatePython(nil, nil)
	if err != nil {
		return nil, err
	}
	driver, err := driverPath()
	if err != nil {
		return nil, err
	}
	budget := window + 15*time.Second
	callCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	cmdArgs := append([]string{driver}, args...)
	cmdArgs = append(cmdArgs, "--timeout", strconv.FormatFloat(window.Seconds(), 'f', -1, 64))
	// Follow the operator's device pick (the same variable adb-side code reads):
	// get_usb_device() otherwise takes whichever device frida lists first.
	if serial := strings.TrimSpace(os.Getenv("PARRIER_ANDROID_DEVICE")); serial != "" {
		cmdArgs = append(cmdArgs, "--device", serial)
	}
	cmd := exec.CommandContext(callCtx, python, cmdArgs...)
	stdout := &cappedBuffer{max: maxReportBytes}
	stderr := &cappedBuffer{max: 32 << 10}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.WaitDelay = 5 * time.Second
	runErr := cmd.Run()
	if runErr != nil && callCtx.Err() == context.DeadlineExceeded && ctx.Err() == nil && len(bytes.TrimSpace(stdout.Bytes())) == 0 {
		return nil, fmt.Errorf("frida driver timed out after %s (app may be hung or blocked by anti-debug/ptrace; retry spawn=true or run adb shell am force-stop)", budget.Round(time.Second))
	}
	return decode(stdout.Bytes(), stderr.Bytes(), runErr)
}

func decode(out, errOut []byte, runErr error) (*Result, error) {
	trimmed := bytes.TrimSpace(out)
	if len(trimmed) > 0 {
		var res Result
		if err := json.Unmarshal(trimmed, &res); err == nil {
			if !res.OK && strings.TrimSpace(res.Error) == "" {
				res.Error = driverFailure(runErr, errOut)
			}
			return &res, nil
		}
	}
	detail := driverFailure(runErr, errOut)
	if detail == "" {
		detail = "frida driver printed no parsable JSON"
	}
	return nil, fmt.Errorf("frida driver failed: %s", detail)
}

func driverFailure(runErr error, stderr []byte) string {
	msg := firstLine(string(stderr))
	if msg == "" {
		if runErr != nil {
			return runErr.Error()
		}
		return ""
	}
	if runErr != nil {
		return msg + " (" + runErr.Error() + ")"
	}
	return msg
}

func firstLine(text string) string {
	text = strings.TrimSpace(text)
	if idx := strings.IndexAny(text, "\r\n"); idx >= 0 {
		text = text[:idx]
	}
	if len(text) > 400 {
		text = text[:400]
	}
	return strings.TrimSpace(text)
}

// cappedBuffer keeps at most max bytes and discards the rest, so a chatty
// driver cannot grow this process without bound.
type cappedBuffer struct {
	buf bytes.Buffer
	max int
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if room := c.max - c.buf.Len(); room > 0 {
		if len(p) > room {
			c.buf.Write(p[:room])
		} else {
			c.buf.Write(p)
		}
	}
	return len(p), nil
}

func (c *cappedBuffer) Bytes() []byte { return c.buf.Bytes() }
