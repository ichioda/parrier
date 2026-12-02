// Package android discovers local Android devices/emulators and their
// third-party packages through adb run on the host (never inside the sandbox).
//
// This is discovery only: nothing is pulled off the device, installed, or run.
package android

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"parrier/internal/config"
)

const (
	// DefaultTimeout bounds every adb call so discovery cannot hang.
	DefaultTimeout = 15 * time.Second
	// DefaultMaxPackages caps the package list shown per device.
	DefaultMaxPackages = 300
	// maxOutputBytes caps captured stdout so a wedged adb cannot grow memory.
	maxOutputBytes = 4 << 20
)

var (
	// ErrADBNotFound means no usable adb binary was resolved.
	ErrADBNotFound = errors.New("adb not found on PATH; install Android platform-tools or set ADB=/path/to/adb")
	// ErrNoDevices means adb ran but saw no device or emulator.
	ErrNoDevices = errors.New("no Android devices/emulators detected (is an emulator running? try `adb start-server`)")
)

// Runner executes an external program and returns its stdout; stderr is folded
// into the error. Injected so discovery is testable without a real adb.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// ExecRunner is the production Runner.
func ExecRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	stdout := &cappedBuffer{max: maxOutputBytes}
	stderr := &cappedBuffer{max: 64 << 10}
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Run(); err != nil {
		label := filepath.Base(name) + " " + strings.Join(args, " ")
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return nil, fmt.Errorf("%s: %w: %s", label, err, msg)
		}
		return nil, fmt.Errorf("%s: %w", label, err)
	}
	return stdout.Bytes(), nil
}

// cappedBuffer keeps at most max bytes and discards the rest, so the child
// process never blocks on a full pipe.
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

func (c *cappedBuffer) Bytes() []byte  { return c.buf.Bytes() }
func (c *cappedBuffer) String() string { return c.buf.String() }

// LocateADB resolves the adb binary: $ADB when set, else adb (adb.exe on
// Windows) on PATH.
func LocateADB(getenv func(string) string, lookPath func(string) (string, error)) (string, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	if override := strings.TrimSpace(getenv("ADB")); override != "" {
		path, err := lookPath(override)
		if err != nil {
			return "", fmt.Errorf("ADB=%s is not a usable adb binary: %w", override, err)
		}
		return path, nil
	}
	for _, name := range adbNames() {
		if path, err := lookPath(name); err == nil {
			return path, nil
		}
	}
	return "", ErrADBNotFound
}

func adbNames() []string {
	if runtime.GOOS == "windows" {
		return []string{"adb.exe", "adb"}
	}
	return []string{"adb"}
}

// Device is one adb device: its state, human label, and (when online) the
// third-party package names installed on it.
type Device struct {
	Serial   string   `json:"serial"`
	State    string   `json:"state"`
	Model    string   `json:"model,omitempty"`
	Hint     string   `json:"hint,omitempty"`
	Error    string   `json:"error,omitempty"`
	Packages []string `json:"packages"`
	More     int      `json:"packages_more,omitempty"`
}

// Online reports whether adb considers the device usable.
func (d Device) Online() bool { return d.State == "device" }

// Report is the full discovery result.
type Report struct {
	ADB     string   `json:"adb"`
	Devices []Device `json:"devices"`
	// ConnectErrors lists PARRIER_DEVICE_ADDR endpoints `adb connect` failed on.
	ConnectErrors []string `json:"connect_errors,omitempty"`
}

// knownStates are the adb device states we accept; anything else on a line is
// treated as noise (daemon banners, server-version mismatches) and skipped.
var knownStates = map[string]bool{
	"device": true, "offline": true, "unauthorized": true, "recovery": true,
	"bootloader": true, "sideload": true, "host": true, "unknown": true,
}

// ParseDevices parses `adb devices -l` output. Malformed lines are skipped.
func ParseDevices(out string) []Device {
	devices := []Device{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "List of devices") || strings.HasPrefix(line, "*") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || !knownStates[fields[1]] {
			continue
		}
		d := Device{Serial: fields[0], State: fields[1], Packages: []string{}, Hint: hintFor(fields[1])}
		for _, field := range fields[2:] {
			if model, ok := strings.CutPrefix(field, "model:"); ok {
				d.Model = model
			}
		}
		devices = append(devices, d)
	}
	return devices
}

func hintFor(state string) string {
	switch state {
	case "unauthorized":
		return "unauthorized - accept the RSA prompt on the device"
	case "offline":
		return "offline - the device is not responding; reconnect it or restart the emulator"
	}
	return ""
}

// ParsePackages parses `pm list packages -3` output into sorted, deduped
// package names with the `package:` prefix stripped. Malformed lines are
// skipped.
func ParsePackages(out string) []string {
	seen := map[string]bool{}
	names := []string{}
	for _, line := range strings.Split(out, "\n") {
		name := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "package:"))
		if name == "" || strings.ContainsAny(name, " \t/") || seen[name] {
			continue
		}
		seen[name] = true
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Options configures Discover.
type Options struct {
	ADB         string        // resolved adb path (see LocateADB)
	Device      string        // restrict to one serial; "" lists all
	Runner      Runner        // nil uses ExecRunner
	Timeout     time.Duration // per adb call; <=0 uses DefaultTimeout
	MaxPackages int           // per-device cap; <=0 uses DefaultMaxPackages
	Addrs       []string      // adb TCP endpoints (host:port) to `adb connect` first
}

// AddrsFromEnv parses PARRIER_DEVICE_ADDR for the CLI and TUI.
func AddrsFromEnv(getenv func(string) string) ([]string, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	return config.ParseDeviceAddrs(getenv("PARRIER_DEVICE_ADDR"))
}

// connectAll runs `adb connect` per address. adb often exits 0 while printing
// "failed to connect" / "cannot connect", so output is checked too.
func (a *adb) connectAll(ctx context.Context, addrs []string) []string {
	var failed []string
	for _, addr := range addrs {
		out, err := a.do(ctx, "connect", addr)
		switch {
		case err != nil:
			failed = append(failed, fmt.Sprintf("%s: %v", addr, err))
		case strings.Contains(string(out), "failed to connect") || strings.Contains(string(out), "cannot connect"):
			failed = append(failed, fmt.Sprintf("%s: %s", addr, strings.TrimSpace(string(out))))
		}
	}
	return failed
}

const noDeviceHint = "the container uses the host's adb server (ADB_SERVER_SOCKET, default tcp:host.docker.internal:5037): start an emulator or plug in a device and check `adb devices` on the host; on Linux start the server with `adb -a start-server`. Or set PARRIER_DEVICE_ADDR (e.g. host.docker.internal:5555) after `adb tcpip 5555`"

// Discover lists devices, then for online devices their model and third-party
// packages. Per-device failures are reported on the device, not fatal; only a
// failing `adb devices` (or no devices at all) returns an error.
func Discover(ctx context.Context, opts Options) (*Report, error) {
	if strings.TrimSpace(opts.ADB) == "" {
		return nil, ErrADBNotFound
	}
	if opts.Runner == nil {
		opts.Runner = ExecRunner
	}
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultTimeout
	}
	if opts.MaxPackages <= 0 {
		opts.MaxPackages = DefaultMaxPackages
	}
	a := &adb{path: opts.ADB, run: opts.Runner, timeout: opts.Timeout}

	connectErrs := a.connectAll(ctx, opts.Addrs)
	out, err := a.do(ctx, "devices", "-l")
	if err != nil {
		return nil, err
	}
	devices := ParseDevices(string(out))
	if len(devices) == 0 {
		switch {
		case len(connectErrs) > 0:
			return nil, fmt.Errorf("%w; adb connect failed: %s", ErrNoDevices, strings.Join(connectErrs, "; "))
		case len(opts.Addrs) == 0:
			return nil, fmt.Errorf("%w; %s", ErrNoDevices, noDeviceHint)
		}
		return nil, ErrNoDevices
	}
	if want := strings.TrimSpace(opts.Device); want != "" {
		match := make([]Device, 0, 1)
		for _, d := range devices {
			if d.Serial == want {
				match = append(match, d)
			}
		}
		if len(match) == 0 {
			return nil, fmt.Errorf("device %q not found; available: %s", want, strings.Join(serials(devices), ", "))
		}
		devices = match
	}

	for i := range devices {
		d := &devices[i]
		if !d.Online() {
			continue
		}
		if out, err := a.do(ctx, "-s", d.Serial, "shell", "getprop", "ro.product.model"); err == nil {
			if model := strings.TrimSpace(string(out)); model != "" {
				d.Model = model
			}
		}
		out, err := a.do(ctx, "-s", d.Serial, "shell", "pm", "list", "packages", "-3")
		if err != nil {
			d.Error = err.Error()
			continue
		}
		packages := ParsePackages(string(out))
		if len(packages) > opts.MaxPackages {
			d.More = len(packages) - opts.MaxPackages
			packages = packages[:opts.MaxPackages]
		}
		d.Packages = packages
	}
	return &Report{ADB: opts.ADB, Devices: devices, ConnectErrors: connectErrs}, nil
}

func serials(devices []Device) []string {
	out := make([]string, 0, len(devices))
	for _, d := range devices {
		out = append(out, d.Serial)
	}
	return out
}

// adb is one resolved binary plus its per-call timeout.
type adb struct {
	path    string
	run     Runner
	timeout time.Duration
}

func (a *adb) do(ctx context.Context, args ...string) ([]byte, error) {
	cctx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()
	out, err := a.run(cctx, a.path, args...)
	if err != nil {
		if errors.Is(cctx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("adb %s timed out after %s", strings.Join(args, " "), a.timeout)
		}
		return nil, err
	}
	return out, nil
}
