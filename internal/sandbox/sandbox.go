// Package sandbox is Parrier's only execution boundary. Every command the agents
// run goes into a fresh, hardened container. Parrier creates that container
// through the Docker API proxy (internal/dockerproxy), which accepts only the
// shape defined here. There is no host execution path.
package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// LabelSandbox marks every container Parrier creates. The proxy refuses to act
	// on a container without it, so Parrier cannot touch unrelated containers.
	LabelSandbox = "parrier.sandbox"
	// LabelRunID names the run that owns a sandbox container.
	LabelRunID = "parrier.run-id"
	// LabelSession names an interactive session container.
	LabelSession = "parrier.session"
	// WorkspaceMount is where the run workspace appears inside the sandbox.
	WorkspaceMount = "/workspace"
	// TargetsMount is where the operator's target directory appears, read-only.
	TargetsMount = "/targets"
	// DefaultNetwork is the egress-only network sandboxes join. It must match the
	// network the docker proxy allows (see docker-compose.yml).
	DefaultNetwork = "parrier-sandbox-egress"

	// RegistryNamespace is the Docker Hub namespace of the published sandbox
	// image. It is a placeholder: change it here and nowhere else.
	RegistryNamespace = "parrier"
	// ImageRepo is the published sandbox image repository.
	ImageRepo = RegistryNamespace + "/parrier-sandbox"
	// DefaultImage is the sandbox image used when none is configured.
	DefaultImage = ImageRepo + ":0.1.0"

	dockerProbeTimeout = 5 * time.Second
	maxRawBytes        = 2 * 1024 * 1024
)

// Runner is what the tools call to run commands. Production has exactly one
// implementation, *Executor. Tests may substitute a runner of their own.
type Runner interface {
	Exec(ctx context.Context, command string, timeout time.Duration) (Result, error)
	ExecArgv(ctx context.Context, program string, args []string, timeout time.Duration) (Result, error)
	ModeDescription() string
}

// Limits are the resource bounds applied to every sandbox container.
type Limits struct {
	CPUs    float64
	Memory  string
	PIDs    int
	Timeout time.Duration
	Network string
	CapAdd  []string
}

// Config describes one run's sandbox.
type Config struct {
	Image string
	// Workspace is the run workspace as Parrier sees it: <RunsDir>/<run>/workspace.
	Workspace string
	RunID     string
	// RunsDir is the runs root as Parrier sees it (PARRIER_RUNS_DIR, /runs in the
	// container).
	RunsDir string
	// HostRunsDir is the same directory as the Docker daemon sees it on the host
	// (PARRIER_HOST_RUNS_DIR). The daemon resolves bind sources, so Parrier names host
	// paths when it asks for a mount.
	HostRunsDir string
	// HostTargetsDir is the host targets directory (PARRIER_HOST_TARGETS_DIR).
	HostTargetsDir string
	// TargetSub is this run's target inside it, slash-separated ("acme" or
	// "acme/app.apk"). Only that entry is mounted, read-only, at
	// /targets/<TargetSub>, the same path Parrier sees it at. Empty mounts
	// nothing: a sandbox never sees another engagement's files.
	TargetSub string
	Limits    Limits
	// Env is KEY=VALUE pairs passed to every sandbox container (-e). Android
	// runs use it to hand the lab image ADB_SERVER_SOCKET.
	Env []string
}

// Result is a finished command.
type Result struct {
	Output   string
	ExitCode int
	TimedOut bool
	// Timeout is the effective wall-clock limit that applied (set on timeout).
	Timeout time.Duration
}

// SessionRunner is implemented by runners that can hold a long-lived container.
// The container is created and started detached (create+start only; the proxy
// denies exec and attach) and removed with StopSession.
type SessionRunner interface {
	StartSession(ctx context.Context, name, program string, args ...string) error
	StopSession(name string)
	// SessionContainerName maps a session id to the container name it will use.
	SessionContainerName(id string) string
}

// SessionContainerName is parrier-<run>-s<id>, inside the proxy's allowed name shape.
func (e *Executor) SessionContainerName(id string) string {
	return "parrier-" + e.runSlug() + "-s" + id
}

// StartSession runs program detached in a new sandbox container, same image,
// limits, labels, network and binds as Exec, plus a parrier.session label.
func (e *Executor) StartSession(ctx context.Context, name, program string, args ...string) error {
	a := e.dockerArgs(name, program, args...)
	a[2] = "-d" // "run --rm -i" -> "run --rm -d": create+start, no attach
	a = append(a[:3], append([]string{"--label", LabelSession + "=" + name}, a[3:]...)...)
	res, err := e.runProcess(ctx, "docker", a, e.workspace, 30*time.Second)
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("session container did not start: %s", strings.TrimSpace(res.Output))
	}
	return nil
}

// StopSession force-removes a session container (kill is allowed by the proxy
// and --rm deletes it; rm -f covers a container that already exited).
func (e *Executor) StopSession(name string) {
	e.killContainer(name)
}

// Executor runs commands for one run, each in a fresh sandbox container.
type Executor struct {
	image         string
	workspace     string
	hostWorkspace string
	hostTargets   string
	targetSub     string
	runID         string
	limits        Limits
	env           []string
	counter       atomic.Uint64
	// killContainer and runProcess are injectable for tests.
	killContainer func(name string)
	runProcess    func(ctx context.Context, program string, args []string, dir string, timeout time.Duration) (Result, error)
}

// New validates the configuration and prepares the workspace. It refuses to
// start without the host path of the runs directory: the daemon cannot mount a
// workspace it cannot name.
func New(cfg Config) (*Executor, error) {
	if strings.TrimSpace(cfg.Workspace) == "" {
		return nil, fmt.Errorf("sandbox workspace is required")
	}
	if strings.TrimSpace(cfg.RunsDir) == "" {
		return nil, fmt.Errorf("sandbox runs directory is required")
	}
	if strings.TrimSpace(cfg.HostRunsDir) == "" {
		return nil, fmt.Errorf("PARRIER_HOST_RUNS_DIR is not set: the Docker daemon needs the host path of the runs directory; start Parrier with parrier.ps1 or parrier.sh")
	}
	ws, err := filepath.Abs(cfg.Workspace)
	if err != nil {
		return nil, err
	}
	runsDir, err := filepath.Abs(cfg.RunsDir)
	if err != nil {
		return nil, err
	}
	hostWS, err := hostPath(runsDir, cfg.HostRunsDir, ws)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(ws, 0o755); err != nil {
		return nil, err
	}
	limits := cfg.Limits
	if limits.Timeout <= 0 {
		limits.Timeout = 300 * time.Second
	}
	if limits.PIDs <= 0 {
		limits.PIDs = 512
	}
	if limits.CPUs <= 0 {
		limits.CPUs = 2
	}
	if strings.TrimSpace(limits.Memory) == "" {
		limits.Memory = "2g"
	}
	if strings.TrimSpace(limits.Network) == "" {
		limits.Network = DefaultNetwork
	}
	image := cfg.Image
	if image == "" {
		image = DefaultImage
	}
	sub, err := cleanTargetSub(cfg.TargetSub)
	if err != nil {
		return nil, err
	}
	e := &Executor{
		image: image, workspace: ws, hostWorkspace: hostWS, runID: cfg.RunID, limits: limits, env: cfg.Env,
		hostTargets: strings.TrimRight(slashes(strings.TrimSpace(cfg.HostTargetsDir)), "/"), targetSub: sub,
	}
	e.killContainer = killDockerContainer
	e.runProcess = e.run
	return e, nil
}

// hostPath maps ws, a path under runsDir, to the same directory as the daemon
// sees it under hostRunsDir. The shape must be <run>/workspace. The docker proxy
// lets a sandbox mount exactly that, never the whole runs directory.
func hostPath(runsDir, hostRunsDir, ws string) (string, error) {
	rel, err := filepath.Rel(runsDir, ws)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("workspace %s is outside the runs directory %s", ws, runsDir)
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] != "workspace" {
		return "", fmt.Errorf("workspace %s must have the shape <runs>/<run>/workspace", ws)
	}
	return path.Join(slashes(hostRunsDir), parts[0], parts[1]), nil
}

// cleanTargetSub validates a run's target path relative to the targets
// directory: relative, inside it, and not the directory itself.
func cleanTargetSub(sub string) (string, error) {
	sub = strings.Trim(slashes(strings.TrimSpace(sub)), "/")
	if sub == "" {
		return "", nil
	}
	if slices.Contains(strings.Split(sub, "/"), "..") {
		return "", fmt.Errorf("target %q leaves the targets directory", sub)
	}
	return path.Clean(sub), nil
}

// TargetSub maps a local target path, as Parrier sees it, to its path under
// the targets directory. A target outside /targets (or the directory itself)
// maps to "": nothing is mounted for it.
func TargetSub(p string) string {
	rel, ok := strings.CutPrefix(path.Clean(slashes(strings.TrimSpace(p))), TargetsMount+"/")
	if !ok {
		return ""
	}
	return rel
}

// slashes writes a host path with forward slashes, the form the Docker daemon
// and the proxy both accept on every platform.
func slashes(p string) string {
	return strings.ReplaceAll(p, `\`, "/")
}

// ModeDescription is embedded in tool descriptions so the model never has to
// guess where its commands run.
// Image is the container image every command runs in.
func (e *Executor) Image() string { return e.image }

func (e *Executor) ModeDescription() string {
	desc := fmt.Sprintf("hardened docker sandbox image=%s network=%s cpus=%s memory=%s pids=%d cap-add=%s workspace=%s",
		e.image, e.limits.Network, trimFloat(e.limits.CPUs), e.limits.Memory, e.limits.PIDs,
		strings.Join(e.limits.CapAdd, ","), WorkspaceMount)
	if e.mountsTarget() {
		desc += " target=" + TargetsMount + "/" + e.targetSub + " (read-only)"
	}
	return desc
}

// Probe reports whether the Docker daemon, reached through the proxy, answers
// BEFORE the first exec_command burns a model turn discovering it. A stopped
// Docker Desktop, a dead pipe, or a wedged daemon all answer here.
func (e *Executor) Probe(ctx context.Context) error {
	res, err := e.runProcess(ctx, "docker", []string{"version", "--format", "{{.Server.Version}}"}, "", dockerProbeTimeout)
	if err != nil {
		return fmt.Errorf("docker CLI unusable: %w", err)
	}
	if res.ExitCode != 0 {
		first := strings.SplitN(strings.TrimSpace(res.Output), "\n", 2)[0]
		if first == "" {
			first = fmt.Sprintf("exit status %d", res.ExitCode)
		}
		return fmt.Errorf("docker daemon not answering: %s", first)
	}
	return nil
}

// Exec runs a shell command in a fresh sandbox container.
func (e *Executor) Exec(ctx context.Context, command string, timeout time.Duration) (Result, error) {
	if strings.TrimSpace(command) == "" {
		return Result{}, fmt.Errorf("command is required")
	}
	// bash rather than sh: the sandbox image carries bash, and agents keep
	// emitting bashisms (process substitution <(...), [[ ]], here-strings) that
	// dash rejects with "Syntax error: ( unexpected" before the command ever
	// runs.
	return e.runContained(ctx, timeout, "bash", "-c", command)
}

// ExecArgv runs a binary directly (no shell) in a fresh sandbox container. Used
// by the agent-browser sidecar.
func (e *Executor) ExecArgv(ctx context.Context, program string, args []string, timeout time.Duration) (Result, error) {
	if strings.TrimSpace(program) == "" {
		return Result{}, fmt.Errorf("program is required")
	}
	return e.runContained(ctx, timeout, program, args...)
}

// runContained runs one program in a new container. The guard kills that
// container if the call fails, so a timed-out command cannot keep running.
func (e *Executor) runContained(ctx context.Context, timeout time.Duration, program string, args ...string) (Result, error) {
	name := e.containerName()
	guard := &containerGuard{name: name, kill: e.killContainer, armed: true}
	defer guard.Close()
	res, err := e.runProcess(ctx, "docker", e.dockerArgs(name, program, args...), e.workspace, timeout)
	if err == nil {
		guard.Disarm()
	}
	return res, err
}

var containerNameSlug = regexp.MustCompile(`[^a-zA-Z0-9_.-]+`)

func (e *Executor) containerName() string {
	return fmt.Sprintf("parrier-%s-%d", e.runSlug(), e.counter.Add(1))
}

func (e *Executor) runSlug() string {
	// The proxy requires names to start with a letter or digit after "parrier-".
	slug := strings.Trim(containerNameSlug.ReplaceAllString(e.runID, "-"), "-._")
	if slug == "" {
		slug = "run"
	}
	if len(slug) > 32 {
		slug = slug[:32]
	}
	return slug
}

func (e *Executor) mountsTarget() bool { return e.hostTargets != "" && e.targetSub != "" }

func (e *Executor) dockerArgs(name, program string, args ...string) []string {
	out := []string{
		"run", "--rm", "-i", "--name", name,
		"--label", LabelSandbox + "=1",
		"--label", LabelRunID + "=" + e.runID,
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--pids-limit", strconv.Itoa(e.limits.PIDs),
		"--memory", e.limits.Memory,
		"--cpus", trimFloat(e.limits.CPUs),
		"--network", e.limits.Network,
		"--init",
		// Bypass the sandbox image's own ENTRYPOINT (the stock image boots Caido
		// there and that bootstrap can exit non-zero, killing every exec before
		// the real command runs). exec_command wants a raw shell, not the
		// image's proxy bootstrap; the toolbox is on PATH regardless.
		"--entrypoint", "",
		"--tmpfs", "/tmp:rw,nosuid,size=64m",
		"-v", e.hostWorkspace + ":" + WorkspaceMount,
		"-w", WorkspaceMount,
	}
	if e.mountsTarget() {
		out = append(out, "-v", e.hostTargets+"/"+e.targetSub+":"+TargetsMount+"/"+e.targetSub+":ro")
	}
	for _, c := range e.limits.CapAdd {
		if c = strings.TrimSpace(c); c != "" {
			out = append(out, "--cap-add", c)
		}
	}
	for _, kv := range e.env {
		out = append(out, "-e", kv)
	}
	out = append(out, e.image, program)
	return append(out, args...)
}

// run starts one local process (the docker CLI) with a wall-clock timeout and
// bounded output. Only the docker CLI goes through it; the CLI talks to the
// proxy, never to the daemon socket.
func (e *Executor) run(ctx context.Context, program string, args []string, dir string, timeout time.Duration) (Result, error) {
	if timeout <= 0 || timeout > e.limits.Timeout {
		timeout = e.limits.Timeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, program, args...)
	if dir != "" {
		cmd.Dir = dir
	}
	configureProcess(cmd)
	var stdout, stderr limitedBuffer
	stdout.max, stderr.max = maxRawBytes, maxRawBytes
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.WaitDelay = 2 * time.Second

	err := cmd.Run()
	timedOut := errors.Is(runCtx.Err(), context.DeadlineExceeded)
	canceled := errors.Is(runCtx.Err(), context.Canceled)
	if timedOut || canceled {
		killTree(cmd)
	}
	raw := stdout.String()
	if s := stderr.String(); s != "" {
		if raw != "" && !strings.HasSuffix(raw, "\n") {
			raw += "\n"
		}
		raw += s
	}
	res := Result{Output: BoundOutput(e.workspace, raw), TimedOut: timedOut}
	if timedOut {
		res.Timeout = timeout
	}
	if cmd.ProcessState != nil {
		res.ExitCode = cmd.ProcessState.ExitCode()
	}
	switch {
	case timedOut:
		return res, fmt.Errorf("command timed out after %s; process tree killed", timeout)
	case canceled:
		return res, fmt.Errorf("command canceled; process tree killed")
	case err != nil && res.ExitCode < 0:
		return res, fmt.Errorf("command could not start: %w", err)
	}
	return res, nil
}

type containerGuard struct {
	name  string
	kill  func(string)
	armed bool
}

func (g *containerGuard) Disarm() { g.armed = false }

func (g *containerGuard) Close() {
	if g.armed && g.name != "" && g.kill != nil {
		g.kill(g.name)
	}
}

func killDockerContainer(name string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = exec.CommandContext(ctx, "docker", "kill", name).Run()
}

// limitedBuffer captures at most max bytes and reports truncation by dropping
// the rest. Memory is bounded even if a command produces gigabytes.
type limitedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.max <= 0 {
		b.max = maxRawBytes
	}
	remaining := b.max - b.buf.Len()
	if remaining > 0 {
		if len(p) <= remaining {
			_, _ = b.buf.Write(p)
		} else {
			_, _ = b.buf.Write(p[:remaining])
			b.truncated = true
		}
	} else {
		b.truncated = true
	}
	return len(p), nil
}

func (b *limitedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func trimFloat(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }
