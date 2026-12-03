package tui

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"parrier/internal/config"
)

// Phase 2a: target resolution, child spawn, the stdin control bridge, and the
// events tailer. No rendering happens here; phase 2b renders Snapshot values
// and Supervisor state.

// Mode is the toolset the engine will wire for a resolved target.
type Mode string

const (
	ModeWeb            Mode = "web"
	ModeAndroidDynamic Mode = "android-dynamic"
	ModeStatic         Mode = "static"
	ModeUnknown        Mode = "unknown" // explicit /target the heuristics could not classify
)

// ErrSourceTarget refuses git remotes and local directories; it mirrors the
// engine's own refusal (agent.ErrSourceTarget), which this package cannot import.
var ErrSourceTarget = errors.New("source-code targets are not supported in this edition; give a URL, host, IP or app file")

// TargetResult is one conservative resolution attempt. Found=false means the
// operator must be asked: nothing is ever guessed silently. Err is set when the
// input was recognised and refused (ErrSourceTarget).
type TargetResult struct {
	Target string
	Mode   Mode
	Found  bool
	Err    error
}

// nonHostExts are file extensions that parse like a TLD but are files. Without
// this guard "app.apk" would resolve as the host "app.apk".
var nonHostExts = map[string]bool{
	"apk": true, "ipa": true, "zip": true, "xapk": true, "aar": true, "jar": true,
	"md": true, "txt": true, "json": true, "ndjson": true, "yaml": true, "yml": true,
	"csv": true, "log": true, "har": true, "pcap": true, "pcapng": true,
	"png": true, "jpg": true, "jpeg": true, "gif": true, "webp": true, "svg": true,
	"pdf": true, "doc": true, "docx": true, "xls": true, "xlsx": true, "ppt": true, "pptx": true,
	"go": true, "py": true, "js": true, "ts": true, "jsx": true, "tsx": true, "rb": true,
	"java": true, "kt": true, "c": true, "h": true, "cpp": true, "rs": true, "php": true,
	"html": true, "htm": true, "css": true, "xml": true, "sql": true, "db": true,
	"bin": true, "exe": true, "dll": true, "so": true, "dylib": true, "sh": true,
	"bat": true, "ps1": true, "ini": true, "toml": true, "cfg": true, "conf": true,
	"tar": true, "gz": true, "tgz": true, "7z": true, "rar": true, "iso": true, "img": true,
}

// ResolveTarget picks the engagement target from the directive plus dropped
// file chips. Priority is explicit-first and conservative: android://, http(s)
// URL, host[:port], existing .apk/.ipa/.zip, existing any file. Git remotes and
// existing directories are refused (Err). Filesystem existence is the only
// probe; no network calls.
func ResolveTarget(directive string, paths []string) TargetResult {
	textPaths, cleaned := extractPaths(directive)

	candidates := make([]string, 0, len(paths)+len(textPaths))
	for _, p := range paths {
		if p = strings.TrimSpace(p); p != "" {
			candidates = append(candidates, p)
		}
	}
	candidates = append(candidates, textPaths...)

	// Tokens from the cleaned directive (paths already hoisted out).
	tokens := make([]string, 0, len(candidates))
	for _, t := range strings.Fields(cleaned) {
		if t = trimToken(t); t != "" && !strings.HasPrefix(t, "-") && !strings.HasPrefix(t, "/") {
			tokens = append(tokens, t)
		}
	}

	// 1. explicit android://package
	for _, t := range append(append([]string(nil), candidates...), tokens...) {
		lower := strings.ToLower(t)
		if i := strings.Index(lower, "android://"); i >= 0 {
			if pkg := validAndroidPkg(t[i+len("android://"):]); pkg != "" {
				return TargetResult{Target: "android://" + pkg, Mode: ModeAndroidDynamic, Found: true}
			}
		}
	}

	// 2. http(s) URLs; a .git remote is a source-code target, which is refused
	for _, t := range tokens {
		lower := strings.ToLower(t)
		if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
			continue
		}
		if strings.HasSuffix(lower, ".git") {
			return TargetResult{Target: t, Err: ErrSourceTarget}
		}
		return TargetResult{Target: t, Mode: ModeWeb, Found: true}
	}

	// 3. other git remotes: git@host:org/repo(.git)
	for _, t := range tokens {
		if strings.HasPrefix(t, "git@") && strings.Contains(t, ":") {
			return TargetResult{Target: t, Err: ErrSourceTarget}
		}
	}

	// 4. bare host[:port]
	for _, t := range tokens {
		if looksLikeHostPort(t) && !pathExists(t) {
			return TargetResult{Target: t, Mode: ModeWeb, Found: true}
		}
	}

	// 5. existing local directory (chips and detected paths are authoritative,
	// relative tokens only when they actually stat): a source-code target,
	// which is refused.
	for _, c := range candidates {
		if fi, err := os.Stat(c); err == nil && fi.IsDir() {
			return TargetResult{Target: c, Err: ErrSourceTarget}
		}
	}
	for _, t := range tokens {
		if fi, err := os.Stat(t); err == nil && fi.IsDir() && strings.ContainsAny(t, `/\`) {
			return TargetResult{Target: t, Err: ErrSourceTarget}
		}
	}

	// 6. existing .apk/.ipa/.zip file
	isArchive := func(p string) bool {
		switch strings.ToLower(filepath.Ext(p)) {
		case ".apk", ".ipa", ".zip", ".xapk":
			return true
		}
		return false
	}
	for _, c := range candidates {
		if fi, err := os.Stat(c); err == nil && fi.Mode().IsRegular() && isArchive(c) {
			return TargetResult{Target: c, Mode: ModeStatic, Found: true}
		}
	}

	// 7. existing any file
	for _, c := range candidates {
		if fi, err := os.Stat(c); err == nil && fi.Mode().IsRegular() {
			return TargetResult{Target: c, Mode: ModeStatic, Found: true}
		}
	}
	for _, t := range tokens {
		if fi, err := os.Stat(t); err == nil && fi.Mode().IsRegular() {
			return TargetResult{Target: t, Mode: ModeStatic, Found: true}
		}
	}

	return TargetResult{Found: false}
}

// trimToken drops quoting and the punctuation a sentence glues onto a token.
func trimToken(t string) string {
	return strings.Trim(strings.TrimSpace(t), `"'()[]<>,`+".,;:!?")
}

// validAndroidPkg accepts com.example.app style package ids only.
func validAndroidPkg(s string) string {
	s = trimToken(s)
	if s == "" || strings.Count(s, ".") < 1 {
		return ""
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_':
		default:
			return ""
		}
	}
	if strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") || strings.Contains(s, "..") {
		return ""
	}
	return s
}

// looksLikeHostPort reports whether tok is a bare host or IP with an optional
// port: no scheme, no path, no spaces, at least one dot (or a literal IP).
func looksLikeHostPort(tok string) bool {
	tok = strings.Trim(tok, `"'\`)
	if tok == "" || strings.ContainsAny(tok, `/\@ `) {
		return false
	}
	host := tok
	if i := strings.LastIndexByte(tok, ':'); i >= 0 {
		host = tok[:i]
		port := tok[i+1:]
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strings.Contains(host, ":") {
			return false
		}
	}
	if ip := net.ParseIP(host); ip != nil {
		return true
	}
	if !strings.Contains(host, ".") {
		return false
	}
	labels := strings.Split(host, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 || !isLetter(l[0]) && !(l[0] >= '0' && l[0] <= '9') {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !isLetter(c) && !(c >= '0' && c <= '9') && c != '-' {
				return false
			}
		}
	}
	tld := labels[len(labels)-1]
	if len(tld) < 2 || len(tld) > 24 || nonHostExts[strings.ToLower(tld)] {
		return false
	}
	for i := 0; i < len(tld); i++ {
		if !isLetter(tld[i]) {
			return false
		}
	}
	return true
}

// pathExists is used so a real local directory named like a host ("build.local")
// is not mistaken for a network target.
func pathExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// Prices is the per-million-token price shape the provider store already
// persists; the supervisor only forwards it as PARRIER_PRICE_* env.
type Prices = providerPrices

// RunConfig is everything the supervisor needs to spawn one engine run.
type RunConfig struct {
	Target        string
	Instruction   string
	RunName       string
	Model         string
	APIKey        string
	BaseURL       string
	Protocol      string
	RoleModels    config.RoleModels
	ProxyPoolPath string
	Posture       string
	Privacy       bool           // true: PARRIER_PRIVACY=mask
	Engine        engineSettings // /settings: scope, concurrency, sandbox image
	Prices        *Prices
	Budget        float64
	MaxTurns      int
	ScanMode      string // quick | standard | deep; empty means deep
	BinPath       string // overrides os.Executable(); tests point it at a fake child
	RunsDir       string
	AndroidDevice string   // emulator serial the device picker selected
	Attachments   []string // operator files staged into the run workspace (--attach)
	PriorRun      string   // extension: previous run dir staged into the NEW run (--prior)
	// Auto runs the child headless for this engagement: no decision channel,
	// no approval prompts, approval policy auto. The TUI still monitors and can
	// pause/seize/steer/stop/extend through the control pipe.
	Auto bool
	// CoverageProfile is the per-engagement class-coverage gate: light (no
	// gate), web-default, api-default, android. Empty means light.
	CoverageProfile string
	// StopWhenDone ends the run when the agent accomplishes Instruction. Only
	// meaningful with a non-empty Instruction.
	StopWhenDone bool
}

// ExitResult is delivered once when the child exits.
type ExitResult struct {
	Code int
	Err  string
}

var errNotReading = errors.New("engine is not reading controls")

// ErrChildNotRunning is returned by every control verb once the child is gone.
// The TUI turns it into the honest "child exited (code N)" notice, never a panic.
var ErrChildNotRunning = errors.New("child process is not running")

const (
	childLogName    = "tui-child.log"
	eventsFileName  = "events.ndjson"
	defaultTailPoll = 250 * time.Millisecond
	scanModeDeep    = "deep"
)

// controlVerb is one line on the child's stdin. Field names and the verb
// spelling match internal/agent/interactive.go's controlLine exactly (the v3
// superset of internal/events/controller.go's pause/resume/seize/instruction):
// id/decision/scope answer a decision_requested interrupt, turns/budget_usd
// back an extend verb (not yet sent from here), and interrupt asks a lead
// steer to preempt the current turn instead of waiting for it to end.
type controlVerb struct {
	Type      string  `json:"type"`
	Text      string  `json:"text,omitempty"`
	Reason    string  `json:"reason,omitempty"`
	Agent     string  `json:"agent,omitempty"`
	ID        string  `json:"id,omitempty"`
	Decision  string  `json:"decision,omitempty"`
	Scope     string  `json:"scope,omitempty"`
	Turns     int     `json:"turns,omitempty"`
	BudgetUSD float64 `json:"budget_usd,omitempty"`
	Interrupt bool    `json:"interrupt,omitempty"`
}

// Supervisor owns one detached engine child: spawn, stdin control bridge, exit
// result. Event tailing stays separate (TailEvents + EventState).
type Supervisor struct {
	cfg     RunConfig
	runName string

	mu    sync.Mutex
	cmd   *exec.Cmd
	stdin *os.File
	// broken: a write hit its deadline, so a partial line may sit in the pipe;
	// every later control write is refused rather than appended to it.
	broken  bool
	logFile *os.File
	runDir  string
	logPath string
	started bool
	exited  bool
	done    chan ExitResult
}

// NewSupervisor prepares a supervisor. Nothing is spawned until Start, so the
// welcome screen can resolve and show the target first.
func NewSupervisor(cfg RunConfig) *Supervisor {
	if strings.TrimSpace(cfg.RunsDir) == "" {
		cfg.RunsDir = runsRootDefault()
	}
	cfg.RunName = sanitizeRunName(cfg.RunName)
	return &Supervisor{cfg: cfg, runName: cfg.RunName, done: make(chan ExitResult, 1)}
}

// executableDir is the directory holding the running binary, "" when unknown.
func executableDir() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	return filepath.Dir(exe)
}

// envHas reports whether env already carries key. Environment names are
// case-insensitive on Windows, and a duplicate key would silently override the
// operator's value in the child.
func envHas(env []string, key string) bool {
	for _, kv := range env {
		if k, _, _ := strings.Cut(kv, "="); strings.EqualFold(k, key) {
			return true
		}
	}
	return false
}

// RunName is the sanitized single-path-segment name the run uses.
func (s *Supervisor) RunName() string { return s.runName }

// RunDir is <RunsDir>/<RunName>; valid before Start so the tailer can follow a
// directory the child has not created yet.
func (s *Supervisor) RunDir() string {
	return filepath.Join(s.cfg.RunsDir, s.runName)
}

// ChildLogPath is the detach-safe stdout+stderr sink.
func (s *Supervisor) ChildLogPath() string { return filepath.Join(s.RunDir(), childLogName) }

// Start spawns the child detached from the TUI's console: its own process
// group, stdout+stderr into <run>/tui-child.log, and a piped stdin we keep for
// control verbs so the run survives the TUI exiting.
func (s *Supervisor) Start() error {
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return errors.New("run already started")
	}
	if strings.TrimSpace(s.cfg.Target) == "" {
		s.mu.Unlock()
		return errors.New("no target resolved · run not started")
	}
	bin := strings.TrimSpace(s.cfg.BinPath)
	if bin == "" {
		exe, err := os.Executable()
		if err != nil {
			s.mu.Unlock()
			return fmt.Errorf("locate own binary: %w", err)
		}
		bin = exe
	}
	runDir := s.RunDir()
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		s.mu.Unlock()
		return fmt.Errorf("create run directory: %w", err)
	}
	logPath := filepath.Join(runDir, childLogName)
	logFile, err := os.Create(logPath)
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf("create child log: %w", err)
	}

	pr, pw, err := os.Pipe()
	if err != nil {
		logFile.Close()
		s.mu.Unlock()
		return fmt.Errorf("control pipe: %w", err)
	}

	cmd := exec.Command(bin, s.args()...)
	cmd.Stdin = pr
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.Env = s.env()
	newProcessGroup(cmd)

	startErr := cmd.Start()
	pr.Close() // the child owns the read end now
	if startErr != nil {
		pw.Close()
		logFile.Close()
		s.mu.Unlock()
		_ = os.Remove(logPath)
		return fmt.Errorf("spawn %s: %w", filepath.Base(bin), startErr)
	}

	s.cmd = cmd
	s.stdin = pw
	s.logFile = logFile
	s.runDir = runDir
	s.logPath = logPath
	s.started = true
	s.mu.Unlock()

	go s.wait(cmd)
	return nil
}

// wait reaps the child and publishes the single ExitResult.
func (s *Supervisor) wait(cmd *exec.Cmd) {
	err := cmd.Wait()

	res := ExitResult{}
	if cmd.ProcessState != nil {
		res.Code = cmd.ProcessState.ExitCode()
	}
	var exitErr *exec.ExitError
	if err != nil && !errors.As(err, &exitErr) {
		res.Err = err.Error()
		if res.Code == 0 {
			res.Code = -1
		}
	}

	s.mu.Lock()
	s.exited = true
	if s.stdin != nil {
		_ = s.stdin.Close()
		s.stdin = nil
	}
	if s.logFile != nil {
		_ = s.logFile.Close()
		s.logFile = nil
	}
	s.mu.Unlock()

	s.done <- res
	close(s.done)
}

// Wait delivers the exit result once, then the channel stays closed.
func (s *Supervisor) Wait() <-chan ExitResult { return s.done }

// SendInstruction queues an operator instruction; the engine drains it at the
// next model call.
func (s *Supervisor) SendInstruction(text string) error {
	return s.SendInstructionFor("", text)
}

// SendInstructionFor sends an instruction to ONE agent (empty agent = global).
func (s *Supervisor) SendInstructionFor(agent, text string) error {
	return s.writeVerb(controlVerb{Type: "instruction", Text: text, Agent: agent})
}

// PauseAgent pauses ONE agent's calls without stopping the run.
func (s *Supervisor) PauseAgent(agent string) error {
	return s.writeVerb(controlVerb{Type: "pause", Agent: agent})
}

// Pause holds the engine at its next gate.
func (s *Supervisor) Pause() error { return s.writeVerb(controlVerb{Type: "pause"}) }

// Resume releases a paused engine.
func (s *Supervisor) Resume() error { return s.writeVerb(controlVerb{Type: "resume"}) }

// Seize asks the engine to stop gracefully at its next gate.
func (s *Supervisor) Seize() error { return s.SeizeWithReason("") }

// SeizeWithReason is Seize with an operator-supplied reason recorded in the
// run_finished event.
func (s *Supervisor) SeizeWithReason(reason string) error {
	return s.writeVerb(controlVerb{Type: "seize", Reason: reason})
}

// SendDecision answers one pending decision_requested interrupt: id is the
// request id the engine emitted, decision is "approve"/"deny" for an approval
// or the chosen option/text for a request_decision, and scope is "once" or
// "session" (an approval-only distinction; request_decision ignores it).
func (s *Supervisor) SendDecision(id, decision, scope, reason string) error {
	return s.writeVerb(controlVerb{Type: "decision", ID: id, Decision: decision, Scope: scope, Reason: reason})
}

// SendSteer sends an instruction to one agent ("" = the lead/broadcast),
// optionally preempting its current turn at the next safe point instead of
// waiting for the turn to end.
func (s *Supervisor) SendSteer(agent, text string, interrupt bool) error {
	return s.writeVerb(controlVerb{Type: "steer", Agent: agent, Text: text, Interrupt: interrupt})
}

// SendStopAgent asks the engine to cancel ONE worker's in-flight invocation
// (internal/agent's WorkerRegistry.StopAgent): the worker's next tool call can
// still run, just not the one in flight now. It never touches the lead or any
// other worker — that is ctrl+s/seize's job.
func (s *Supervisor) SendStopAgent(agent string) error {
	return s.writeVerb(controlVerb{Type: "stop_agent", Agent: agent})
}

// SendExtend raises one worker's live turn ceiling and/or per-agent spend cap
// (internal/agent's WorkerRegistry.Extend). Runtime-only: a restart loses it.
func (s *Supervisor) SendExtend(agent string, turns int, budgetUSD float64) error {
	return s.writeVerb(controlVerb{Type: "extend", Agent: agent, Turns: turns, BudgetUSD: budgetUSD})
}

// writeVerb serializes one control line. A write after the child exited is a
// typed error, never a panic on a nil pipe.
func (s *Supervisor) writeVerb(v controlVerb) error {
	line, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("encode %s: %w", v.Type, err)
	}
	line = append(line, '\n')

	s.mu.Lock()
	stdin := s.stdin
	ok := s.started && !s.exited && stdin != nil
	broken := s.broken
	s.mu.Unlock()
	if !ok {
		return ErrChildNotRunning
	}
	if broken {
		return errNotReading
	}
	// A child that stops reading would block this write forever; bound it.
	// ponytail: SetWriteDeadline is unsupported on Windows anonymous pipes
	// (ErrNoDeadline, ignored here), so this guard is Unix-only.
	_ = stdin.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := stdin.Write(line); err != nil {
		if errors.Is(err, os.ErrClosed) {
			return ErrChildNotRunning
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			s.mu.Lock()
			s.broken = true
			s.mu.Unlock()
			return errNotReading
		}
		return fmt.Errorf("control write %s: %w", v.Type, err)
	}
	return nil
}

// args builds the child argv. Flags match cmd/parrier/main.go; unknown flags
// would make the engine exit before the first event, so this list is exact.
func (s *Supervisor) args() []string {
	args := []string{"-n", "-t", s.cfg.Target}
	mode := s.cfg.ScanMode
	if mode == "" {
		mode = scanModeDeep
	}
	args = append(args, "--scan-mode", mode, "--run-name", s.runName)
	// Always pass the cap, 0 included: an unbudgeted run must say so explicitly
	// rather than inherit whatever the engine defaults to.
	args = append(args, "--max-budget", strconv.FormatFloat(s.cfg.Budget, 'f', -1, 64))
	if s.cfg.MaxTurns > 0 {
		args = append(args, "--max-turns", strconv.Itoa(s.cfg.MaxTurns))
	}
	if strings.TrimSpace(s.cfg.RunsDir) != "" {
		args = append(args, "--output", s.cfg.RunsDir)
	}
	for _, a := range s.cfg.Attachments {
		if p := strings.TrimSpace(a); p != "" {
			args = append(args, "--attach", p)
		}
	}
	if dir := strings.TrimSpace(s.cfg.PriorRun); dir != "" {
		args = append(args, "--prior", dir)
	}
	return args
}

// setEnvValue replaces any inherited value for key, so a host PARRIER_* does
// not win over the per-run choice (exec passes duplicates, and lookup order is
// platform-dependent).
func setEnvValue(env []string, key, val string) []string {
	prefix := key + "="
	out := env[:0]
	for _, entry := range env {
		if !strings.HasPrefix(entry, prefix) {
			out = append(out, entry)
		}
	}
	return append(out, prefix+val)
}

// env is the selected provider profile, forwarded exactly as documented. The
// key never reaches argv or any log line.
func (s *Supervisor) env() []string {
	env := os.Environ()
	add := func(key, val string) {
		if strings.TrimSpace(val) != "" {
			env = append(env, key+"="+val)
		}
	}
	add("PARRIER_MODEL", s.cfg.Model)
	// The TUI is the interactive operator surface by default. Per-engagement
	// full auto disables the decision channel and forces the auto approval
	// policy, overriding any stray host env rather than inheriting it.
	if s.cfg.Auto {
		env = setEnvValue(env, "PARRIER_INTERACTIVE", "0")
		env = setEnvValue(env, "PARRIER_APPROVAL_POLICY", `{"mode":"auto"}`)
	} else {
		env = setEnvValue(env, "PARRIER_INTERACTIVE", "1")
	}
	coverage := strings.TrimSpace(s.cfg.CoverageProfile)
	if coverage == "" {
		coverage = "light"
	}
	env = setEnvValue(env, "PARRIER_COVERAGE_PROFILE", coverage)
	// stop when done: the instruction is the goal. Set only when on and a task
	// exists (the TUI already folds that into the flag).
	if s.cfg.StopWhenDone && strings.TrimSpace(s.cfg.Instruction) != "" {
		env = setEnvValue(env, "PARRIER_STOP_WHEN_DONE", "1")
	}
	add("PARRIER_INSTRUCTION", strings.TrimSpace(s.cfg.Instruction))
	add("PARRIER_API_KEY", s.cfg.APIKey)
	add("LLM_API_BASE", s.cfg.BaseURL)
	add("PARRIER_PROTOCOL", s.cfg.Protocol)
	add("PARRIER_PROXY_POOL", s.cfg.ProxyPoolPath)
	add("PARRIER_OPSEC_POSTURE", s.cfg.Posture)
	// Always explicit: the TUI's switch is the truth, not a stray host env.
	if s.cfg.Privacy {
		add("PARRIER_PRIVACY", "mask")
	} else {
		add("PARRIER_PRIVACY", "off")
	}
	add("PARRIER_TARGET_ALLOW", s.cfg.Engine.TargetAllow)
	add("PARRIER_TARGET_BANS", s.cfg.Engine.TargetBans)
	add("PARRIER_SANDBOX_IMAGE", s.cfg.Engine.SandboxImage)
	// Always explicit, like privacy: the TUI's choice beats a stray host env.
	if e := s.cfg.Engine.ReasoningEffort; e != "" {
		add("PARRIER_REASONING_EFFORT", e)
	} else {
		add("PARRIER_REASONING_EFFORT", "auto")
	}
	if s.cfg.Engine.MaxAgents > 0 {
		add("PARRIER_MAX_CONCURRENT_AGENTS", strconv.Itoa(s.cfg.Engine.MaxAgents))
	}
	if len(s.cfg.RoleModels) > 0 {
		data, _ := json.Marshal(s.cfg.RoleModels)
		env = append(env, "PARRIER_ROLE_MODELS="+string(data))
	}
	// The device picker's selection: internal/android reads it when a call has
	// no explicit serial (see deviceFromEnv), so an in-run frida setup lands on
	// the emulator the operator chose instead of the first one adb lists.
	add("PARRIER_ANDROID_DEVICE", s.cfg.AndroidDevice)
	if p := s.cfg.Prices; p != nil {
		mtok := func(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }
		if p.InputMtok > 0 {
			add("PARRIER_PRICE_INPUT_PER_MTOK", mtok(p.InputMtok))
		}
		if p.CachedInputMtok > 0 {
			add("PARRIER_PRICE_CACHED_INPUT_PER_MTOK", mtok(p.CachedInputMtok))
		}
		if p.OutputMtok > 0 {
			add("PARRIER_PRICE_OUTPUT_PER_MTOK", mtok(p.OutputMtok))
		}
	}
	return env
}

// sanitizeRunName keeps the engine's single-path-segment rule and falls back to
// a tui- prefixed random name, matching the go/rand suffix style of
// parrier_runs/pentest_xxxx.
func sanitizeRunName(name string) string {
	name = strings.TrimSpace(name)
	var b strings.Builder
	dash := false
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_':
			b.WriteRune(r)
			dash = false
		default:
			if b.Len() > 0 && !dash {
				b.WriteByte('-')
				dash = true
			}
		}
	}
	out := strings.Trim(b.String(), "-.")
	if out == "" || out == "." || out == ".." {
		return "tui-" + randomRunSuffix()
	}
	return out
}

// randomRunSuffix is three random bytes in hex, the suffix style of the
// engine's own pentest_xxxx default. A launch suffix only has to beat repeats
// from one operator on one machine, not a global namespace.
func randomRunSuffix() string {
	var raw [3]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return strconv.FormatInt(time.Now().UnixNano()%1000000, 10)
	}
	return hex.EncodeToString(raw[:])
}

// TailEvents follows <runDir>/events.ndjson from a byte offset, calling apply
// with each complete line (trailing newline stripped). It tolerates a file that
// does not exist yet, truncation, and rename/recreate, and returns nil when ctx
// is cancelled.
func TailEvents(ctx context.Context, runDir string, fromOffset int64, apply func(json.RawMessage), poll time.Duration) error {
	if apply == nil {
		return errors.New("TailEvents needs an apply func")
	}
	if poll <= 0 {
		poll = defaultTailPoll
	}
	path := filepath.Join(runDir, eventsFileName)
	offset := fromOffset
	if offset < 0 {
		offset = 0
	}
	var prev os.FileInfo
	for {
		if ctx.Err() != nil {
			return nil
		}
		prev, offset = tailPass(path, prev, offset, apply)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(poll):
		}
	}
}

// tailPass reads everything new past offset and returns the new offset and the
// file identity used to notice a recreate.
func tailPass(path string, prev os.FileInfo, offset int64, apply func(json.RawMessage)) (os.FileInfo, int64) {
	f, err := os.Open(path)
	if err != nil {
		return prev, offset // not created yet (or mid-rename): keep offset, retry
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return prev, offset
	}
	if prev != nil && !os.SameFile(prev, st) {
		offset = 0 // recreated: the old log is not this file any more
	}
	prev = st
	if st.Size() < offset {
		offset = 0 // truncated in place
	}
	// Every offset ends just past a newline. If that byte is not one, the file
	// was rewritten under the same identity (truncate-and-write, or Linux
	// reusing a deleted file's inode) and the old offset points mid-line.
	// ponytail: a rewrite that happens to have '\n' at offset-1 still slips
	// through; fingerprint the file head if that ever matters.
	if offset > 0 && offset <= st.Size() {
		var b [1]byte
		if _, err := f.ReadAt(b[:], offset-1); err == nil && b[0] != '\n' {
			offset = 0
		}
	}
	if st.Size() <= offset {
		return prev, offset
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return prev, offset
	}
	data, _ := io.ReadAll(f) // a short read is fine: the next pass continues

	consumed := 0
	for {
		i := bytes.IndexByte(data[consumed:], '\n')
		if i < 0 {
			break // trailing partial line: do not advance past it
		}
		line := bytes.TrimSpace(data[consumed : consumed+i])
		consumed += i + 1
		if len(line) > 0 {
			apply(json.RawMessage(append([]byte(nil), line...)))
		}
	}
	return prev, offset + int64(consumed)
}

// sortAgents orders the rail: lead first, then everyone by BIRTH (the
// sequence they first appeared at): a row that exists never moves, and a new
// agent appends below — a name-sorted list reshuffles rows every time a
// worker with an earlier name shows up.
// The comparator must be a TOTAL order: the old one returned "equivalent"
// for any two non-lead kinds (worker vs reviewer vs system), so the stable
// sort inherited the random order of the underlying map iteration — the rail
// rows swapped places on every snapshot (the flicker bug).
func sortAgents(agents []AgentState) {
	sort.SliceStable(agents, func(i, j int) bool {
		li, lj := agents[i].Kind == KindLead, agents[j].Kind == KindLead
		if li != lj {
			return li
		}
		if agents[i].FirstSeq != agents[j].FirstSeq {
			return agents[i].FirstSeq < agents[j].FirstSeq
		}
		// Deterministic tiebreak: agents born on the same event (same FirstSeq)
		// must not inherit the random order of the underlying map iteration —
		// a reshuffling rail cannot be clicked.
		return agents[i].Name < agents[j].Name
	})
}
