package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

// EngineFileName is the liveness marker the headless engine writes at run
// start and removes right after run_finished. Its presence plus a living pid
// is what makes a run Live; its absence without a run_finished is what makes
// a run a zombie.
const EngineFileName = "engine.json"

// LiveState is the deterministic liveness of one run directory: kernel truth
// (pid + process creation token) and the event contract's own last word, no
// time-window guessing.
type LiveState int

const (
	// Terminal means events.ndjson ends with run_finished: the run is over,
	// whatever run.json claims (docs/EVENTS.md: a missing run_finished means
	// the run died — this outranks run.json status).
	Terminal LiveState = iota
	// Live means the engine process that wrote engine.json still exists and
	// its creation token matches: same process incarnation, not a reused pid.
	Live
	// Zombie means no run_finished and no living engine: the run died
	// without finishing (crash, kill -9, reboot, pid reuse).
	Zombie
)

// EngineFile is the engine.json shape: the kernel identity of the writing
// process. Created is an opaque platform token (Unix: /proc stat starttime
// ticks; Windows: process creation FILETIME as decimal 100ns ticks). It is
// compared for equality only, never converted to an epoch. StartedAt is
// display-only.
type EngineFile struct {
	PID       int    `json:"pid"`
	Created   string `json:"created"`
	RunID     string `json:"run_id"`
	StartedAt string `json:"started_at"`
}

// SelfCreationToken returns this process's own creation token.
func SelfCreationToken() (string, error) { return selfCreationToken() }

// WriteEngineFile writes <runDir>/engine.json. A resume truncates and
// replaces the previous engine's identity with this one.
func WriteEngineFile(runDir string, eng EngineFile) error {
	return WriteJSON(filepath.Join(runDir, EngineFileName), eng)
}

// ReadEngineFile reads <runDir>/engine.json.
func ReadEngineFile(runDir string) (*EngineFile, error) {
	raw, err := os.ReadFile(filepath.Join(runDir, EngineFileName))
	if err != nil {
		return nil, err
	}
	var eng EngineFile
	if err := json.Unmarshal(raw, &eng); err != nil {
		return nil, err
	}
	return &eng, nil
}

// SweepLiveness classifies every run directory under runsDir (key = run dir
// name). Checks run in the contract's order: run_finished first, then the
// pid+creation-token probe, else zombie. It only reads, holds no state and
// takes no locks, so any number of engines, TUIs and guards can sweep the
// same tree concurrently.
func SweepLiveness(runsDir string) map[string]LiveState {
	entries, err := os.ReadDir(runsDir)
	if err != nil {
		return nil
	}
	out := make(map[string]LiveState, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		dir := filepath.Join(runsDir, e.Name())
		if lastEventIsRunFinished(filepath.Join(dir, "events.ndjson")) {
			out[e.Name()] = Terminal
			continue
		}
		state := Zombie
		if eng, err := ReadEngineFile(dir); err == nil && eng.PID > 0 && eng.Created != "" &&
			processMatchesToken(eng.PID, eng.Created) {
			state = Live
		}
		out[e.Name()] = state
	}
	return out
}

// eventTailBytes is the bounded tail read used to find the log's last line.
const eventTailBytes = 4096

// lastEventIsRunFinished reports whether the last complete line of an NDJSON
// event log is run_finished. A missing, empty, or torn-truncated log is
// simply "not finished" — a run that died mid-write died.
func lastEventIsRunFinished(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || fi.Size() == 0 {
		return false
	}
	start := fi.Size() - eventTailBytes
	if start < 0 {
		start = 0
	}
	buf := make([]byte, fi.Size()-start)
	n, err := f.ReadAt(buf, start)
	if err != nil && n == 0 {
		return false
	}
	lines := strings.Split(string(buf[:n]), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		var env struct {
			Event *struct {
				Type string `json:"type"`
			} `json:"event"`
		}
		if json.Unmarshal([]byte(line), &env) != nil || env.Event == nil {
			continue // torn trailing write: walk back to the last whole line
		}
		return env.Event.Type == "run_finished"
	}
	return false
}
