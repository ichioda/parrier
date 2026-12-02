package report

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeEventsFile writes an NDJSON event log from event types; newline is
// the trailing byte unless the caller trims it (torn-write cases).
func writeEventsFile(t *testing.T, dir string, types ...string) {
	t.Helper()
	var b strings.Builder
	for i, typ := range types {
		fmt.Fprintf(&b, "{\"schema_version\":2,\"run_id\":\"r\",\"seq\":%d,\"event\":{\"type\":%q}}\n", i+1, typ)
	}
	if err := os.WriteFile(filepath.Join(dir, "events.ndjson"), []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

// selfToken is this test process's real creation token: the process is
// alive for the whole test, so pid+token is a genuine Live marker.
func selfToken(t *testing.T) string {
	t.Helper()
	tok, err := SelfCreationToken()
	if err != nil {
		t.Skipf("creation token unavailable: %v", err)
	}
	return tok
}

func TestSweepLiveSelf(t *testing.T) {
	tok := selfToken(t)
	root := t.TempDir()
	dir := filepath.Join(root, "live-run")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeEventsFile(t, dir, "run_started", "run_status_changed")
	writeEngine(t, dir, os.Getpid(), tok)

	if got := SweepLiveness(root)["live-run"]; got != Live {
		t.Fatalf("state = %v, want Live", got)
	}
}

// Missing trailing newline on a healthy log must not change classification.
func TestSweepLiveNoTrailingNewline(t *testing.T) {
	tok := selfToken(t)
	root := t.TempDir()
	dir := filepath.Join(root, "live-run")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeEventsFile(t, dir, "run_started")
	if err := os.WriteFile(filepath.Join(dir, "events.ndjson"),
		[]byte("{\"schema_version\":2,\"run_id\":\"r\",\"seq\":1,\"event\":{\"type\":\"run_started\"}}"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeEngine(t, dir, os.Getpid(), tok)

	if got := SweepLiveness(root)["live-run"]; got != Live {
		t.Fatalf("state = %v, want Live (missing trailing newline tolerated)", got)
	}
}

func TestSweepZombieDeadPID(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "zombie-run")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	// 0x7fffffff exceeds every pid space: the pid is guaranteed dead.
	writeEventsFile(t, dir, "run_started", "run_status_changed")
	writeEngine(t, dir, 0x7fffffff, "12345")

	if got := SweepLiveness(root)["zombie-run"]; got != Zombie {
		t.Fatalf("state = %v, want Zombie", got)
	}
}

// Pid reuse: a live pid (this process) with the WRONG token is a different
// process incarnation, not the engine that wrote the marker.
func TestSweepZombieTokenMismatch(t *testing.T) {
	tok := selfToken(t)
	root := t.TempDir()
	dir := filepath.Join(root, "reused-run")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeEventsFile(t, dir, "run_started")
	writeEngine(t, dir, os.Getpid(), tok+"9")

	if got := SweepLiveness(root)["reused-run"]; got != Zombie {
		t.Fatalf("state = %v, want Zombie (token mismatch = pid reuse)", got)
	}
}

func TestSweepZombieNoMarker(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "crashed-run")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeEventsFile(t, dir, "run_started", "run_status_changed")

	if got := SweepLiveness(root)["crashed-run"]; got != Zombie {
		t.Fatalf("state = %v, want Zombie", got)
	}
}

// run_finished is the contract's last word: it outranks a live-looking
// engine.json (and run.json status) — Terminal, never Live.
func TestSweepTerminalOutranksLiveMarker(t *testing.T) {
	tok := selfToken(t)
	root := t.TempDir()
	dir := filepath.Join(root, "finished-run")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeEventsFile(t, dir, "run_started", "run_finished")
	writeEngine(t, dir, os.Getpid(), tok)

	if got := SweepLiveness(root)["finished-run"]; got != Terminal {
		t.Fatalf("state = %v, want Terminal", got)
	}
}

// A torn trailing write (crash mid-line) is not an event: the last COMPLETE
// line decides.
func TestSweepTornTrailingLineIgnored(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "torn-run")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeEventsFile(t, dir, "run_started", "run_finished")
	path := filepath.Join(dir, "events.ndjson")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(raw, []byte("{\"schema_version\":2,\"run_i")...), 0o644); err != nil {
		t.Fatal(err)
	}

	if got := SweepLiveness(root)["torn-run"]; got != Terminal {
		t.Fatalf("state = %v, want Terminal (torn tail ignored)", got)
	}
}

func TestSweepMissingRoot(t *testing.T) {
	if got := SweepLiveness(filepath.Join(t.TempDir(), "nope")); got != nil {
		t.Fatalf("got %#v, want nil for missing root", got)
	}
}

func TestEngineFileRoundTrip(t *testing.T) {
	dir := t.TempDir()
	eng := EngineFile{PID: 42, Created: "9999", RunID: "run-x", StartedAt: "2026-01-02T03:04:05Z"}
	if err := WriteEngineFile(dir, eng); err != nil {
		t.Fatal(err)
	}
	got, err := ReadEngineFile(dir)
	if err != nil {
		t.Fatal(err)
	}
	if *got != eng {
		t.Fatalf("round trip = %#v, want %#v", *got, eng)
	}
}

// writeEngine is the test fixture helper (also used by other packages'
// guard tests through the exported writers).
func writeEngine(t *testing.T, dir string, pid int, created string) {
	t.Helper()
	if err := WriteEngineFile(dir, EngineFile{PID: pid, Created: created, RunID: "r", StartedAt: "2026-01-01T00:00:00Z"}); err != nil {
		t.Fatal(err)
	}
}
