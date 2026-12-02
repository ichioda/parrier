package agent

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"parrier/internal/report"
)

// A resume into a dir whose engine still lives is refused before anything is
// written: two engines must never share a dir. The marker names THIS test
// process (alive for the whole test), so the sweep is genuinely Live.
func TestResumeRefusesLiveRun(t *testing.T) {
	tok, err := report.SelfCreationToken()
	if err != nil {
		t.Skipf("creation token unavailable: %v", err)
	}
	root := t.TempDir()
	runDir := filepath.Join(root, "live-run")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := report.WriteEngineFile(runDir, report.EngineFile{
		PID: os.Getpid(), Created: tok, RunID: "live-run", StartedAt: "2026-01-01T00:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}

	res, err := RunHeadless(context.Background(), Options{
		ResumeDir: runDir,
		Stdout:    io.Discard,
		Stderr:    io.Discard,
	})
	if err == nil {
		t.Fatalf("resume of a live run succeeded: %+v", res)
	}
	if res.ExitCode != 1 {
		t.Fatalf("exit code = %d, want 1", res.ExitCode)
	}
	if !strings.Contains(err.Error(), "still active") || !strings.Contains(err.Error(), "seize") {
		t.Fatalf("error = %q, want still-active/seize guidance", err.Error())
	}
	if !strings.Contains(err.Error(), "live-run") {
		t.Fatalf("error = %q, want the run name", err.Error())
	}
	// The guard ran before the marker write: the live engine's identity is
	// still the one the test wrote, not a new engine's.
	eng, rdErr := report.ReadEngineFile(runDir)
	if rdErr != nil || eng.RunID != "live-run" {
		t.Fatalf("engine.json was overwritten by the refused resume: %+v %v", eng, rdErr)
	}
}

// A zombie dir (dead pid, no run_finished) stays resumable — the guard only
// refuses Live. The later failure must be the ordinary resume validation,
// never the liveness guard.
func TestResumeZombieNotRefusedByGuard(t *testing.T) {
	root := t.TempDir()
	runDir := filepath.Join(root, "zombie-run")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := report.WriteEngineFile(runDir, report.EngineFile{
		PID: 0x7fffffff, Created: "12345", RunID: "zombie-run", StartedAt: "2026-01-01T00:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}

	_, err := RunHeadless(context.Background(), Options{
		ResumeDir: runDir,
		Stdout:    io.Discard,
		Stderr:    io.Discard,
	})
	if err == nil {
		t.Fatal("resume without a run.json must fail")
	}
	if strings.Contains(err.Error(), "still active") {
		t.Fatalf("zombie refused by the liveness guard: %v", err)
	}
}
