package tools

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The sandbox can write the workspace, so it can plant links under .sessions.
// Host-side session I/O must never follow them out of the workspace.
func TestSessionRefusesPlantedSymlinks(t *testing.T) {
	by, fr, _ := sessionTools(t)
	ctx := context.Background()
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret")
	if err := os.WriteFile(secret, []byte("SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}

	// A planted .sessions link is unlinked, never written through.
	if err := os.Symlink(outside, filepath.Join(fr.Dir, sessionsDir)); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := by["session_start"].InvokableRun(ctx, `{"command":"cat >/dev/null"}`); err != nil {
		t.Fatalf("start: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outside, "1")); !os.IsNotExist(err) {
		t.Fatal("session files were created outside the workspace")
	}

	dir := filepath.Join(fr.Dir, sessionsDir, "1")
	for _, name := range []string{"in.log", "out"} {
		_ = os.Remove(filepath.Join(dir, name))
		if err := os.Symlink(secret, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := by["session_send"].InvokableRun(ctx, `{"id":"1","input":"overwrite","wait_ms":100}`); err == nil {
		t.Fatal("send through a planted in.log link was accepted")
	}
	out, _ := by["session_read"].InvokableRun(ctx, `{"id":"1","wait_ms":100}`)
	if strings.Contains(out, "SECRET") {
		t.Fatalf("read followed a planted out link: %q", out)
	}
	if b, _ := os.ReadFile(secret); string(b) != "SECRET" {
		t.Fatalf("outside file modified: %q", b)
	}
}
