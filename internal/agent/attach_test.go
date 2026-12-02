package agent

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"parrier/internal/tools"
)

// stageAttachment is the whole attachment contract: regular files copy into
// attachments/ with a workspace-relative slash path; anything else fails
// at launch, not mid-run.
func TestStageAttachment(t *testing.T) {
	ws, err := tools.NewWorkspace(filepath.Join(t.TempDir(), "workspace"))
	if err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(t.TempDir(), "notes.md")
	if err := os.WriteFile(src, []byte("scope: acme.test"), 0o644); err != nil {
		t.Fatal(err)
	}
	rel, err := stageAttachment(ws, src)
	if err != nil {
		t.Fatal(err)
	}
	if rel != "attachments/notes.md" {
		t.Fatalf("rel = %q", rel)
	}
	got, err := os.ReadFile(filepath.Join(ws.Root, "attachments", "notes.md"))
	if err != nil || string(got) != "scope: acme.test" {
		t.Fatalf("staged copy = %q err = %v", got, err)
	}
	dir := t.TempDir()
	if _, err := stageAttachment(ws, dir); err == nil {
		t.Fatal("directory attachment must fail")
	}
	if _, err := stageAttachment(ws, filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing attachment must fail")
	}
}

// A zip attachment is exploded at staging (the lab image has no unzip) and a
// hostile entry refuses the whole archive: extraction is all-or-nothing.
func TestStageAttachmentZip(t *testing.T) {
	ws, err := tools.NewWorkspace(filepath.Join(t.TempDir(), "workspace"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "brief.zip")
	f, err := os.Create(src)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for _, e := range []struct{ name, body string }{
		{"notes.md", "scope: acme.test"},
		{"sub/more.txt", "nested"},
	} {
		w, _ := zw.Create(e.name)
		w.Write([]byte(e.body))
	}
	zw.Close()
	f.Close()

	rel, err := stageAttachment(ws, src)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rel, "extracted under attachments/brief/") {
		t.Fatalf("rel = %q", rel)
	}
	got, err := os.ReadFile(filepath.Join(ws.Root, "attachments", "brief", "sub", "more.txt"))
	if err != nil || string(got) != "nested" {
		t.Fatalf("extracted nested = %q err = %v", got, err)
	}

	// zip-slip: an escaping entry refuses the archive.
	bad := filepath.Join(dir, "evil.zip")
	f, _ = os.Create(bad)
	zw = zip.NewWriter(f)
	w, _ := zw.Create("../evil.txt")
	w.Write([]byte("x"))
	zw.Close()
	f.Close()
	if _, err := stageAttachment(ws, bad); err == nil {
		t.Fatal("zip-slip archive must be refused")
	}
}

// The extension staging: a previous run's knowledge lands under prior/, a
// directory without run.json is refused, and the transcript/workspace stay
// behind (they belong to the old engagement).
func TestStagePriorRun(t *testing.T) {
	ws, err := tools.NewWorkspace(filepath.Join(t.TempDir(), "workspace"))
	if err != nil {
		t.Fatal(err)
	}
	prior := t.TempDir()
	for _, f := range []string{"run.json", "vulnerabilities.csv", "coverage.json", "events.ndjson"} {
		if err := os.WriteFile(filepath.Join(prior, f), []byte("{}"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(prior, "vulnerabilities"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(prior, "vulnerabilities", "f-1.md"), []byte("# IDOR"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := stagePriorRun(ws, prior); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"prior/run.json", "prior/vulnerabilities.csv", "prior/coverage.json", "prior/vulnerabilities/f-1.md"} {
		if _, err := os.Stat(filepath.Join(ws.Root, filepath.FromSlash(want))); err != nil {
			t.Fatalf("missing %s: %v", want, err)
		}
	}
	if _, err := os.Stat(filepath.Join(ws.Root, "prior", "events.ndjson")); err == nil {
		t.Fatal("transcript must not be staged")
	}
	if err := stagePriorRun(ws, t.TempDir()); err == nil {
		t.Fatal("directory without run.json must be refused")
	}
}
