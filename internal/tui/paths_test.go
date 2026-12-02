package tui

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

// The contract under test: a path-shaped token is an attachment only when it
// EXISTS on this host. Anything else — container paths, not-yet-real files,
// hosts, relative names — is prose and stays in the text verbatim.
func TestExtractPaths(t *testing.T) {
	root := t.TempDir()
	touch := func(rel string) string {
		t.Helper()
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}

	quoted := touch("Downloads/app.apk")
	bare := touch("audit/notes.md")
	fwd := filepath.ToSlash(touch("Work/app.apk"))
	multi1 := touch("drops/one.apk")
	multi3 := touch("three.zip")
	sentence := touch("tmp/app.apk")
	spaced := touch("Program Files/app/build.apk")
	punct := touch("Work/notes.md")

	cases := []struct {
		name  string
		in    string
		paths []string
		text  string
	}{
		{
			name:  "quoted windows path",
			in:    `"` + quoted + `"`,
			paths: []string{quoted},
			text:  "",
		},
		{
			name:  "bare windows path",
			in:    bare,
			paths: []string{bare},
			text:  "",
		},
		{
			name:  "windows path with forward slashes",
			in:    fwd,
			paths: []string{fwd},
			text:  "",
		},
		{
			name:  "multiple paths in one paste",
			in:    `"` + multi1 + `" /tmp/two.md ` + multi3,
			paths: []string{multi1, multi3},
			text:  "/tmp/two.md",
		},
		{
			name:  "path inside a sentence",
			in:    "audit " + sentence + " please",
			paths: []string{sentence},
			text:  "audit please",
		},
		{
			name:  "quoted windows path with spaces",
			in:    `"` + spaced + `" now`,
			paths: []string{spaced},
			text:  "now",
		},
		{
			name:  "trailing punctuation is dropped with the path",
			in:    "see " + punct + ".",
			paths: []string{punct},
			text:  "see",
		},
		{
			name: "relative path is not a path",
			in:   `foo/bar`,
			text: "foo/bar",
		},
		{
			name: "hostname and url are not paths",
			in:   `example.com and https://example.com/a/b`,
			text: "example.com and https://example.com/a/b",
		},
		{
			name: "quoted non-path is kept",
			in:   `"hello world"`,
			text: `"hello world"`,
		},
		{
			name: "container path in a prompt is prose (no host file)",
			in:   `resume from /workspace/evidence/fase2/ and retest`,
			text: `resume from /workspace/evidence/fase2/ and retest`,
		},
		{
			name: "nonexistent unix path is prose",
			in:   `see /home/ops/scope.md notes`,
			text: `see /home/ops/scope.md notes`,
		},
		{
			name: "empty input",
			in:   "",
			text: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			paths, text := extractPaths(tc.in)
			if len(paths) == 0 && len(tc.paths) == 0 {
				paths = nil
			}
			if !reflect.DeepEqual(paths, tc.paths) {
				t.Fatalf("paths = %#v, want %#v", paths, tc.paths)
			}
			if text != tc.text {
				t.Fatalf("text = %q, want %q", text, tc.text)
			}
		})
	}
}

// The regression from the field: a prompt mentioning a container directory
// must never become a chip — chips are real host files only, so the engine's
// staging can never die on them.
func TestContainerPathInPromptIsNotAChip(t *testing.T) {
	m := newModel(t.TempDir())
	m.Update(tea.PasteMsg{Content: "resume from /workspace/evidence/fase2/ and retest the upload"})
	if len(m.chips) != 0 {
		t.Fatalf("chips = %#v, want none", m.chips)
	}
	if !strings.Contains(m.ta.Value(), "/workspace/evidence/fase2/") {
		t.Fatalf("box = %q, want the container path as prose", m.ta.Value())
	}
}
