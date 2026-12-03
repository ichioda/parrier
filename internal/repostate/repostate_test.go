// Package repostate holds the checks that keep the repository's written state
// honest: docs/STATE.md, the specs under docs/superpowers/specs and the pinned
// release version. They run with `go test ./...`, so `make check` and CI
// enforce them. Rules: CONTRIBUTING.md.
package repostate

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"parrier/internal/sandbox"
)

const root = "../.."

func read(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

var (
	specName   = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}-[a-z0-9-]+-design\.md$`)
	statusLine = regexp.MustCompile(`(?m)^\*\*Status:\*\* (\S+)`)
	openStatus = map[string]bool{"draft": true, "approved": true, "in-progress": true}
	allStatus  = map[string]bool{"draft": true, "approved": true, "in-progress": true, "done": true, "abandoned": true}
)

// Every spec is named by date, carries a known status, and every open spec is
// listed in docs/STATE.md, so a fresh clone sees all work in flight.
func TestSpecsAreTrackedInState(t *testing.T) {
	state := read(t, "docs/STATE.md")
	dir := "docs/superpowers/specs"
	entries, err := os.ReadDir(filepath.Join(root, dir))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		name := e.Name()
		if name == "README.md" || name == "TEMPLATE.md" {
			continue
		}
		if !specName.MatchString(name) {
			t.Errorf("%s/%s: name must be YYYY-MM-DD-<topic>-design.md", dir, name)
			continue
		}
		m := statusLine.FindStringSubmatch(read(t, dir+"/"+name))
		if m == nil || !allStatus[m[1]] {
			t.Errorf("%s/%s: needs a line `**Status:** draft|approved|in-progress|done|abandoned`", dir, name)
			continue
		}
		if openStatus[m[1]] && !strings.Contains(state, name) {
			t.Errorf("%s/%s is %s but docs/STATE.md does not list it", dir, name, m[1])
		}
	}
}

var mdLink = regexp.MustCompile(`\]\(([^)#\s]+)(?:#[^)]*)?\)`)

// Relative links in the context documents resolve, so they never point a
// newcomer at a file that moved.
func TestContextDocLinksResolve(t *testing.T) {
	for _, doc := range []string{"AGENTS.md", "CONTRIBUTING.md", "docs/STATE.md", "docs/superpowers/specs/README.md"} {
		for _, m := range mdLink.FindAllStringSubmatch(read(t, doc), -1) {
			target := m[1]
			if strings.Contains(target, "://") || strings.HasPrefix(target, "mailto:") {
				continue
			}
			p := filepath.Join(root, filepath.Dir(doc), target)
			if _, err := os.Stat(p); err != nil {
				t.Errorf("%s links to %s, which does not exist", doc, target)
			}
		}
	}
}

// pin matches every place a release version is written down: image tags,
// installer defaults and the Windows build script default.
var pin = regexp.MustCompile(`(?:ichioda/parrier[-a-z]*:|PARRIER_VERSION:-|else \{ '|\[string\]\$Version = ')(\d+\.\d+\.\d+)`)

// The release version lives in many files. sandbox.DefaultImage is the source
// of truth; every other pin, and docs/STATE.md, must agree with it.
func TestReleaseVersionPinsAgree(t *testing.T) {
	want := sandbox.DefaultImage[strings.LastIndex(sandbox.DefaultImage, ":")+1:]
	if !strings.Contains(read(t, "docs/STATE.md"), "**Release:** "+want) {
		t.Errorf("docs/STATE.md must say **Release:** %s", want)
	}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "dist", "parrier_runs", "targets":
				return filepath.SkipDir
			}
			return nil
		}
		switch filepath.Ext(p) {
		case ".go", ".sh", ".ps1", ".yml", ".yaml", ".md", "":
		default:
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		for _, m := range pin.FindAllStringSubmatch(string(b), -1) {
			if m[1] != want {
				rel, _ := filepath.Rel(root, p)
				t.Errorf("%s pins %s, release is %s", filepath.ToSlash(rel), m[1], want)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
