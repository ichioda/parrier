package agent

import (
	"strings"
	"testing"
)

func TestLessonsRoundTrip(t *testing.T) {
	dir := t.TempDir()
	if err := appendLessons("", "r", "t", lessonsInput{}); err == nil {
		t.Fatal("empty runsDir accepted")
	}
	if loadLessons(dir, 1000) != "" {
		t.Fatal("expected empty")
	}
	for _, name := range []string{"run-a", "run-b", "run-c"} {
		err := appendLessons(dir, name, "https://x.test", lessonsInput{
			FollowUps: []string{strings.Repeat("big ", 600)}, Findings: []string{"SQLi (high)"},
			Reason: "max_turns", TurnsUsed: 9, TurnsMax: 10,
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	all := loadLessons(dir, 1<<20)
	if n := strings.Count(all, "## "); n != 3 {
		t.Fatalf("sections=%d", n)
	}
	for _, sec := range strings.Split(all, "\n\n") {
		if len(sec) > lessonsMaxSection {
			t.Fatalf("section %d > cap", len(sec))
		}
	}
	tail := loadLessons(dir, 500)
	if !strings.HasPrefix(tail, "## ") || !strings.Contains(tail, "run-c") || strings.Contains(tail, "run-a") {
		t.Fatalf("bad tail: %q", tail)
	}
	if !strings.Contains(all, "(max_turns)") || !strings.Contains(all, "SQLi (high)") {
		t.Fatal("missing content")
	}
}
