package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const lessonsMaxSection = 1500

// lessonsInput is the per-run material for one lessons.md section.
type lessonsInput struct {
	FollowUps []string // unresolved needs_follow_up surfaces
	Findings  []string // "title (severity)"
	Reason    string   // completed / max_turns / budget_cap ...
	TurnsUsed int
	TurnsMax  int
}

// appendLessons appends one compact (<=1500 chars) section to <runsDir>/lessons.md.
func appendLessons(runsDir string, runName, target string, l lessonsInput) error {
	if strings.TrimSpace(runsDir) == "" {
		return fmt.Errorf("lessons: empty runs dir")
	}
	one := func(s string) string {
		s = strings.Join(strings.Fields(s), " ")
		if r := []rune(s); len(r) > 200 {
			s = string(r[:200]) + "..."
		}
		return s
	}
	var b strings.Builder
	fmt.Fprintf(&b, "## %s %s %s (%s)\n", time.Now().UTC().Format(time.RFC3339), one(runName), one(target), one(l.Reason))
	fmt.Fprintf(&b, "turns: %d/%d\n", l.TurnsUsed, l.TurnsMax)
	section := func(label string, items []string) {
		if len(items) > 0 {
			b.WriteString(label + ":\n")
			for _, it := range items {
				b.WriteString("- " + one(it) + "\n")
			}
		}
	}
	section("unresolved follow-ups", l.FollowUps)
	section("findings", l.Findings)
	out := b.String()
	if r := []rune(out); len(r) > lessonsMaxSection {
		out = string(r[:lessonsMaxSection-1]) + "\n"
	}
	if err := os.MkdirAll(runsDir, 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(runsDir, "lessons.md"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(out + "\n")
	return err
}

// loadLessons returns the last maxBytes of lessons.md, cut at a section
// boundary, or "" when absent/empty.
func loadLessons(runsDir string, maxBytes int) string {
	if strings.TrimSpace(runsDir) == "" || maxBytes <= 0 {
		return ""
	}
	data, err := os.ReadFile(filepath.Join(runsDir, "lessons.md"))
	if err != nil {
		return ""
	}
	s := string(data)
	if len(s) > maxBytes {
		s = s[len(s)-maxBytes:]
		i := strings.Index(s, "## ")
		for i > 0 && s[i-1] != '\n' {
			j := strings.Index(s[i+1:], "## ")
			if j < 0 {
				i = -1
				break
			}
			i += 1 + j
		}
		if i < 0 {
			return ""
		}
		s = s[i:]
	}
	return strings.TrimSpace(s)
}
