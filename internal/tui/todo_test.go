package tui

import (
	"encoding/json"

	"github.com/charmbracelet/x/ansi"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTodoFixture(t *testing.T, runDir, agent, content string) {
	t.Helper()
	dir := filepath.Join(runDir, "workspace", ".todos")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal([]todoFile{{ID: "todo-1", Content: content, Status: "in_progress", Priority: "high"}})
	if err := os.WriteFile(filepath.Join(dir, agent+".json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestDynamicTodosAreScopedToSelectedAgent(t *testing.T) {
	runDir := t.TempDir()
	writeTodoFixture(t, runDir, "lead", "coordinate the engagement")
	writeTodoFixture(t, runDir, "recon", "map the public API")
	writeTodoFixture(t, runDir, "recon-2", "inspect the mobile package")

	titles := func(agent string) string {
		var out []string
		for _, it := range detailItems(Snapshot{}, runDir, agent, detailTodos) {
			out = append(out, it.Title)
		}
		return strings.Join(out, "|")
	}
	if got := titles(""); got != "coordinate the engagement" {
		t.Fatalf("lead plan = %q, want only the general plan", got)
	}
	if got := titles("recon"); got != "map the public API" {
		t.Fatalf("recon plan = %q, want only its own", got)
	}
	if got := titles("recon-2"); got != "inspect the mobile package" {
		t.Fatalf("recon-2 plan = %q, want only its own", got)
	}
	menu := renderDetailMenu(nil, Snapshot{}, runDir, "exploit", detailTodos, 0, false, 20, newTheme(true), false, railWidth)
	var dump []string
	for _, l := range menu {
		dump = append(dump, stripANSI(l.text))
	}
	if !strings.Contains(strings.Join(dump, "\n"), "nothing to do yet") {
		t.Fatalf("empty plan is not explicit:\n%s", strings.Join(dump, "\n"))
	}
}

func TestActiveTodoIsMarkedEvenWhenSelected(t *testing.T) {
	th := newTheme(true)
	active := detailItem{Title: "map the public API", Tag: "in_progress"}
	pending := detailItem{Title: "check auth", Tag: "pending"}

	plain := ansi.Strip(detailRow(detailTodos, active, false, th, railWidth))
	if !strings.Contains(plain, "▶") || strings.Contains(plain, "○") {
		t.Fatalf("active row not marked: %q", plain)
	}
	selected := ansi.Strip(detailRow(detailTodos, active, true, th, railWidth))
	if !strings.Contains(selected, "›") || !strings.Contains(selected, "▶") {
		t.Fatalf("selected active row lost its progress mark: %q", selected)
	}
	if got := ansi.Strip(detailRow(detailTodos, pending, false, th, railWidth)); !strings.Contains(got, "○") {
		t.Fatalf("pending row mark changed: %q", got)
	}
}

func TestPlanPanelNamesTheActiveStep(t *testing.T) {
	runDir := t.TempDir()
	writeTodoFixture(t, runDir, "lead", "map the public API")
	r := &runScreen{th: newTheme(true), runDir: runDir, detailTab: detailTodos}
	menu := renderDetailMenu(nil, Snapshot{}, runDir, "", detailTodos, 0, false, 20, r.th, false, railWidth)
	var text []string
	for _, l := range menu {
		text = append(text, ansi.Strip(l.text))
	}
	joined := strings.Join(text, "\n")
	if !strings.Contains(joined, "▶ map the public API") || strings.Contains(joined, "▶ now:") {
		t.Fatalf("top of plan should show active item once without duplicate now banner:\n%s", joined)
	}
}
