package tui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

func TestBlockedTodoIsOrderedAndMarked(t *testing.T) {
	if !(todoOrder["in_progress"] < todoOrder["blocked"] && todoOrder["blocked"] < todoOrder["pending"]) {
		t.Fatalf("todoOrder = %v, want in_progress < blocked < pending", todoOrder)
	}
	if got := todoStatus("blocked"); got != "⊘ blocked" {
		t.Fatalf("todoStatus(blocked) = %q", got)
	}
	th := newTheme(true)
	blocked := detailItem{Title: "exploit the upload", Tag: normTodoStatus("blocked")}
	plain := ansi.Strip(detailRow(detailTodos, blocked, false, th, railWidth))
	if !strings.Contains(plain, "⊘") || strings.Contains(plain, "○") {
		t.Fatalf("blocked row not marked: %q", plain)
	}
}
