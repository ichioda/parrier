package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"parrier/internal/tools"
)

func TestSharedStateToolFiltersAndMarksLeads(t *testing.T) {
	h := newHarness(t, "")
	if _, err := h.lc.RecordLead("w1", recordFindingArgs{Title: "IDOR on orders", Severity: "high", Endpoint: "/api/orders/1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.lc.RecordFinding("w2", recordFindingArgs{Title: "Reflected XSS", Severity: "medium", Endpoint: "/search"}); err != nil {
		t.Fatal(err)
	}
	ws := &tools.Workspace{Root: t.TempDir()}
	if err := os.WriteFile(filepath.Join(ws.Root, "notes.md"), []byte("- [w1] admin panel at /admin\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tl, err := NewSharedStateTool(h.lc, ws)
	if err != nil {
		t.Fatal(err)
	}
	out, err := tl.InvokableRun(context.Background(), `{"query":"orders"}`)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "IDOR on orders") || !strings.Contains(out, "(lead)") {
		t.Fatalf("lead finding missing/unmarked:\n%s", out)
	}
	if strings.Contains(out, "XSS") || strings.Contains(out, "admin panel") {
		t.Fatalf("filter leaked unrelated rows:\n%s", out)
	}
	all, _ := tl.InvokableRun(context.Background(), `{}`)
	if !strings.Contains(all, "XSS") || !strings.Contains(all, "admin panel") {
		t.Fatalf("unfiltered view incomplete:\n%s", all)
	}
}
