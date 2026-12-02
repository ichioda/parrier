package agent

import (
	"strings"
	"testing"
)

func toolNames(t *testing.T, h *lifecycleHarness) map[string]bool {
	t.Helper()
	tools, err := LifecycleToolsFor(h.lc, "lead", true)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, tl := range tools {
		info, err := tl.Info(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		out[info.Name] = true
	}
	return out
}

func TestTaskDoneToolRegistration(t *testing.T) {
	h := newHarness(t, "")
	if toolNames(t, h)["task_done"] {
		t.Fatal("task_done present with stop-when-done off")
	}
	h.lc.SetStopWhenDone(true)
	if !toolNames(t, h)["task_done"] {
		t.Fatal("task_done missing with stop-when-done on")
	}
	tools, _ := LifecycleToolsFor(h.lc, "worker", false)
	for _, tl := range tools {
		if info, _ := tl.Info(t.Context()); info.Name == "task_done" {
			t.Fatal("workers must not get task_done")
		}
	}
}

func TestTaskDoneRefusals(t *testing.T) {
	h := newHarness(t, "")
	if _, err := h.lc.TaskDone("vuln-0001", "x"); err == nil || !strings.Contains(err.Error(), "not enabled") {
		t.Fatalf("off: %v", err)
	}
	h.lc.SetStopWhenDone(true)
	if _, err := h.lc.TaskDone("vuln-0099", "x"); err == nil || !strings.Contains(err.Error(), "unknown finding") {
		t.Fatalf("unknown: %v", err)
	}
	if _, err := h.lc.RecordLead("lead", recordFindingArgs{Title: "Maybe SQLi", Severity: "high"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.lc.TaskDone("vuln-0001", "x"); err == nil || !strings.Contains(err.Error(), "not confirmed") {
		t.Fatalf("lead: %v", err)
	}
	if _, err := h.lc.ConfirmFinding("lead", confirmFindingArgs{ID: "vuln-0001", Evidence: "FLAG{abc}"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.lc.TaskDone("vuln-0001", "  "); err == nil || !strings.Contains(err.Error(), "reason") {
		t.Fatalf("empty reason: %v", err)
	}
	if h.lc.Finished() || h.lastEvent("task_done") != nil {
		t.Fatal("refusals must not finish the run")
	}
}

func TestTaskDoneStopsRun(t *testing.T) {
	h := newHarness(t, "")
	h.lc.SetStopWhenDone(true)
	if _, err := h.lc.RecordFinding("lead", recordFindingArgs{Title: "Admin takeover", Severity: "critical", Evidence: "FLAG{abc}"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.lc.TaskDone("vuln-0001", "got the flag"); err != nil {
		t.Fatalf("task_done: %v", err)
	}
	if !h.lc.Finished() {
		t.Fatal("run not finished")
	}
	ev := h.lastEvent("task_done")
	if ev == nil || ev.FindingID != "vuln-0001" || ev.Title != "Admin takeover" || ev.Severity != "critical" || ev.Text != "got the flag" {
		t.Fatalf("task_done event=%+v", ev)
	}
	done := h.lastEvent("scan_completed")
	if done == nil || !strings.Contains(done.ExecutiveSummary, "Task accomplished: got the flag (finding vuln-0001: Admin takeover, critical)") {
		t.Fatalf("scan_completed=%+v", done)
	}
	if _, err := h.lc.TaskDone("vuln-0001", "again"); err == nil || !strings.Contains(err.Error(), "already finished") {
		t.Fatalf("second call: %v", err)
	}
}

func TestResumeStateKeepsStopWhenDone(t *testing.T) {
	dir := t.TempDir()
	if err := saveResumeState(dir, resumeState{StopWhenDone: true}); err != nil {
		t.Fatal(err)
	}
	st, err := loadResumeState(dir)
	if err != nil || !st.StopWhenDone {
		t.Fatalf("st=%+v err=%v", st, err)
	}
}
