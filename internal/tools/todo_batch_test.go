package tools

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/cloudwego/eino/components/tool"
)

func todoBatchTool(t *testing.T, root string, shared *SharedState) tool.InvokableTool {
	t.Helper()
	tl, err := newTodoTool(&Workspace{Root: root}, shared, "lead")
	if err != nil {
		t.Fatal(err)
	}
	return tl
}

func todoBatchCall(tl tool.InvokableTool, args string) (string, error) {
	return tl.InvokableRun(context.Background(), args)
}

func TestTodoBatchAddAddsEveryItemInOneCall(t *testing.T) {
	root := t.TempDir()
	tl := todoBatchTool(t, root, &SharedState{})

	got, err := todoBatchCall(tl, `{"action":"add","items":[{"content":"map the API"},{"content":"test auth","priority":"high"},{"content":"seed data","status":"done"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	if got != "added todo-1, todo-2, todo-3" {
		t.Fatalf("batch add result = %q", got)
	}
	items, err := loadTodos(todoPath(root, "lead"))
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 3 || items[1].Priority != "high" || items[2].Status != "done" || items[0].Status != "pending" {
		t.Fatalf("stored items = %+v", items)
	}

	// Single content and items together: content first, ids continue.
	got, err = todoBatchCall(tl, `{"action":"add","content":"single","items":[{"content":"batch a"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	if got != "added todo-4, todo-5" {
		t.Fatalf("mixed add result = %q", got)
	}

	// One bad item rejects the whole batch and stores nothing.
	before, _ := os.ReadFile(todoPath(root, "lead"))
	_, err = todoBatchCall(tl, `{"action":"add","items":[{"content":"ok"},{"content":"bad","status":"stuck"}]}`)
	if err == nil || !strings.Contains(err.Error(), "item 2") {
		t.Fatalf("bad batch item error = %v, want one naming item 2", err)
	}
	after, _ := os.ReadFile(todoPath(root, "lead"))
	if !bytes.Equal(before, after) {
		t.Fatal("rejected batch add changed the todo file")
	}
}

func TestTodoBatchUpdateIsAtomic(t *testing.T) {
	root := t.TempDir()
	tl := todoBatchTool(t, root, &SharedState{})
	if _, err := todoBatchCall(tl, `{"action":"add","items":[{"content":"a"},{"content":"b"},{"content":"c"}]}`); err != nil {
		t.Fatal(err)
	}

	got, err := todoBatchCall(tl, `{"action":"update","updates":[{"id":"todo-1","status":"done"},{"id":"todo-2","status":"in_progress"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	if got != "updated todo-1, todo-2" {
		t.Fatalf("batch update result = %q", got)
	}
	items, _ := loadTodos(todoPath(root, "lead"))
	if items[0].Status != "done" || items[1].Status != "in_progress" {
		t.Fatalf("batch update not applied: %+v", items)
	}

	before, _ := os.ReadFile(todoPath(root, "lead"))
	_, err = todoBatchCall(tl, `{"action":"update","updates":[{"id":"todo-3","status":"blocked"},{"id":"todo-9","status":"done"}]}`)
	if err == nil || !strings.Contains(err.Error(), `"todo-9"`) {
		t.Fatalf("unknown id error = %v, want one naming todo-9", err)
	}
	_, err = todoBatchCall(tl, `{"action":"update","updates":[{"id":"todo-3","status":"blocked"},{"id":"todo-1","status":"stuck"}]}`)
	if err == nil {
		t.Fatal("invalid status in batch was accepted")
	}
	after, _ := os.ReadFile(todoPath(root, "lead"))
	if !bytes.Equal(before, after) {
		t.Fatalf("rejected batch update changed the todo file:\nbefore %s\nafter %s", before, after)
	}

	// The single-id form still works next to the batch form.
	got, err = todoBatchCall(tl, `{"action":"update","id":"todo-3","status":"blocked"}`)
	if err != nil || got != "updated todo-3" {
		t.Fatalf("single update = %q, %v", got, err)
	}
}

func TestTodoBlockedSortsAfterInProgressBeforePending(t *testing.T) {
	items := []todoItem{
		{ID: "a", Status: "pending", Priority: "normal", CreatedAt: "2026-01-01T00:00:00Z"},
		{ID: "b", Status: "blocked", Priority: "normal", CreatedAt: "2026-01-01T00:00:00Z"},
		{ID: "c", Status: "in_progress", Priority: "normal", CreatedAt: "2026-01-01T00:00:00Z"},
		{ID: "d", Status: "done", Priority: "normal", CreatedAt: "2026-01-01T00:00:00Z"},
	}
	sortTodos(items)
	var order []string
	for _, it := range items {
		order = append(order, it.ID)
	}
	if got := strings.Join(order, ""); got != "dcba" {
		t.Fatalf("sort order = %s, want done, in_progress, blocked, pending (dcba)", got)
	}
	if got, err := normalizeTodoStatus(" Blocked ", "pending"); err != nil || got != "blocked" {
		t.Fatalf("normalize blocked = %q, %v", got, err)
	}
	if _, err := normalizeTodoStatus("stuck", "pending"); err == nil {
		t.Fatal("unknown status accepted")
	}
}

func TestSetTodoStatusWritesTheFileTheToolReads(t *testing.T) {
	root := t.TempDir()
	shared := &SharedState{}
	tl := todoBatchTool(t, root, shared)
	if _, err := todoBatchCall(tl, `{"action":"add","items":[{"content":"exploit login"}]}`); err != nil {
		t.Fatal(err)
	}

	if err := shared.SetTodoStatus(root, "lead", "todo-1", "in_progress"); err != nil {
		t.Fatal(err)
	}
	list, err := todoBatchCall(tl, `{"action":"list"}`)
	if err != nil || !strings.Contains(list, `"status": "in_progress"`) {
		t.Fatalf("tool list after SetTodoStatus = %q, %v", list, err)
	}

	if err := shared.SetTodoStatus(root, "lead", "todo-1", " BLOCKED "); err != nil {
		t.Fatal(err)
	}
	items, _ := loadTodos(todoPath(root, "lead"))
	if items[0].Status != "blocked" || items[0].UpdatedAt == "" {
		t.Fatalf("status not normalized and stamped: %+v", items[0])
	}

	if err := shared.SetTodoStatus(root, "lead", "todo-9", "done"); err == nil || !strings.Contains(err.Error(), `"todo-9"`) {
		t.Fatalf("unknown id error = %v", err)
	}
	if err := shared.SetTodoStatus(root, "lead", "todo-1", "stuck"); err == nil {
		t.Fatal("invalid status accepted")
	}
	if err := shared.SetTodoStatus(root, "lead", "todo-1", ""); err == nil {
		t.Fatal("empty status accepted")
	}
}

func TestSetTodoStatusIsSafeAlongsideToolCalls(t *testing.T) {
	root := t.TempDir()
	shared := &SharedState{}
	tl := todoBatchTool(t, root, shared)
	const n = 20
	var seed []string
	for i := 1; i <= n; i++ {
		seed = append(seed, fmt.Sprintf(`{"content":"seed %d"}`, i))
	}
	if _, err := todoBatchCall(tl, `{"action":"add","items":[`+strings.Join(seed, ",")+`]}`); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 2*n)
	for i := 1; i <= n; i++ {
		wg.Add(2)
		go func(i int) {
			defer wg.Done()
			if err := shared.SetTodoStatus(root, "lead", fmt.Sprintf("todo-%d", i), "in_progress"); err != nil {
				errs <- err
			}
		}(i)
		go func(i int) {
			defer wg.Done()
			if _, err := todoBatchCall(tl, fmt.Sprintf(`{"action":"add","content":"extra %d"}`, i)); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}

	items, err := loadTodos(todoPath(root, "lead"))
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2*n {
		t.Fatalf("stored %d todos, want %d (a concurrent write was lost)", len(items), 2*n)
	}
	inProgress := 0
	for _, it := range items {
		if it.Status == "in_progress" {
			inProgress++
		}
	}
	if inProgress != n {
		t.Fatalf("in_progress = %d, want %d", inProgress, n)
	}
}
