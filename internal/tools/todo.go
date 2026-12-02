package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"
)

// TodoInput is the todo tool schema. Actions: add, list, update. The batch
// forms are Items (add) and Updates (update); the single-todo fields still work.
type TodoInput struct {
	Action   string           `json:"action" jsonschema:"description=add | list | update"`
	ID       string           `json:"id,omitempty" jsonschema:"description=Todo id for a single update"`
	Content  string           `json:"content,omitempty" jsonschema:"description=Todo text for a single add or update"`
	Status   string           `json:"status,omitempty" jsonschema:"description=pending | in_progress | blocked | done"`
	Priority string           `json:"priority,omitempty" jsonschema:"description=low | normal | high | critical"`
	Items    []todoAddItem    `json:"items,omitempty" jsonschema:"description=Batch add. A list of objects with content (required) priority (optional) and status (optional). All are added in one call."`
	Updates  []todoUpdateItem `json:"updates,omitempty" jsonschema:"description=Batch update. A list of objects with id (required) and status, content, priority (optional). All are validated first and applied together, or none are."`
}

// todoAddItem is one entry of a batch add.
type todoAddItem struct {
	Content  string `json:"content" jsonschema:"description=Todo text"`
	Priority string `json:"priority,omitempty" jsonschema:"description=low | normal | high | critical (default normal)"`
	Status   string `json:"status,omitempty" jsonschema:"description=pending | in_progress | blocked | done (default pending)"`
}

// todoUpdateItem is one entry of a batch update.
type todoUpdateItem struct {
	ID       string `json:"id" jsonschema:"description=Todo id such as todo-3"`
	Status   string `json:"status,omitempty" jsonschema:"description=pending | in_progress | blocked | done"`
	Content  string `json:"content,omitempty" jsonschema:"description=New todo text"`
	Priority string `json:"priority,omitempty" jsonschema:"description=low | normal | high | critical"`
}

type todoItem struct {
	ID        string `json:"id"`
	Content   string `json:"content"`
	Status    string `json:"status"`
	Priority  string `json:"priority"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

var todoStatusRank = map[string]int{"done": 0, "in_progress": 1, "blocked": 2, "pending": 3}
var todoPriorityRank = map[string]int{"critical": 0, "high": 1, "normal": 2, "low": 3}

const todoToolDescription = "Your plan for this run, stored per agent. Use it: add one todo per planned track or step before testing, set in_progress when you start one and done (or blocked if it cannot proceed) when you finish, and list before you finish. Actions: add (content plus optional priority and status, or items for a batch), list, update (id plus content/status/priority, or updates for a batch). Batch forms exist: prefer one batched call over several single-item calls, for example add all planned tracks in one call and mark several finished tracks in one update call."

func newTodoTool(ws *Workspace, shared *SharedState, agent string) (tool.InvokableTool, error) {
	return utils.InferTool("todo", todoToolDescription, func(ctx context.Context, in *TodoInput) (string, error) {
		path := todoPath(ws.Root, agent)
		switch strings.ToLower(strings.TrimSpace(in.Action)) {
		case "add":
			return shared.editTodos(path, func(items []todoItem) ([]todoItem, string, error) {
				return addTodos(items, in)
			})
		case "list":
			items, err := shared.readTodos(path)
			if err != nil {
				return "", err
			}
			sortTodos(items)
			data, _ := json.MarshalIndent(items, "", "  ")
			return string(data), nil
		case "update":
			return shared.editTodos(path, func(items []todoItem) ([]todoItem, string, error) {
				return updateTodos(items, in)
			})
		default:
			return "", fmt.Errorf("action must be add, list, or update")
		}
	})
}

// addTodos appends the single content (if given) and every batch item. All
// items are validated before any id is assigned, so one bad item adds nothing.
func addTodos(items []todoItem, in *TodoInput) ([]todoItem, string, error) {
	var reqs []todoAddItem
	if strings.TrimSpace(in.Content) != "" {
		reqs = append(reqs, todoAddItem{Content: in.Content, Priority: in.Priority, Status: in.Status})
	}
	reqs = append(reqs, in.Items...)
	if len(reqs) == 0 {
		return nil, "", fmt.Errorf("content or items is required for add")
	}
	now := time.Now().UTC().Format(time.RFC3339)
	fresh := make([]todoItem, 0, len(reqs))
	for i, r := range reqs {
		content := strings.TrimSpace(r.Content)
		if content == "" {
			return nil, "", fmt.Errorf("item %d: content is required for add", i+1)
		}
		status, err := normalizeTodoStatus(r.Status, "pending")
		if err != nil {
			return nil, "", fmt.Errorf("item %d: %w", i+1, err)
		}
		priority, err := normalizeTodoPriority(r.Priority, "normal")
		if err != nil {
			return nil, "", fmt.Errorf("item %d: %w", i+1, err)
		}
		fresh = append(fresh, todoItem{Content: content, Status: status, Priority: priority, CreatedAt: now})
	}
	next := 1
	for _, item := range items {
		if n, err := strconv.Atoi(strings.TrimPrefix(item.ID, "todo-")); err == nil && n >= next {
			next = n + 1
		}
	}
	ids := make([]string, 0, len(fresh))
	for i := range fresh {
		fresh[i].ID = fmt.Sprintf("todo-%d", next)
		ids = append(ids, fresh[i].ID)
		next++
	}
	return append(items, fresh...), "added " + strings.Join(ids, ", "), nil
}

// updateTodos applies the single id (if given) and every batch entry. It works
// on a copy, so any error returns before the saved list is touched.
func updateTodos(items []todoItem, in *TodoInput) ([]todoItem, string, error) {
	var reqs []todoUpdateItem
	if strings.TrimSpace(in.ID) != "" {
		reqs = append(reqs, todoUpdateItem{ID: in.ID, Status: in.Status, Content: in.Content, Priority: in.Priority})
	}
	reqs = append(reqs, in.Updates...)
	if len(reqs) == 0 {
		return nil, "", fmt.Errorf("id or updates is required for update")
	}
	index := make(map[string]int, len(items))
	for i, item := range items {
		index[item.ID] = i
	}
	out := append([]todoItem(nil), items...)
	now := time.Now().UTC().Format(time.RFC3339)
	var ids []string
	seen := map[string]bool{}
	for i, r := range reqs {
		id := strings.TrimSpace(r.ID)
		if id == "" {
			return nil, "", fmt.Errorf("update %d: id is required", i+1)
		}
		idx, ok := index[id]
		if !ok {
			return nil, "", fmt.Errorf("unknown todo %q; no todos were changed", id)
		}
		if status := strings.TrimSpace(r.Status); status != "" {
			s, err := normalizeTodoStatus(status, out[idx].Status)
			if err != nil {
				return nil, "", fmt.Errorf("%s: %w; no todos were changed", id, err)
			}
			out[idx].Status = s
		}
		if content := strings.TrimSpace(r.Content); content != "" {
			out[idx].Content = content
		}
		if priority := strings.TrimSpace(r.Priority); priority != "" {
			p, err := normalizeTodoPriority(priority, out[idx].Priority)
			if err != nil {
				return nil, "", fmt.Errorf("%s: %w; no todos were changed", id, err)
			}
			out[idx].Priority = p
		}
		out[idx].UpdatedAt = now
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	return out, "updated " + strings.Join(ids, ", "), nil
}

// todoPath is where an agent's todo list lives in the workspace.
func todoPath(workspaceRoot, agent string) string {
	return filepath.Join(workspaceRoot, ".todos", safeAgent(agent)+".json")
}

// readTodos loads one todo list under the shared todo lock.
func (s *SharedState) readTodos(path string) ([]todoItem, error) {
	s.todoMu.Lock()
	defer s.todoMu.Unlock()
	return loadTodos(path)
}

// editTodos is the single load, modify, save path for a todo list. fn gets the
// current items and returns the new list plus a result message. The file is
// written only when fn succeeds.
func (s *SharedState) editTodos(path string, fn func(items []todoItem) ([]todoItem, string, error)) (string, error) {
	s.todoMu.Lock()
	defer s.todoMu.Unlock()
	items, err := loadTodos(path)
	if err != nil {
		return "", err
	}
	next, msg, err := fn(items)
	if err != nil {
		return "", err
	}
	if err := saveTodos(path, next); err != nil {
		return "", err
	}
	return msg, nil
}

// SetTodoStatus ticks one todo in an agent's list without a model turn. It
// writes the same file the todo tool reads and takes the same lock.
func (s *SharedState) SetTodoStatus(workspaceRoot, agent, id, status string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("id is required")
	}
	if strings.TrimSpace(status) == "" {
		return fmt.Errorf("status is required")
	}
	st, err := normalizeTodoStatus(status, "")
	if err != nil {
		return err
	}
	_, err = s.editTodos(todoPath(workspaceRoot, agent), func(items []todoItem) ([]todoItem, string, error) {
		for i := range items {
			if items[i].ID == id {
				items[i].Status = st
				items[i].UpdatedAt = time.Now().UTC().Format(time.RFC3339)
				return items, "", nil
			}
		}
		return nil, "", fmt.Errorf("unknown todo %q", id)
	})
	return err
}

func safeAgent(agent string) string {
	agent = strings.TrimSpace(agent)
	if agent == "" {
		return "lead"
	}
	var b strings.Builder
	for _, r := range agent {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	return b.String()
}

func loadTodos(path string) ([]todoItem, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return []todoItem{}, nil
		}
		return nil, err
	}
	var items []todoItem
	if err := json.Unmarshal(data, &items); err != nil {
		return nil, fmt.Errorf("todos at %s are corrupt: %w", path, err)
	}
	return items, nil
}

func saveTodos(path string, items []todoItem) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(items, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".todos-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func sortTodos(items []todoItem) {
	sort.SliceStable(items, func(i, j int) bool {
		si, sj := todoStatusRank[items[i].Status], todoStatusRank[items[j].Status]
		if si != sj {
			return si < sj
		}
		pi, pj := todoPriorityRank[items[i].Priority], todoPriorityRank[items[j].Priority]
		if pi != pj {
			return pi < pj
		}
		return items[i].CreatedAt < items[j].CreatedAt
	})
}

func normalizeTodoStatus(value, fallback string) (string, error) {
	if strings.TrimSpace(value) == "" {
		return fallback, nil
	}
	v := strings.ToLower(strings.TrimSpace(value))
	if _, ok := todoStatusRank[v]; !ok {
		return "", fmt.Errorf("status must be pending, in_progress, blocked, or done")
	}
	return v, nil
}

func normalizeTodoPriority(value, fallback string) (string, error) {
	if strings.TrimSpace(value) == "" {
		return fallback, nil
	}
	v := strings.ToLower(strings.TrimSpace(value))
	if _, ok := todoPriorityRank[v]; !ok {
		return "", fmt.Errorf("priority must be low, normal, high, or critical")
	}
	return v, nil
}
