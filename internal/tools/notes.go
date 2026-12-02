package tools

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"
)

// NotesInput is the notes tool schema.
type NotesInput struct {
	Note string `json:"note" jsonschema:"description=One-line note to append to the shared notes.md"`
}

func newNotesTool(ws *Workspace, shared *SharedState, agent string) (tool.InvokableTool, error) {
	return utils.InferTool("notes", "Append a one-line note to the shared notes.md in the workspace. Use it to hand observations to other agents.", func(ctx context.Context, in *NotesInput) (string, error) {
		note := strings.TrimSpace(in.Note)
		if note == "" {
			return "", fmt.Errorf("note is required")
		}
		path := filepath.Join(ws.Root, "notes.md")
		shared.notesMu.Lock()
		defer shared.notesMu.Unlock()
		f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			return "", err
		}
		defer f.Close()
		line := fmt.Sprintf("- [%s] %s (%s)\n", agent, note, time.Now().UTC().Format(time.RFC3339))
		if _, err := f.WriteString(line); err != nil {
			return "", err
		}
		return "recorded", nil
	})
}
