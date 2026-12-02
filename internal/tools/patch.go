package tools

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"
)

// ApplyPatchInput is the apply_patch schema.
type ApplyPatchInput struct {
	Patch string `json:"patch" jsonschema:"description=OpenAI apply_patch text: *** Begin Patch, Add/Update/Delete File blocks, *** End Patch"`
}

type patchKind int

const (
	patchAdd patchKind = iota
	patchUpdate
	patchDelete
)

type patchHunkLine struct {
	kind byte // ' ', '-', '+'
	text string
}

type patchOp struct {
	kind  patchKind
	path  string
	add   []string
	hunks [][]patchHunkLine
}

func newApplyPatchTool(ws *Workspace) (tool.InvokableTool, error) {
	return utils.InferTool("apply_patch",
		"Apply a patch inside the workspace. Format: *** Begin Patch / *** Add File: path (+lines) / *** Update File: path (@@ hunks with space context, - removed, + added lines) / *** Delete File: path / *** End Patch. Each hunk must match exactly once; ambiguous or non-applying hunks are refused.",
		func(ctx context.Context, in *ApplyPatchInput) (string, error) {
			if len(in.Patch) > 1024*1024 {
				return "", fmt.Errorf("patch exceeds 1MB")
			}
			ops, err := parseApplyPatch(in.Patch)
			if err != nil {
				return "", err
			}
			var added, updated, deleted int
			for _, op := range ops {
				full, err := ws.resolve(op.path)
				if err != nil {
					return "", err
				}
				switch op.kind {
				case patchAdd:
					if err := applyAdd(full, op.add); err != nil {
						return "", err
					}
					added++
				case patchUpdate:
					if err := applyUpdate(full, op.hunks); err != nil {
						return "", err
					}
					updated++
				case patchDelete:
					if err := os.Remove(full); err != nil {
						return "", err
					}
					deleted++
				}
			}
			return fmt.Sprintf("patch applied: %d added, %d updated, %d deleted", added, updated, deleted), nil
		})
}

func parseApplyPatch(raw string) ([]patchOp, error) {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	lines := strings.Split(raw, "\n")
	start, end := -1, -1
	for i, line := range lines {
		if strings.TrimSpace(line) == "*** Begin Patch" && start < 0 {
			start = i
		}
		if strings.TrimSpace(line) == "*** End Patch" {
			end = i
		}
	}
	if start < 0 || end < 0 || end <= start {
		return nil, fmt.Errorf("patch must start with *** Begin Patch and end with *** End Patch")
	}
	var ops []patchOp
	for i := start + 1; i < end; {
		line := strings.TrimSpace(lines[i])
		switch {
		case strings.HasPrefix(line, "*** Add File: "):
			op := patchOp{kind: patchAdd, path: strings.TrimSpace(strings.TrimPrefix(line, "*** Add File: "))}
			i++
			for i < end && !strings.HasPrefix(strings.TrimSpace(lines[i]), "*** ") {
				if !strings.HasPrefix(lines[i], "+") {
					return nil, fmt.Errorf("add-file line must start with '+': %q", lines[i])
				}
				op.add = append(op.add, lines[i][1:])
				i++
			}
			if op.path == "" {
				return nil, fmt.Errorf("add-file requires a path")
			}
			ops = append(ops, op)
		case strings.HasPrefix(line, "*** Update File: "):
			op := patchOp{kind: patchUpdate, path: strings.TrimSpace(strings.TrimPrefix(line, "*** Update File: "))}
			i++
			var current []patchHunkLine
			flush := func() {
				if len(current) > 0 {
					op.hunks = append(op.hunks, current)
					current = nil
				}
			}
			for i < end && !strings.HasPrefix(strings.TrimSpace(lines[i]), "*** ") {
				h := lines[i]
				if strings.HasPrefix(strings.TrimSpace(h), "@@") {
					flush()
					i++
					continue
				}
				if h == "" {
					current = append(current, patchHunkLine{kind: ' ', text: ""})
					i++
					continue
				}
				switch h[0] {
				case ' ', '-', '+':
					current = append(current, patchHunkLine{kind: h[0], text: h[1:]})
				default:
					return nil, fmt.Errorf("update hunk line must start with space, '-', or '+': %q", h)
				}
				i++
			}
			flush()
			if op.path == "" || len(op.hunks) == 0 {
				return nil, fmt.Errorf("update-file requires a path and at least one hunk")
			}
			ops = append(ops, op)
		case strings.HasPrefix(line, "*** Delete File: "):
			op := patchOp{kind: patchDelete, path: strings.TrimSpace(strings.TrimPrefix(line, "*** Delete File: "))}
			if op.path == "" {
				return nil, fmt.Errorf("delete-file requires a path")
			}
			ops = append(ops, op)
			i++
		case line == "":
			i++
		default:
			return nil, fmt.Errorf("unexpected patch line %q", lines[i])
		}
	}
	if len(ops) == 0 {
		return nil, fmt.Errorf("patch contains no file operations")
	}
	return ops, nil
}

func applyAdd(path string, lines []string) error {
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("add-file target already exists: %s", path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	content := strings.Join(lines, "\n")
	if content != "" {
		content += "\n"
	}
	return os.WriteFile(path, []byte(content), 0o644)
}

func applyUpdate(path string, hunks [][]patchHunkLine) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if len(data) > 10*1024*1024 {
		return fmt.Errorf("file too large to patch: %s", path)
	}
	text := string(data)
	trailing := strings.HasSuffix(text, "\n")
	if trailing {
		text = strings.TrimSuffix(text, "\n")
	}
	lines := []string{}
	if text != "" {
		lines = strings.Split(text, "\n")
	}
	for _, hunk := range hunks {
		lines, err = applyHunk(lines, hunk)
		if err != nil {
			return err
		}
	}
	rendered := strings.Join(lines, "\n")
	if trailing {
		rendered += "\n"
	}
	return os.WriteFile(path, []byte(rendered), 0o644)
}

func applyHunk(lines []string, hunk []patchHunkLine) ([]string, error) {
	var oldSeq, newSeq []string
	for _, line := range hunk {
		switch line.kind {
		case ' ':
			oldSeq = append(oldSeq, line.text)
			newSeq = append(newSeq, line.text)
		case '-':
			oldSeq = append(oldSeq, line.text)
		case '+':
			newSeq = append(newSeq, line.text)
		}
	}
	if len(oldSeq) == 0 {
		return nil, fmt.Errorf("hunk has no context or removed lines")
	}
	match := -1
	for i := 0; i+len(oldSeq) <= len(lines); i++ {
		ok := true
		for j := range oldSeq {
			if lines[i+j] != oldSeq[j] {
				ok = false
				break
			}
		}
		if ok {
			if match >= 0 {
				return nil, fmt.Errorf("hunk context is ambiguous; add more surrounding context")
			}
			match = i
		}
	}
	if match < 0 {
		return nil, fmt.Errorf("hunk does not apply: context not found")
	}
	out := make([]string, 0, len(lines)-len(oldSeq)+len(newSeq))
	out = append(out, lines[:match]...)
	out = append(out, newSeq...)
	out = append(out, lines[match+len(oldSeq):]...)
	return out, nil
}
