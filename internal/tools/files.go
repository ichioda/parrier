package tools

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ReadInput is the read_file argument schema.
type ReadInput struct {
	Path   string `json:"path" jsonschema:"description=Workspace path (relative or /workspace/...)"`
	Offset int    `json:"offset,omitempty" jsonschema:"description=1-based first line (default 1)"`
	Limit  int    `json:"limit,omitempty" jsonschema:"description=Maximum lines (default 800, max 2000); each call also stops at 24KB"`
}

// read_file pages match sandbox.BoundOutput's preview caps, so re-reading a
// spilled .tool-output file cannot re-flood the context the preview protected.
const (
	readDefaultLines = 800
	readMaxLines     = 2000
	readMaxBytes     = 24 * 1024
)

// WriteInput is the write_file argument schema.
type WriteInput struct {
	Path    string `json:"path" jsonschema:"description=Workspace path (relative or /workspace/...)"`
	Content string `json:"content" jsonschema:"description=File content to write"`
}

func runRead(ws *Workspace, in *ReadInput) (string, error) {
	full, err := ws.resolve(in.Path)
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(full)
	if err != nil {
		return "", err
	}
	lines := strings.Split(string(data), "\n")
	offset := in.Offset
	if offset <= 0 {
		offset = 1
	}
	limit := in.Limit
	if limit <= 0 {
		limit = readDefaultLines
	}
	if limit > readMaxLines {
		limit = readMaxLines
	}
	if offset > len(lines) {
		return "", fmt.Errorf("offset %d is past the end of the file (%d lines)", offset, len(lines))
	}
	end := offset - 1 + limit
	if end > len(lines) {
		end = len(lines)
	}
	// Stop at the last whole line under the byte cap; a single oversized line
	// is clipped so the page always advances by at least one line.
	size := 0
	for i := offset - 1; i < end; i++ {
		size += len(lines[i]) + 1
		if size > readMaxBytes {
			end = max(i, offset)
			break
		}
	}
	body := strings.Join(lines[offset-1:end], "\n")
	if len(body) > readMaxBytes {
		body = strings.ToValidUTF8(body[:readMaxBytes], "") + fmt.Sprintf("\n[line %d clipped at %d bytes]", offset, readMaxBytes)
	}
	if end < len(lines) {
		body += fmt.Sprintf("\n[file truncated: showing lines %d-%d of %d; continue with offset=%d]", offset, end, len(lines), end+1)
	}
	return body, nil
}

func runWrite(ws *Workspace, in *WriteInput) (string, error) {
	full, err := ws.resolve(in.Path)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		return "", err
	}
	if err := os.WriteFile(full, []byte(in.Content), 0o644); err != nil {
		return "", err
	}
	return fmt.Sprintf("wrote %d bytes to %s", len(in.Content), in.Path), nil
}

func truncateBytes(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + fmt.Sprintf("\n[truncated at %d bytes]", max)
}
