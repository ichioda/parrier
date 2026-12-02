package tui

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// renderTrace logs one line per running-screen render when
// PARRIER_TUI_DEBUG_RENDER is set: the chat in view, the line count, the
// viewport offset and the follow flag. It exists to catch content that
// vanishes on a chat switch — the numbers say which layer dropped it.
var renderTrace = struct {
	mu   sync.Mutex
	file *os.File
}{}

func renderTraceEnabled() bool {
	renderTrace.mu.Lock()
	defer renderTrace.mu.Unlock()
	if renderTrace.file != nil {
		return true
	}
	if os.Getenv("PARRIER_TUI_DEBUG_RENDER") == "" {
		return false
	}
	// Next to the executable (exeDir is already resolved for the logo lookup)
	// so it is findable on Windows regardless of the console's cwd.
	path := filepath.Join(executableDir(), "tui-render.log")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return false
	}
	renderTrace.file = f
	return true
}

func renderTraceLine(format string, args ...any) {
	if !renderTraceEnabled() {
		return
	}
	renderTrace.mu.Lock()
	defer renderTrace.mu.Unlock()
	fmt.Fprintf(renderTrace.file, format+"\n", args...)
	_ = renderTrace.file.Sync()
}
