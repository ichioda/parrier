package tui

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	tea "charm.land/bubbletea/v2"
)

// Key/flow tracing for real-terminal reports that headless tests cannot
// reproduce. Off unless PARRIER_TUI_DEBUG_KEYS is set; every call is a no-op
// return then, so nothing is created and no behaviour changes.
const (
	debugKeysEnv  = "PARRIER_TUI_DEBUG_KEYS"
	debugKeysFile = "tui-keys.log"
	pastePreview  = 40 // runes of pasted content worth logging
)

// debugKeysEnabled is read once: keystrokes are a hot path and the operator
// sets the env before starting the process.
var debugKeysEnabled = sync.OnceValue(func() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(debugKeysEnv))) {
	case "", "0", "false", "no", "off":
		return false
	}
	return true
})

var debugMu sync.Mutex

// logKeyEvent appends one line per key or paste. handled says whether the
// screen's own switch matched it (false means it fell through to the prompt).
func logKeyEvent(component string, msg tea.Msg, handled bool) {
	if !debugKeysEnabled() {
		return
	}
	switch msg := msg.(type) {
	case tea.KeyPressMsg:
		writeDebugLine(component, fmt.Sprintf("key=%s code=%d text=%q handled=%t",
			msg.Keystroke(), msg.Code, msg.Text, handled))
	case tea.PasteMsg:
		writeDebugLine(component, fmt.Sprintf("paste len=%d first=%q",
			len([]rune(msg.Content)), truncRunes(msg.Content, pastePreview)))
	case tea.PasteStartMsg, tea.PasteEndMsg:
		writeDebugLine(component, fmt.Sprintf("%T", msg))
	}
}

// logFlow appends one line describing a flow step (submit, launch, …) so a key
// log shows what the key actually reached.
func logFlow(component, format string, args ...any) {
	if !debugKeysEnabled() {
		return
	}
	writeDebugLine(component, fmt.Sprintf(format, args...))
}

func writeDebugLine(component, rest string) {
	line := fmt.Sprintf("%s %s %s\n", time.Now().Format("15:04:05.000"), component, rest)
	debugMu.Lock()
	defer debugMu.Unlock()
	// One open/close per line: a held handle locks the file on Windows and a
	// tracer must never be able to block the console.
	f, err := os.OpenFile(debugKeysFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return // never fatal: tracing must not break the console
	}
	defer f.Close()
	f.WriteString(line)
}

func truncRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}
