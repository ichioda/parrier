package tui

// tmux-style selection on the running screen's transcript: press with the left
// button inside the transcript body anchors a whole-line selection, motion
// extends it, release copies the joined plain text to the clipboard. The range
// is anchored to content-line indices, so the highlight survives scrolling; a
// press anywhere else (or a release that never left the press cell) stays a
// normal click. Selection is line-granular.

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
)

// transcriptSel is the whole selection state. from/to are content-line
// indices (inclusive, possibly reversed while dragging up); pressX/pressY
// remember the press cell so a release that never moved stays a click.
type transcriptSel struct {
	active   bool // a highlight is on screen
	dragging bool // left button held since the press
	from, to int
	pressX   int
	pressY   int
}

// selCopiedMsg reports the clipboard write result back on the UI goroutine.
type selCopiedMsg struct {
	n   int
	err error
}

// writeClipboard is the test seam. Windows goes through `cmd /c clip`: OSC 52
// (tea.SetClipboard) is ignored by conhost and gated in Windows Terminal, so
// the shell fallback is the mechanism that actually works on the hosts this
// TUI runs on. Bounded and best-effort; failures surface as a notice.
var writeClipboard = func(text string) error {
	name, args := clipboardCmd()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = strings.NewReader(text)
	return cmd.Run()
}

// clipboardCmd picks the host's pasteboard writer.
// ponytail: one candidate per non-Windows OS; an xclip fallback chain if
// someone copies from bare X11.
func clipboardCmd() (string, []string) {
	switch runtime.GOOS {
	case "windows":
		return "cmd", []string{"/c", "clip"}
	case "darwin":
		return "pbcopy", nil
	default:
		return "wl-copy", nil
	}
}

// selLineAt maps a frame cell to a transcript content line through the hit
// table the last render recorded: every visible body row carries a hitTxLine
// band whose id is the true content index (soft wrap aware, see
// addTranscriptHits). Cells outside the transcript body resolve to false.
func (r *runScreen) selLineAt(x, y int) (line int, ok bool) {
	id, hit := r.hits.pick(x, y)
	if !hit || !strings.HasPrefix(id, hitTxLine) {
		return 0, false
	}
	return hitIndex(id, hitTxLine)
}

// selBegin starts a selection when the press lands on a transcript body row.
// The normal click path still runs at press time (running.go keeps calling
// onClick): the release only decides between dropping the highlight and
// copying. A press anywhere else clears any highlight.
func (r *runScreen) selBegin(x, y int) bool {
	line, ok := r.selLineAt(x, y)
	if !ok {
		r.sel = transcriptSel{}
		return false
	}
	r.sel = transcriptSel{active: true, dragging: true, from: line, to: line, pressX: x, pressY: y}
	return true
}

// selExtend moves the head while the button is down: the row under the pointer
// names the content line; rows past the body keep the last head.
func (r *runScreen) selExtend(x, y int) bool {
	if !r.sel.dragging {
		return false
	}
	if line, ok := r.selLineAt(x, y); ok {
		r.sel.to = line
	}
	return true
}

// copyTextCmd emits OSC 52 via Bubble Tea v2 and runs the best-effort local
// pasteboard command. Missing local binaries (exec.ErrNotFound, e.g. inside a
// container) are ignored since OSC 52 already wrote to the host terminal.
func copyTextCmd(text string, lines int) tea.Cmd {
	return tea.Batch(
		tea.SetClipboard(text),
		func() tea.Msg {
			err := writeClipboard(text)
			if errors.Is(err, exec.ErrNotFound) {
				err = nil
			}
			return selCopiedMsg{n: lines, err: err}
		},
	)
}

// selFinish ends the drag on release. A release that never left the press
// cell was a click: the press already ran the normal click path, so the
// highlight just drops. Any drag — including a horizontal drag on a single
// line — copies the joined plain text and stays highlighted until the next press.
func (r *runScreen) selFinish(msg tea.MouseReleaseMsg) tea.Cmd {
	wasDragging := r.sel.dragging
	r.sel.dragging = false
	if !wasDragging {
		return nil
	}
	from, to := r.sel.from, r.sel.to
	if to < from {
		from, to = to, from
	}
	if msg.X == r.sel.pressX && msg.Y == r.sel.pressY {
		r.sel = transcriptSel{}
		return nil
	}
	text := r.selText(from, to)
	r.sel.from, r.sel.to = from, to
	if text == "" {
		r.sel = transcriptSel{}
		return nil
	}
	return copyTextCmd(text, to-from+1)
}

// selText joins the selected content lines as plain text: styled rows are
// stripped and per-line trailing padding dropped.
func (r *runScreen) selText(from, to int) string {
	var out []string
	for i := max(from, 0); i <= min(to, len(r.lineMeta)-1); i++ {
		out = append(out, strings.TrimRight(ansi.Strip(r.lineMeta[i].Text), " "))
	}
	return strings.Join(out, "\n")
}

// underlineSelection marks the selected content lines in the rows about to
// feed the viewport: whole-line highlight, underline only — §7 keeps the
// frame foreground-only, no background fills.
func (r *runScreen) underlineSelection(text []string) {
	if !r.sel.active {
		return
	}
	from, to := r.sel.from, r.sel.to
	if to < from {
		from, to = to, from
	}
	for i := max(from, 0); i <= min(to, len(text)-1); i++ {
		// Styled rows reset SGR mid-line; re-assert the underline after each reset.
		text[i] = "\x1b[4m" + strings.ReplaceAll(text[i], "\x1b[0m", "\x1b[0m\x1b[4m") + "\x1b[24m"
	}
}

// onSelCopied reports the clipboard result via both the machinery ticker and
// a short-lived status row confirmation.
func (r *runScreen) onSelCopied(msg selCopiedMsg) {
	if msg.err != nil {
		r.notice("copy failed: " + msg.err.Error())
		return
	}
	label := fmt.Sprintf("copied %s", plural(msg.n, "line", "lines"))
	r.notice(label)
	r.copiedMsg = label
	r.copiedUntil = time.Now().Add(2 * time.Second)
}
