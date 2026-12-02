package sandbox

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

const (
	previewMaxBytes = 24 * 1024
	previewMaxLines = 800
	spillDirName    = ".tool-output"
)

var spillSeq atomic.Uint64

// BoundOutput returns a bounded preview of command output. When the captured
// output exceeds the preview caps, the full captured text is written under the
// workspace's .tool-output directory and the preview names it. The notice is
// explicit that a capture cap may still apply.
func BoundOutput(workspace, raw string) string {
	clean := safeOutput([]byte(raw))
	if len(clean) <= previewMaxBytes && lineCount(clean) <= previewMaxLines {
		return clean
	}
	spillRel, spillErr := writeSpill(workspace, clean)
	headBudget := previewMaxBytes/2 - 256
	tailBudget := previewMaxBytes/2 - 256
	head := clipHead(clean, headBudget)
	tail := clipTail(clean, tailBudget)
	notice := fmt.Sprintf("[output truncated: %d bytes, %d lines; preview is head+tail", len(clean), lineCount(clean))
	if len(clean) >= maxRawBytes {
		notice += "; capture stopped at 2MB"
	}
	if spillErr == nil {
		notice += "; full captured output: " + spillRel
	} else {
		notice += "; spill write failed: " + spillErr.Error()
	}
	notice += "]"
	return head + "\n\n" + notice + "\n\n" + tail
}

func writeSpill(workspace, data string) (string, error) {
	dir := filepath.Join(workspace, spillDirName)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	name := fmt.Sprintf("exec-%d-%d.log", time.Now().UnixNano(), spillSeq.Add(1))
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		return "", err
	}
	rel, err := filepath.Rel(workspace, path)
	if err != nil {
		return "", err
	}
	return filepath.ToSlash(rel), nil
}

func lineCount(s string) int {
	if s == "" {
		return 0
	}
	return strings.Count(s, "\n") + 1
}

func clipHead(s string, n int) string {
	if n <= 0 || len(s) <= n {
		return s
	}
	cut := s[:n]
	if i := strings.LastIndexByte(cut, '\n'); i > 0 {
		cut = cut[:i]
	}
	return strings.ToValidUTF8(cut, "�")
}

func clipTail(s string, n int) string {
	if n <= 0 || len(s) <= n {
		return s
	}
	cut := s[len(s)-n:]
	if i := strings.IndexByte(cut, '\n'); i >= 0 && i+1 < len(cut) {
		cut = cut[i+1:]
	}
	return strings.ToValidUTF8(cut, "�")
}

// safeOutput strips ANSI control sequences and replaces invalid UTF-8 so
// terminal bytes never break the model transcript.
func safeOutput(raw []byte) string {
	return stripANSI(strings.ToValidUTF8(string(raw), "�"))
}

func stripANSI(input string) string {
	var out strings.Builder
	out.Grow(len(input))
	runes := []rune(input)
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		if r != 0x1b {
			out.WriteRune(r)
			continue
		}
		if i+1 >= len(runes) {
			continue
		}
		switch runes[i+1] {
		case '[':
			i += 2
			for i < len(runes) {
				if runes[i] >= '@' && runes[i] <= '~' {
					break
				}
				i++
			}
		case ']':
			i += 2
			escaped := false
			for i < len(runes) {
				if runes[i] == '\a' || (escaped && runes[i] == '\\') {
					break
				}
				escaped = runes[i] == 0x1b
				i++
			}
		default:
			i++
		}
	}
	return out.String()
}
