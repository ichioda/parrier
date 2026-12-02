package tui

import (
	"os"
	"strings"
)

// trailingPunct is punctuation terminals glue onto a pasted path (list commas,
// sentence periods, closing brackets). It is dropped with the path.
const trailingPunct = ".,;:!?)]}'"

// extractPaths finds absolute file paths in a pasted or typed line and returns
// them in order of appearance plus the text with the paths removed.
// Only paths that EXIST on this host count: a prompt naming a container path
// (/workspace/…) or any not-yet-real file is PROSE, never an attachment.
//
// Recognised: quoted Windows paths ("C:\x y\app.apk"), bare Windows paths
// (C:\x\app.apk, C:/x/app.apk), UNC paths (\\server\share\file.zip), and unix
// absolute paths (/home/ops/scope.md). Relative paths (foo/bar) and hosts
// (example.com) are not paths and stay in the text.
func extractPaths(s string) (paths []string, cleaned string) {
	var out strings.Builder
	seen := map[string]bool{}
	// hoist reports whether p is a real file/dir on this host and not already
	// taken; only then does it leave the text.
	hoist := func(p string) bool {
		if p == "" || seen[p] {
			return false
		}
		if _, err := os.Stat(p); err != nil {
			return false
		}
		seen[p] = true
		paths = append(paths, p)
		return true
	}

	for i := 0; i < len(s); {
		c := s[i]

		// Quoted segment: Windows Terminal pastes drops as "C:\path\file".
		if c == '"' {
			rest := s[i+1:]
			end := strings.IndexByte(rest, '"')
			if end < 0 {
				out.WriteByte(c)
				i++
				continue
			}
			inner := rest[:end]
			if startsAbsPath(inner) && hoist(inner) {
				out.WriteByte(' ')
			} else {
				out.WriteString(s[i : i+1+end+1])
			}
			i += 1 + end + 1
			continue
		}

		// Bare path: only at a token boundary, otherwise "http://x/y" splits
		// into nonsense.
		if (i == 0 || isSpace(s[i-1])) && startsAbsPath(s[i:]) {
			j := i
			for j < len(s) && !isSpace(s[j]) && s[j] != '"' {
				j++
			}
			token := strings.TrimRight(s[i:j], trailingPunct)
			if len(token) > 1 && hoist(token) {
				out.WriteByte(' ')
				i = j
				continue
			}
		}

		out.WriteByte(c)
		i++
	}
	return paths, normalizeSpace(out.String())
}

// startsAbsPath reports whether s begins an absolute path.
func startsAbsPath(s string) bool {
	if len(s) < 2 {
		return false
	}
	// C:\ or C:/
	if len(s) >= 3 && isLetter(s[0]) && s[1] == ':' && (s[2] == '\\' || s[2] == '/') {
		return true
	}
	// \\server\share
	if strings.HasPrefix(s, `\\`) && len(s) > 2 {
		return true
	}
	// /home/ops/file, but not "/" or "//host" (already covered above).
	if s[0] == '/' && s[1] != '/' && s[1] != ' ' && s[1] != '"' {
		return true
	}
	return false
}

func isLetter(b byte) bool { return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') }

func isSpace(b byte) bool { return b == ' ' || b == '\t' || b == '\n' || b == '\r' }

// normalizeSpace collapses the gaps left behind by removed paths while keeping
// line breaks the operator pasted in.
func normalizeSpace(s string) string {
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		lines[i] = strings.Join(strings.Fields(line), " ")
	}
	return strings.TrimSpace(strings.Join(lines, "\n"))
}
