package tui

import "strings"

// slashCmd is a locally parsed "/command args" line. Nothing is sent to the
// engine; slash commands are TUI actions.
type slashCmd struct {
	name string
	args string
}

// parseSlash parses a leading slash command. ok is false when the text does
// not start with "/" or carries no command word ("/" alone).
func parseSlash(s string) (slashCmd, bool) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "/") {
		return slashCmd{}, false
	}
	body := strings.TrimPrefix(s, "/")
	name, args := body, ""
	if i := strings.IndexAny(body, " \t\n"); i >= 0 {
		name, args = body[:i], body[i+1:]
	}
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return slashCmd{}, false
	}
	return slashCmd{name: name, args: strings.TrimSpace(args)}, true
}
