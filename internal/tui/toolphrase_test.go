package tui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

// A tool row reads as an action: a verb plus the argument it acted on, with
// secrets masked, unknown tools in plain words, and nothing past the width.
func TestToolPhrase(t *testing.T) {
	cases := []struct {
		name      string
		args      map[string]any
		verb, obj string
	}{
		{"exec_command", map[string]any{"command": "nmap   -sV\n10.0.0.5"}, "run", "nmap -sV 10.0.0.5"},
		{"http_request", map[string]any{"method": "post", "url": "https://x.test/login"}, "POST", "https://x.test/login"},
		{"http_request", map[string]any{"url": "https://x.test/"}, "GET", "https://x.test/"},
		{"read_file", map[string]any{"path": "/workspace/a.php"}, "read", "/workspace/a.php"},
		{"web_search", map[string]any{"query": "jwt none"}, "search web", `"jwt none"`},
		{"spawn_agents", map[string]any{"agents": []any{map[string]any{"name": "recon"}, map[string]any{"name": "exploit"}}}, "spawn agents", "recon, exploit"},
		{"frida_spawn_hook", map[string]any{"package": "com.bank"}, "frida spawn hook", "com.bank"},
		{"some_new_tool", map[string]any{"q": "x"}, "some new tool", ""},
		{"", nil, "tool", ""},
	}
	for _, c := range cases {
		verb, obj := toolPhrase(c.name, c.args)
		if verb != c.verb || obj != c.obj {
			t.Errorf("%s: got (%q, %q), want (%q, %q)", c.name, verb, obj, c.verb, c.obj)
		}
	}

	th := newTheme(true)
	secret := toolTitle(th, "exec_command", map[string]any{"command": "curl -H 'Authorization: sk-abcdefghijklmnop' x"}, 80)
	if strings.Contains(secret, "sk-abcdefghijklmnop") {
		t.Fatalf("a key in the arguments reached the row: %q", ansi.Strip(secret))
	}
	long := toolTitle(th, "exec_command", map[string]any{"command": strings.Repeat("a", 200)}, 30)
	if w := ansi.StringWidth(long); w > 30 {
		t.Fatalf("title is %d cells, room was 30", w)
	}
}
