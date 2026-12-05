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
		{"exec_command", map[string]any{"command": "cd /workspace && mkdir -p native && ls"}, "run", "mkdir -p native && ls"},
		{"exec_command", map[string]any{"command": "cd /workspace; id -a"}, "run", "id -a"},
		{"exec_command", map[string]any{"command": "cd /workspace/app/src && grep -rn secret ."}, "run", "grep -rn secret ."},
		{"exec_command", map[string]any{"command": `cd "/workspace/sub dir" && ls`}, "run", "ls"},
		{"exec_command", map[string]any{"command": "cd /workspace"}, "run", "cd /workspace"},
		{"exec_command", map[string]any{"command": "cd /etc && ls"}, "run", "cd /etc && ls"},
		{"http_request", map[string]any{"method": "post", "url": "https://x.test/login"}, "POST", "https://x.test/login"},
		{"http_request", map[string]any{"url": "https://x.test/"}, "GET", "https://x.test/"},
		{"browser", map[string]any{"args": []any{"open", "https://target"}}, "browse", "open https://target"},
		{"browser", map[string]any{"args": []any{"snapshot", "-i"}}, "browse", "snapshot -i"},
		{"browser", map[string]any{"args": []any{"--session", "recon", "open", "https://target", "--wait"}}, "browse", "open https://target"},
		{"browser", map[string]any{"args": []string{"--session=lead", "click", "@e1", "extra"}}, "browse", "click @e1"},
		{"browser", map[string]any{"args": map[string]any{"url": "https://legacy.test"}}, "browse", "https://legacy.test"},
		{"read_file", map[string]any{"path": "/workspace/a.php"}, "read", "/workspace/a.php"},
		{"web_search", map[string]any{"query": "jwt none"}, "search web", `"jwt none"`},
		{"spawn_agents", map[string]any{"agents": []any{map[string]any{"name": "recon"}, map[string]any{"name": "exploit"}}}, "spawn agents", "recon, exploit"},
		{"frida_spawn_hook", map[string]any{"package": "com.bank"}, "frida spawn hook", "com.bank"},
		{"frida_script", map[string]any{"mode": "unpin"}, "frida script", "unpin"},
		{"frida_script", map[string]any{"mode": "trace", "pattern": "*MainActivity!verify*"}, "frida script", "trace *MainActivity!verify*"},
		{"frida_search", map[string]any{"query": "ssl pinning"}, "search frida", `"ssl pinning"`},
		{"frida_api_doc", map[string]any{"name": "NativeCallback"}, "frida doc", "NativeCallback"},
		{"frida_get_script", map[string]any{"id": "codeshare-123"}, "read frida script", "codeshare-123"},
		{"wait_for_workers", nil, "wait for workers", ""},
		{"record_lead", map[string]any{"title": "Potential SSRF"}, "record lead", "Potential SSRF"},
		{"confirm_finding", map[string]any{"id": "vuln-0001"}, "confirm finding", "vuln-0001"},
		{"record_impact", map[string]any{"finding_id": "vuln-0002", "status": "proven"}, "record impact", "vuln-0002"},
		{"pursue_finding", map[string]any{"finding_id": "vuln-0003"}, "pursue finding", "vuln-0003"},
		{"validate_finding", map[string]any{"finding_id": "vuln-0004"}, "validate finding", "vuln-0004"},
		{"chain_propose", nil, "propose chains", ""},
		{"compare_identities", map[string]any{"url": "https://api.test/orders/1"}, "compare identities", "https://api.test/orders/1"},
		{"identity_replay", map[string]any{"url": "https://api.test/me"}, "replay identity", "https://api.test/me"},
		{"probe_sqli", map[string]any{"url": "https://api.test/search"}, "probe sqli", "https://api.test/search"},
		{"probe_business_logic", map[string]any{"flow": "checkout"}, "probe business logic", "checkout"},
		{"recon_crawl", map[string]any{"url": "https://app.test"}, "recon crawl", "https://app.test"},
		{"recon_openapi", map[string]any{"url": "https://app.test/openapi.json"}, "recon openapi", "https://app.test/openapi.json"},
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
	browse := ansi.Strip(toolTitle(th, "browser", map[string]any{"args": []any{"open", "https://target"}}, 60))
	if browse != "browse  open https://target" {
		t.Fatalf("browser title = %q, want %q", browse, "browse  open https://target")
	}
	secret := toolTitle(th, "exec_command", map[string]any{"command": "curl -H 'Authorization: sk-abcdefghijklmnop' x"}, 80)
	if strings.Contains(secret, "sk-abcdefghijklmnop") {
		t.Fatalf("a key in the arguments reached the row: %q", ansi.Strip(secret))
	}
	long := toolTitle(th, "exec_command", map[string]any{"command": strings.Repeat("a", 200)}, 30)
	if w := ansi.StringWidth(long); w > 30 {
		t.Fatalf("title is %d cells, room was 30", w)
	}
}
