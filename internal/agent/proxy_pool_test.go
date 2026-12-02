package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"parrier/internal/config"
	"parrier/internal/proxy"
)

func TestProxyPoolRunAdvertisesFreshToolToLeadAndWorker(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proxies.json")
	data, _ := json.Marshal(map[string]any{"proxies": []proxy.Entry{{ID: "p1", URL: "http://127.0.0.1:8080", Healthy: true, Tested: true}}})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	script := &routingProvider{queues: map[string][]scriptReply{
		"lead": {
			{tools: []scriptTool{{id: "spawn", name: "spawn_agents", args: `{"agents":[{"role":"recon","task":"map the target"}]}`}}},
			{tools: []scriptTool{{id: "call", name: "recon", args: `{"request":"map the target"}`}}},
			{content: "done"},
		},
		"worker": {{tools: []scriptTool{{id: "wfin", name: "agent_finish", args: `{"summary":"mapped it","success":true}`}}}},
	}}
	server := script.server(t)
	defer server.Close()

	var out strings.Builder
	opts := pricedOptions(t, &out, server.URL, 0)
	opts.Settings.ProxyPoolPath = path
	opts.Settings.MaxTotalAgents = 10
	opts.Settings.MaxAgentDepth = 2
	opts.Settings.MaxConcurrentAgents = 4
	opts.Settings.MaxChildTurns = 10
	if _, err := RunHeadless(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"lead", "worker"} {
		reqs := script.roleRequests(role)
		if len(reqs) == 0 {
			t.Fatalf("%s never called the model", role)
		}
		body, _ := json.Marshal(reqs[0].body)
		if !strings.Contains(string(body), `"name":"get_fresh_proxy"`) {
			t.Fatalf("%s did not receive the shared proxy tool: %s", role, body)
		}
	}
}

func TestProxyPoolConfigLoadsPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proxies.json")
	settings, err := config.Load(func(key string) string {
		if key == "PARRIER_PROXY_POOL" {
			return path
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	if settings.ProxyPoolPath != path {
		t.Fatalf("ProxyPoolPath=%q want %q", settings.ProxyPoolPath, path)
	}
}
