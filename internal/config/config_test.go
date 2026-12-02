package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func mapEnv(values map[string]string) Env {
	return func(key string) string { return values[key] }
}

func TestEnvAliasPrecedence(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"env wins", map[string]string{"PARRIER_MODEL": "parrier/m"}, "parrier/m"},
		{"empty is unset", map[string]string{"PARRIER_MODEL": "  "}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, err := Load(mapEnv(tc.env))
			if err != nil {
				t.Fatal(err)
			}
			if s.Model != tc.want {
				t.Fatalf("model=%q want %q", s.Model, tc.want)
			}
		})
	}
}

func TestKeyAndBaseAliases(t *testing.T) {
	s, err := Load(mapEnv(map[string]string{
		"LLM_API_KEY":     "k1",
		"OPENAI_BASE_URL": "http://localhost:1234/v1",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if s.APIKey != "k1" || !s.APIKeySet {
		t.Fatalf("key=%q set=%v", s.APIKey, s.APIKeySet)
	}
	if s.APIBase != "http://localhost:1234/v1" {
		t.Fatalf("base=%q", s.APIBase)
	}
}

func TestJSONConfigIsOverriddenByEnv(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	body := `{"env":{"PARRIER_MODEL":"file/model","LLM_API_KEY":"file-key","PARRIER_MAX_TURNS":"7"}}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	s, err := Load(mapEnv(map[string]string{"PARRIER_CONFIG": path, "PARRIER_MODEL": "env/model"}))
	if err != nil {
		t.Fatal(err)
	}
	if s.Model != "env/model" {
		t.Fatalf("env should win, got %q", s.Model)
	}
	if s.APIKey != "file-key" {
		t.Fatalf("file key not used, got %q", s.APIKey)
	}
	if s.MaxTurns != 7 {
		t.Fatalf("file max turns not used, got %d", s.MaxTurns)
	}
}

func TestMalformedConfigFailsLoud(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(`{"env":`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(mapEnv(map[string]string{"PARRIER_CONFIG": path})); err == nil {
		t.Fatal("want error for malformed explicit config")
	}
}

func TestMissingDefaultConfigIsFine(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("USERPROFILE", t.TempDir())
	s, err := Load(mapEnv(nil))
	if err != nil {
		t.Fatal(err)
	}
	if s.Model != "" || s.Timeout != 300*time.Second || s.StaleAfter != 300*time.Second || s.StaleCheckInterval != 5*time.Second {
		t.Fatalf("unexpected defaults: %+v", s)
	}
}

func TestDefaultsAndEffortPresets(t *testing.T) {
	s, err := Load(mapEnv(nil))
	if err != nil {
		t.Fatal(err)
	}
	s.ApplyEffort(EffortLite)
	if s.MaxTurns != 50 || s.BudgetUSD != 5 || s.Effort != EffortLite {
		t.Fatalf("lite preset: %+v", s)
	}
	if got := Preset(EffortHigh); got.MaxTurns != 1000 || got.BudgetUSD != 120 {
		t.Fatalf("high preset: %+v", got)
	}
	// Explicit values survive ApplyEffort.
	s2 := Settings{MaxTurns: 3, BudgetUSD: 1.5}
	s2.ApplyEffort(EffortHigh)
	if s2.MaxTurns != 3 || s2.BudgetUSD != 1.5 {
		t.Fatalf("explicit values overridden: %+v", s2)
	}
}

func TestExtraHeadersAndInvalidNumbers(t *testing.T) {
	s, err := Load(mapEnv(map[string]string{"LLM_EXTRA_HEADERS": `{"X-Title":"parrier"}`}))
	if err != nil {
		t.Fatal(err)
	}
	if s.ExtraHeaders["X-Title"] != "parrier" {
		t.Fatalf("headers: %+v", s.ExtraHeaders)
	}
	if _, err := Load(mapEnv(map[string]string{"PARRIER_MAX_TURNS": "ten"})); err == nil {
		t.Fatal("want error for invalid max turns")
	}
	if _, err := Load(mapEnv(map[string]string{"LLM_TIMEOUT": "soon"})); err == nil {
		t.Fatal("want error for invalid timeout")
	}
}

func TestObjectiveStaleAndPricingConfig(t *testing.T) {
	s, err := Load(mapEnv(map[string]string{
		"PARRIER_OBJECTIVE":                   `flag\{[^}]+\}`,
		"PARRIER_STALE_AFTER":                 "45s",
		"PARRIER_STALE_INTERVAL":              "250ms",
		"PARRIER_PRICING":                     `{"deepseek/deepseek-chat":{"input_per_mtok":0.27}}`,
		"PARRIER_PRICE_INPUT_PER_MTOK":        "0.5",
		"PARRIER_PRICE_CACHED_INPUT_PER_MTOK": "0",
		"PARRIER_PRICE_OUTPUT_PER_MTOK":       "1.25",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if s.Objective != `flag\{[^}]+\}` {
		t.Fatalf("objective=%q", s.Objective)
	}
	if s.StaleAfter != 45*time.Second || s.StaleCheckInterval != 250*time.Millisecond {
		t.Fatalf("stale=%v/%v", s.StaleAfter, s.StaleCheckInterval)
	}
	if s.PricingJSON == "" || s.PriceInputPerMTok == nil || *s.PriceInputPerMTok != 0.5 ||
		s.PriceCachedInputPerMTok == nil || *s.PriceCachedInputPerMTok != 0 ||
		s.PriceOutputPerMTok == nil || *s.PriceOutputPerMTok != 1.25 {
		t.Fatalf("pricing=%+v", s)
	}
}

func TestStaleSecondsAlias(t *testing.T) {
	s, err := Load(mapEnv(map[string]string{"PARRIER_STALE_AFTER_SECS": "12"}))
	if err != nil {
		t.Fatal(err)
	}
	if s.StaleAfter != 12*time.Second {
		t.Fatalf("stale=%v", s.StaleAfter)
	}
}

func TestInvalidConfigValuesFailLoud(t *testing.T) {
	cases := []map[string]string{
		{"PARRIER_STALE_AFTER": "nope"},
		{"PARRIER_STALE_AFTER": "0s"},
		{"PARRIER_STALE_INTERVAL": "-1s"},
		{"PARRIER_PRICE_INPUT_PER_MTOK": "-1"},
		{"PARRIER_PRICE_OUTPUT_PER_MTOK": "NaN"},
		{"PARRIER_STALE_AFTER_SECS": "x"},
	}
	for _, env := range cases {
		if _, err := Load(mapEnv(env)); err == nil {
			t.Errorf("want error for %v", env)
		}
	}
}

func TestJSONConfigNestedPricingObject(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	body := `{"env":{
		"PARRIER_MODEL":"deepseek/deepseek-chat",
		"PARRIER_PRICING":{"deepseek/deepseek-chat":{"input_per_mtok":0.1,"cached_input_per_mtok":0.01,"output_per_mtok":0.2}}
	}}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Load(mapEnv(map[string]string{"PARRIER_CONFIG": path}))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(s.PricingJSON, "input_per_mtok") {
		t.Fatalf("pricing JSON=%q", s.PricingJSON)
	}
}

func TestJSONConfigCarriesObjectiveAndPricing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	body := `{"env":{
		"PARRIER_MODEL":"deepseek/deepseek-chat",
		"PARRIER_OBJECTIVE":"flag\\{[^}]+\\}",
		"PARRIER_PRICING":"{\"deepseek/deepseek-chat\":{\"input_per_mtok\":0.1,\"cached_input_per_mtok\":0.01,\"output_per_mtok\":0.2}}",
		"PARRIER_STALE_AFTER":"9s"
	}}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Load(mapEnv(map[string]string{"PARRIER_CONFIG": path}))
	if err != nil {
		t.Fatal(err)
	}
	if s.Objective == "" || s.PricingJSON == "" || s.StaleAfter != 9*time.Second {
		t.Fatalf("settings=%+v", s)
	}
}

func TestSandboxToolsAndGraphConfig(t *testing.T) {
	s, err := Load(mapEnv(map[string]string{
		"PARRIER_SANDBOX":               "docker",
		"PARRIER_HOST_RUNS_DIR":         `C:\parrier\runs`,
		"PARRIER_HOST_TARGETS_DIR":      "/srv/targets",
		"PARRIER_SANDBOX_IMAGE":         "img:test",
		"PARRIER_SANDBOX_CPUS":          "1.5",
		"PARRIER_SANDBOX_MEMORY":        "512m",
		"PARRIER_SANDBOX_PIDS":          "64",
		"PARRIER_SANDBOX_TIMEOUT":       "90s",
		"PARRIER_SANDBOX_NETWORK":       "none",
		"PARRIER_SANDBOX_CAP_ADD":       "NET_RAW,NET_ADMIN",
		"PARRIER_WORKER_MODEL":          "deepseek/deepseek-reasoner",
		"WORKER_LLM_API_KEY":            "wk",
		"WORKER_LLM_API_BASE":           "http://worker/v1",
		"PARRIER_MAX_TOTAL_AGENTS":      "7",
		"PARRIER_MAX_AGENT_DEPTH":       "1",
		"PARRIER_MAX_CONCURRENT_AGENTS": "3",
		"PARRIER_MAX_CHILD_TURNS":       "11",
		"PARRIER_HTTP_PROXY":            "http://proxy:8080",
		"PARRIER_CVE_LOOKUP":            "off",
		"PARRIER_CVE_LOOKUP_URL":        "http://cve.local",
		"PARRIER_BROWSER_BIN":           "/opt/agent-browser",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if s.HostRunsDir != "C:/parrier/runs" || s.HostTargetsDir != "/srv/targets" || s.SandboxImage != "img:test" || s.SandboxCPUs != 1.5 || s.SandboxMemory != "512m" ||
		s.SandboxPIDs != 64 || s.SandboxTimeout != 90*time.Second || s.SandboxNetwork != "none" ||
		len(s.SandboxCapAdd) != 2 {
		t.Fatalf("sandbox=%+v", s)
	}
	if s.WorkerModel == "" || !s.WorkerAPIKeySet || s.WorkerAPIBase != "http://worker/v1" ||
		s.MaxTotalAgents != 7 || s.MaxAgentDepth != 1 || s.MaxConcurrentAgents != 3 || s.MaxChildTurns != 11 {
		t.Fatalf("graph=%+v", s)
	}
	if s.HTTPProxy != "http://proxy:8080" || s.CVEEnabled || s.CVEBaseURL != "http://cve.local" || s.BrowserBinary != "/opt/agent-browser" {
		t.Fatalf("integrations=%+v", s)
	}
}

// TestHostExecutionIsRemoved: the only accepted sandbox backend is docker, and
// the host backend must fail loudly instead of silently running on the host.
func TestHostExecutionIsRemoved(t *testing.T) {
	if _, err := Load(mapEnv(map[string]string{"PARRIER_SANDBOX": "host"})); err == nil {
		t.Fatal("PARRIER_SANDBOX=host must be rejected")
	}
	if _, err := Load(mapEnv(map[string]string{"PARRIER_SANDBOX": "docker"})); err != nil {
		t.Fatalf("PARRIER_SANDBOX=docker: %v", err)
	}
}

func TestSandboxDefaults(t *testing.T) {
	s, err := Load(mapEnv(nil))
	if err != nil {
		t.Fatal(err)
	}
	if s.SandboxNetwork != "parrier-sandbox-egress" || s.SandboxImage == "" || s.MaxTotalAgents != 10 ||
		s.MaxConcurrentAgents != 4 || s.MaxChildTurns != 0 ||
		!s.CVEEnabled || s.BrowserBinary != "agent-browser" {
		t.Fatalf("defaults=%+v", s)
	}
}

func TestEventSinkAndIntegrationSettings(t *testing.T) {
	s, err := Load(mapEnv(map[string]string{
		"PARRIER_EVENT_SINK":  "file",
		"PARRIER_CAIDO_URL":   "http://127.0.0.1:48080/",
		"PARRIER_CAIDO_TOKEN": "tok",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if s.EventSink != "file" || s.CaidoURL != "http://127.0.0.1:48080" || s.CaidoToken != "tok" {
		t.Fatalf("settings=%+v", s)
	}
	if _, err := Load(mapEnv(map[string]string{"PARRIER_EVENT_SINK": "socket"})); err == nil {
		t.Fatal("invalid event sink accepted")
	}
	if s, _ := Load(mapEnv(nil)); !s.Compaction {
		t.Fatal("compaction should default on")
	}
	if s, _ := Load(mapEnv(map[string]string{"PARRIER_COMPACTION": "off"})); s.Compaction {
		t.Fatal("compaction off ignored")
	}
}

func TestSearchSettings(t *testing.T) {
	s, err := Load(mapEnv(map[string]string{
		"PARRIER_SEARCH_PROVIDER":    "Brave",
		"PARRIER_SEARCH_API_KEY":     "search-key",
		"PARRIER_SEARCH_URL":         "http://127.0.0.1:9/res/v1/web/search/",
		"PARRIER_SEARCH_TIMEOUT":     "5s",
		"PARRIER_SEARCH_MAX_RESULTS": "7",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if s.SearchProvider != "brave" || s.SearchAPIKey != "search-key" ||
		s.SearchURL != "http://127.0.0.1:9/res/v1/web/search" || s.SearchTimeout != 5*time.Second || s.SearchMaxResults != 7 {
		t.Fatalf("search=%+v", s)
	}

	invalid := []map[string]string{
		{"PARRIER_SEARCH_TIMEOUT": "soon"},
		{"PARRIER_SEARCH_MAX_RESULTS": "11"},
	}
	for _, env := range invalid {
		if _, err := Load(mapEnv(env)); err == nil {
			t.Fatalf("invalid env accepted: %v", env)
		}
	}
}

func TestSearchProviderResolution(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfgPath, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := func(extra map[string]string) Env {
		values := map[string]string{"PARRIER_CONFIG": cfgPath}
		for key, value := range extra {
			values[key] = value
		}
		return mapEnv(values)
	}

	keyless, err := Load(env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if keyless.SearchProvider != "duckduckgo" || keyless.SearchURL != "https://html.duckduckgo.com/html/" {
		t.Fatalf("keyless default search=%+v", keyless)
	}

	keyed, err := Load(env(map[string]string{"BRAVE_API_KEY": "k"}))
	if err != nil {
		t.Fatal(err)
	}
	if keyed.SearchProvider != "brave" || keyed.SearchURL != "https://api.search.brave.com/res/v1/web/search" {
		t.Fatalf("keyed default search=%+v", keyed)
	}

	explicit, err := Load(env(map[string]string{"PARRIER_SEARCH_PROVIDER": "duckduckgo", "PARRIER_SEARCH_API_KEY": "k"}))
	if err != nil {
		t.Fatal(err)
	}
	if explicit.SearchProvider != "duckduckgo" || explicit.SearchURL != "https://html.duckduckgo.com/html/" {
		t.Fatalf("explicit provider search=%+v", explicit)
	}
}

func TestProtocolConfig(t *testing.T) {
	if s, err := Load(mapEnv(map[string]string{"PARRIER_MODEL": "kimi/kimi-k2"})); err != nil {
		t.Fatal(err)
	} else if s.Protocol != "" {
		t.Fatalf("default protocol=%q, want empty (auto-detect)", s.Protocol)
	}
	s, err := Load(mapEnv(map[string]string{"PARRIER_MODEL": "kimi/kimi-k2", "PARRIER_PROTOCOL": " Anthropic "}))
	if err != nil {
		t.Fatal(err)
	}
	if s.Protocol != "anthropic" {
		t.Fatalf("protocol=%q", s.Protocol)
	}
	if _, err := Load(mapEnv(map[string]string{"PARRIER_PROTOCOL": "grpc"})); err == nil {
		t.Fatal("unknown protocol should fail loudly")
	}
}

func TestHarnessToggles(t *testing.T) {
	get := func(env map[string]string) Settings {
		t.Helper()
		env["PARRIER_CONFIG"] = filepath.Join(t.TempDir(), "none.json")
		os.WriteFile(env["PARRIER_CONFIG"], []byte(`{}`), 0o600)
		s, err := Load(mapEnv(env))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	d := get(map[string]string{})
	if !d.StateBlock || !d.LoopDetect || !d.RequireReview || d.Sessions || d.ToolMask || d.Lessons {
		t.Fatalf("defaults wrong: %+v", d)
	}
	o := get(map[string]string{
		"PARRIER_STATE_BLOCK": "off", "PARRIER_LOOP_DETECT": "0", "PARRIER_REQUIRE_REVIEW": "false",
		"PARRIER_SESSIONS": "1", "PARRIER_TOOL_MASK": "true", "PARRIER_LESSONS": "on",
	})
	if o.StateBlock || o.LoopDetect || o.RequireReview || !o.Sessions || !o.ToolMask || !o.Lessons {
		t.Fatalf("overrides wrong: %+v", o)
	}
}

func TestStreamToggle(t *testing.T) {
	get := func(env map[string]string) Settings {
		t.Helper()
		env["PARRIER_CONFIG"] = filepath.Join(t.TempDir(), "none.json")
		os.WriteFile(env["PARRIER_CONFIG"], []byte(`{}`), 0o600)
		s, err := Load(mapEnv(env))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if d := get(map[string]string{}); !d.Stream {
		t.Fatal("streaming should default on")
	}
	for _, v := range []string{"0", "off", "false"} {
		if s := get(map[string]string{"PARRIER_STREAM": v}); s.Stream {
			t.Fatalf("PARRIER_STREAM=%s should disable streaming", v)
		}
	}
}

func TestLeadPartitionEnvOverride(t *testing.T) {
	// nil (unset) means auto-by-effort; run.go decides. PARRIER_LEAD_PARTITION
	// pins it either way regardless of effort.
	d, err := Load(mapEnv(map[string]string{}))
	if err != nil {
		t.Fatal(err)
	}
	if d.LeadPartition != nil {
		t.Fatalf("default LeadPartition = %v, want nil (auto)", *d.LeadPartition)
	}
	on, err := Load(mapEnv(map[string]string{"PARRIER_LEAD_PARTITION": "1"}))
	if err != nil {
		t.Fatal(err)
	}
	if on.LeadPartition == nil || !*on.LeadPartition {
		t.Fatalf("PARRIER_LEAD_PARTITION=1 -> %v, want true", on.LeadPartition)
	}
	off, err := Load(mapEnv(map[string]string{"PARRIER_LEAD_PARTITION": "0"}))
	if err != nil {
		t.Fatal(err)
	}
	if off.LeadPartition == nil || *off.LeadPartition {
		t.Fatalf("PARRIER_LEAD_PARTITION=0 -> %v, want false", off.LeadPartition)
	}
}

func TestDeviceAddrs(t *testing.T) {
	s, err := Load(mapEnv(map[string]string{"PARRIER_DEVICE_ADDR": " host.docker.internal:5555, 10.0.0.2:5556 ,"}))
	if err != nil {
		t.Fatal(err)
	}
	if len(s.DeviceAddrs) != 2 || s.DeviceAddrs[0] != "host.docker.internal:5555" || s.DeviceAddrs[1] != "10.0.0.2:5556" {
		t.Fatalf("addrs=%v", s.DeviceAddrs)
	}
	if s, _ := Load(mapEnv(nil)); len(s.DeviceAddrs) != 0 {
		t.Fatalf("empty must be off: %v", s.DeviceAddrs)
	}
	for _, bad := range []string{"tcp://h:5555", "h", "h:", ":5555", "h:abc", "h:0", "h:70000", "h:5555/x"} {
		if _, err := Load(mapEnv(map[string]string{"PARRIER_DEVICE_ADDR": bad})); err == nil || !strings.Contains(err.Error(), "PARRIER_DEVICE_ADDR") {
			t.Fatalf("%q: want error, got %v", bad, err)
		}
	}
}
