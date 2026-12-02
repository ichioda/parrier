package tools

import (
	"context"
	"testing"

	"parrier/internal/policy"
	"parrier/internal/sandbox/sandboxtest"
)

// buildNames builds one agent's tool set and returns its tool names, for
// Fix 4 (per-agent tool partitioning) assertions.
func buildNames(t *testing.T, agentName string, leadPartition bool) map[string]bool {
	t.Helper()
	ws, err := NewWorkspace(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// fakeSessionRunner (session_test.go, same package) implements
	// sandbox.SessionRunner so the Sessions:true group below actually builds
	// instead of erroring "sessions need a sandbox executor that can hold
	// containers".
	executor := &fakeSessionRunner{LocalRunner: sandboxtest.LocalRunner{Dir: ws.Root}}
	checker := policy.NewChecker(policy.Rules{})
	idStore, err := NewIdentityStore(ws.Root + "/.identities.json")
	if err != nil {
		t.Fatal(err)
	}
	// Enable every optional tool group (sessions, identities, Caido) so this
	// fixture actually builds the full tool surface leadDrop names — Sessions
	// false / Identities nil / no Caido URL would otherwise skip those groups
	// entirely and the drop/keep assertions below would be vacuous.
	built, err := Build(Config{
		Workspace: ws, Executor: executor, Checker: checker, AgentName: agentName,
		Shared: &SharedState{}, LeadPartition: leadPartition,
		Sessions:   true,
		Identities: idStore,
		Caido:      CaidoConfig{URL: "http://127.0.0.1:0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	names := make(map[string]bool, len(built))
	for _, tl := range built {
		info, err := tl.Info(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		names[info.Name] = true
	}
	return names
}

// dropListForTest mirrors leadDrop's keys, independent of iteration order.
func dropListForTest() []string {
	out := make([]string, 0, len(leadDrop))
	for name := range leadDrop {
		out = append(out, name)
	}
	return out
}

func TestBuildLeadPartitionedDropsExecutionTools(t *testing.T) {
	names := buildNames(t, "lead", true)
	for _, dropped := range dropListForTest() {
		if names[dropped] {
			t.Errorf("partitioned lead still has %q", dropped)
		}
	}
	for _, kept := range []string{"todo", "notes", "read_file", "write_file", "load_skill", "search_skills", "cve_search", "web_search"} {
		if !names[kept] {
			t.Errorf("partitioned lead lost %q (have %v)", kept, names)
		}
	}
}

func TestBuildWorkerUnaffectedByLeadPartition(t *testing.T) {
	// Any AgentName other than "lead" must keep everything regardless of
	// LeadPartition: the mask is lead-only by construction (maskLead).
	names := buildNames(t, "recon-1", true)
	for _, dropped := range dropListForTest() {
		if !names[dropped] {
			t.Errorf("worker lost %q under LeadPartition=true (have %v)", dropped, names)
		}
	}
}

func TestBuildLeadPartitionFalseKeepsEverything(t *testing.T) {
	names := buildNames(t, "lead", false)
	for _, dropped := range dropListForTest() {
		if !names[dropped] {
			t.Errorf("unpartitioned lead lost %q (have %v)", dropped, names)
		}
	}
}

// TestLeadDropDefaultsToKeep unit-tests the decision table directly: a future
// tool name absent from leadDrop must default to kept (false), per Build's
// filter contract (filterLeadTools / leadDrop's doc comment).
func TestLeadDropDefaultsToKeep(t *testing.T) {
	if leadDrop["some_future_tool_nobody_added_yet"] {
		t.Fatal("unknown tool name defaulted to dropped, want kept")
	}
}

// TestMaskLead exercises the gate function directly: lead-only, and only
// when LeadPartition is set.
func TestMaskLead(t *testing.T) {
	cases := []struct {
		agent     string
		partition bool
		want      bool
	}{
		{"lead", true, true},
		{"lead", false, false},
		{"worker", true, false},
		{"recon-1", false, false},
	}
	for _, tc := range cases {
		cfg := Config{AgentName: tc.agent, LeadPartition: tc.partition}
		if got := cfg.maskLead(); got != tc.want {
			t.Errorf("maskLead(agent=%q, partition=%v) = %v, want %v", tc.agent, tc.partition, got, tc.want)
		}
	}
}
