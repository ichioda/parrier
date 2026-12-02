package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"parrier/internal/config"
)

// hasScriptedTool reports whether the i-th providerScript request's "tools"
// array (the OpenAI-shaped function list sent to the model) names toolName.
func hasScriptedTool(t *testing.T, script *providerScript, i int, toolName string) bool {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal([]byte(script.requestJSON(i)), &body); err != nil {
		t.Fatal(err)
	}
	tools, _ := body["tools"].([]any)
	for _, tl := range tools {
		m, _ := tl.(map[string]any)
		if m["type"] != "function" {
			continue
		}
		fn, _ := m["function"].(map[string]any)
		if fn["name"] == toolName {
			return true
		}
	}
	return false
}

// leadPartitionOptions wires a scripted provider through RunHeadless at the
// given effort, with any env/explicit override applied, far enough to send
// the lead's first request (one record_coverage round-trip, then finish) so
// the tools array on that first request reflects whatever tools.Build (via
// run.go's leadPartitioned wiring) actually handed the lead.
func leadPartitionOptions(t *testing.T, out *strings.Builder, serverURL string, effort config.Effort, override *bool) Options {
	t.Helper()
	opts := testOptions(t, out, "https://example.com/")
	opts.Settings.Effort = effort
	opts.Settings.LeadPartition = override
	opts.Settings.Model = "deepseek/deepseek-chat"
	opts.Settings.APIKey = "test-key"
	opts.Settings.APIKeySet = true
	opts.Settings.APIBase = serverURL
	opts.Settings.Timeout = 5 * time.Second
	return opts
}

func TestLeadPartitionStandardEffortDropsExecCommand(t *testing.T) {
	script := &providerScript{replies: []scriptReply{coverageReply(), finishReply(), finalReply()}}
	server := script.server(t)
	defer server.Close()

	var out strings.Builder
	opts := leadPartitionOptions(t, &out, server.URL, config.EffortStandard, nil)
	res, err := RunHeadless(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 || res.Reason != "finished_by_tool" {
		t.Fatalf("result=%+v", res)
	}
	if hasScriptedTool(t, script, 0, "exec_command") {
		t.Fatalf("standard-effort lead still has exec_command: %s", script.requestJSON(0))
	}
	if !hasScriptedTool(t, script, 0, "spawn_agents") {
		t.Fatalf("standard-effort lead missing spawn_agents: %s", script.requestJSON(0))
	}
	if !hasScriptedTool(t, script, 0, "record_finding") {
		t.Fatalf("standard-effort lead missing record_finding: %s", script.requestJSON(0))
	}
}

func TestLeadPartitionLiteEffortKeepsExecCommand(t *testing.T) {
	script := &providerScript{replies: []scriptReply{coverageReply(), finishReply(), finalReply()}}
	server := script.server(t)
	defer server.Close()

	var out strings.Builder
	opts := leadPartitionOptions(t, &out, server.URL, config.EffortLite, nil)
	res, err := RunHeadless(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 || res.Reason != "finished_by_tool" {
		t.Fatalf("result=%+v", res)
	}
	if !hasScriptedTool(t, script, 0, "exec_command") {
		t.Fatalf("lite-effort lead lost exec_command: %s", script.requestJSON(0))
	}
}

func TestLeadPartitionEnvOverrideForcesOnUnderLite(t *testing.T) {
	script := &providerScript{replies: []scriptReply{coverageReply(), finishReply(), finalReply()}}
	server := script.server(t)
	defer server.Close()

	var out strings.Builder
	on := true
	opts := leadPartitionOptions(t, &out, server.URL, config.EffortLite, &on)
	res, err := RunHeadless(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 || res.Reason != "finished_by_tool" {
		t.Fatalf("result=%+v", res)
	}
	if hasScriptedTool(t, script, 0, "exec_command") {
		t.Fatalf("explicit override did not force partitioning on under lite: %s", script.requestJSON(0))
	}
}

func TestLeadPartitionEnvOverrideForcesOffUnderDeep(t *testing.T) {
	script := &providerScript{replies: []scriptReply{coverageReply(), finishReply(), finalReply()}}
	server := script.server(t)
	defer server.Close()

	var out strings.Builder
	off := false
	opts := leadPartitionOptions(t, &out, server.URL, config.EffortHigh, &off)
	res, err := RunHeadless(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 || res.Reason != "finished_by_tool" {
		t.Fatalf("result=%+v", res)
	}
	if !hasScriptedTool(t, script, 0, "exec_command") {
		t.Fatalf("explicit override did not force partitioning off under deep: %s", script.requestJSON(0))
	}
}

func TestLeadPartitionControlMessageStatesMode(t *testing.T) {
	cases := []struct {
		name   string
		effort config.Effort
		want   string
	}{
		{"standard-on", config.EffortStandard, "lead tool partition: on"},
		{"lite-off", config.EffortLite, "lead tool partition: off"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			script := &providerScript{replies: []scriptReply{coverageReply(), finishReply(), finalReply()}}
			server := script.server(t)
			defer server.Close()
			var out strings.Builder
			opts := leadPartitionOptions(t, &out, server.URL, tc.effort, nil)
			if _, err := RunHeadless(context.Background(), opts); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), tc.want) {
				t.Fatalf("missing control message %q in events:\n%s", tc.want, out.String())
			}
		})
	}
}

// TestSeedQueryNamesRecon pins the partitioned seed-query wording: under
// standard/deep effort the lead's first turn must name the recon worker as
// the first delegation step, since it has no recon_* tools of its own (see
// prompt.go's leadPartition branch and tools.leadDrop).
func TestSeedQueryNamesReconWorkerFirstUnderPartitioning(t *testing.T) {
	script := &providerScript{replies: []scriptReply{coverageReply(), finishReply(), finalReply()}}
	server := script.server(t)
	defer server.Close()

	var out strings.Builder
	opts := leadPartitionOptions(t, &out, server.URL, config.EffortStandard, nil)
	if _, err := RunHeadless(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	first := script.requestJSON(0)
	for _, want := range []string{"spawn the recon worker first", "You cannot execute tests yourself"} {
		if !strings.Contains(first, want) {
			t.Fatalf("partitioned seed query missing %q: %s", want, first)
		}
	}
}

// TestSystemPromptPartitionedDropsSoloReconLicense is the prompt-only
// (no HTTP round trip) check that the "you MAY run a quick first-pass
// recon_crawl/... yourself" bullet is gone under partitioning, and present
// when not partitioned.
func TestSystemPromptPartitionedDropsSoloReconLicense(t *testing.T) {
	target := NormalizeForTest(t, "https://example.com/")
	unpartitioned := systemPrompt(target, "deep", "", "", "balanced", false)
	if !strings.Contains(unpartitioned, "You MAY run a quick first-pass recon_crawl") {
		t.Fatalf("lite/unpartitioned prompt lost the solo-recon license:\n%s", unpartitioned)
	}
	partitioned := systemPrompt(target, "deep", "", "", "balanced", true)
	if strings.Contains(partitioned, "You MAY run a quick first-pass recon_crawl") {
		t.Fatalf("partitioned prompt still licenses solo recon:\n%s", partitioned)
	}
	if !strings.Contains(partitioned, "You hold NO execution tools") {
		t.Fatalf("partitioned prompt missing the no-execution-tools statement:\n%s", partitioned)
	}
}
