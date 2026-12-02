package agent

import (
	"context"
	"strings"
	"testing"
	"time"
)

// nudgeOptions is the scripted fake-model harness every nudge test uses.
func nudgeOptions(t *testing.T, out *strings.Builder, serverURL string) Options {
	t.Helper()
	opts := testOptions(t, out, "https://example.com/")
	opts.Settings.Model = "deepseek/deepseek-chat"
	opts.Settings.APIKey = "test-key"
	opts.Settings.APIKeySet = true
	opts.Settings.APIBase = serverURL
	opts.Settings.Timeout = 5 * time.Second
	return opts
}

func requestMentions(script *providerScript, want string) []int {
	var hits []int
	for i := 0; i < script.requestCount(); i++ {
		if strings.Contains(script.requestJSON(i), want) {
			hits = append(hits, i)
		}
	}
	return hits
}

// (a) objective_met fires; the NEXT model request carries the convergence nudge.
func TestConvergenceNudgeAfterObjectiveMet(t *testing.T) {
	script := &providerScript{replies: []scriptReply{
		// impactReply fills the same "one extra turn before finish" slot the
		// filler coverageReply used to: a confirmed medium+ finding (recall v1)
		// now needs record_impact before finish_scan, so the slot is load-bearing
		// instead of idle, but every index this test asserts on is unchanged.
		coverageReply(), findingReply(), impactReply(), finishReply(), finalReply(),
	}}
	server := script.server(t)
	defer server.Close()

	var out strings.Builder
	opts := nudgeOptions(t, &out, server.URL)
	opts.Settings.Objective = `flag\{[^}]+\}`

	res, err := RunHeadless(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 2 || res.Reason != "finished_by_tool" {
		t.Fatalf("result=%+v", res)
	}
	if got := requestMentions(script, "Objective satisfied (finding vuln-0001)"); len(got) != 1 || got[0] != 2 {
		t.Fatalf("convergence nudge requests=%v, want [2] (turn after objective_met)", got)
	}
	// Reminder is text only: it must not finish the scan or add findings.
	body := script.requestJSON(2)
	if !strings.Contains(body, "assess the impact and severity of each finding") || strings.Contains(body, "Do not keep exploring") || strings.Contains(body, "scan completed") {
		t.Fatalf("unexpected convergence request: %s", body)
	}
	if hits := requestMentions(script, "turn limit"); len(hits) != 1 || hits[0] != 3 {
		t.Fatalf("reserve nudge requests=%v, want [3] (maxTurns=6, 3 turns left)", hits)
	}
}

// (b) approaching maxTurns injects the turn-reserve nudge without an objective.
func TestTurnReserveNudgeNearMaxTurns(t *testing.T) {
	script := &providerScript{replies: []scriptReply{
		coverageReply(), coverageReply(), coverageReply(), finishReply(), finalReply(),
	}}
	server := script.server(t)
	defer server.Close()

	var out strings.Builder
	opts := nudgeOptions(t, &out, server.URL)
	if opts.Settings.MaxTurns != 6 {
		t.Fatalf("harness maxTurns=%d, want 6", opts.Settings.MaxTurns)
	}

	res, err := RunHeadless(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 || res.Reason != "finished_by_tool" {
		t.Fatalf("result=%+v", res)
	}
	hits := requestMentions(script, "You are close to the turn limit (3 turns left")
	if len(hits) != 1 || hits[0] != 3 {
		t.Fatalf("reserve nudge requests=%v, want [3] (turn 4 of 6)", hits)
	}
	if body := script.requestJSON(3); !strings.Contains(body, "Close each open surface with a final outcome") || strings.Contains(body, "as needs_follow_up") {
		t.Fatalf("reserve nudge text missing: %s", script.requestJSON(3))
	}
	if n := requestMentions(script, "Objective satisfied"); len(n) != 0 {
		t.Fatalf("convergence nudge fired with no objective: %v", n)
	}
}

// (d) a lead that never spawns a worker gets the solo-work reminder at the
// wired threshold (8), riding the same [USER INSTRUCTION] extra-context
// mechanism as the other nudges — not a tool result.
func TestSoloWorkNudgeFiresInFullRunWhenNeverSpawned(t *testing.T) {
	replies := make([]scriptReply, 0, 10)
	for i := 0; i < 8; i++ {
		replies = append(replies, coverageReply())
	}
	replies = append(replies, finishReply(), finalReply())
	script := &providerScript{replies: replies}
	server := script.server(t)
	defer server.Close()

	var out strings.Builder
	opts := nudgeOptions(t, &out, server.URL)
	opts.Settings.MaxTurns = 20 // stay clear of the turn-reserve nudge

	res, err := RunHeadless(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 || res.Reason != "finished_by_tool" {
		t.Fatalf("result=%+v", res)
	}
	hits := requestMentions(script, "running solo for 8 turns")
	if len(hits) != 1 || hits[0] != 7 {
		t.Fatalf("solo nudge requests=%v, want [7] (turn 8 of 20)", hits)
	}
	body := script.requestJSON(7)
	if !strings.Contains(body, "spawn_agents") {
		t.Fatalf("solo nudge missing spawn_agents call-to-action: %s", body)
	}
	if !strings.Contains(body, "[USER INSTRUCTION]") {
		t.Fatalf("solo nudge did not ride the extra-context mechanism: %s", body)
	}
	// One-shot: no second occurrence in any later request.
	if n := requestMentions(script, "running solo for"); len(n) != 1 {
		t.Fatalf("solo nudge fired more than once: %v", n)
	}
}

// (c) no objective and plenty of turns: neither reminder is injected.
func TestNoNudgeWithoutObjectiveOrTurnPressure(t *testing.T) {
	script := &providerScript{replies: []scriptReply{
		coverageReply(), findingReply(), impactReply(), finishReply(), finalReply(),
	}}
	server := script.server(t)
	defer server.Close()

	var out strings.Builder
	opts := nudgeOptions(t, &out, server.URL)
	opts.Settings.MaxTurns = 40

	res, err := RunHeadless(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 2 || res.Reason != "finished_by_tool" {
		t.Fatalf("result=%+v", res)
	}
	if n := requestMentions(script, "Objective satisfied"); len(n) != 0 {
		t.Fatalf("convergence nudge fired with no objective: %v", n)
	}
	if n := requestMentions(script, "turn limit"); len(n) != 0 {
		t.Fatalf("reserve nudge fired with 40 turns: %v", n)
	}
}
