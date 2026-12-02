package agent

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestInstructionSeedsFirstLeadTurn(t *testing.T) {
	script := &providerScript{replies: []scriptReply{coverageReply(), finishReply(), finalReply()}}
	server := script.server(t)
	defer server.Close()

	var out strings.Builder
	opts := testOptions(t, &out, "https://example.com/")
	opts.Instruction = "Focus only on /admin and never touch /billing."
	opts.Settings.Model = "deepseek/deepseek-chat"
	opts.Settings.APIKey = "test-key"
	opts.Settings.APIKeySet = true
	opts.Settings.APIBase = server.URL
	opts.Settings.Timeout = 5 * time.Second

	res, err := RunHeadless(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 || res.Reason != "finished_by_tool" {
		t.Fatalf("result=%+v", res)
	}
	first := script.requestJSON(0)
	for _, want := range []string{"Focus only on /admin and never touch /billing.", "authoritative scope and focus"} {
		if !strings.Contains(first, want) {
			t.Fatalf("first lead request missing %q: %s", want, first)
		}
	}
}

// The fresh-run seed query used to never mention delegation at all, which was
// one of the root causes of a lead running 30+ turns solo. Both the plain and
// subdomain-scope variants append the same delegateImperative constant, so
// pinning it on the subdomain variant (the one every "https://host/" target
// in this package exercises) covers both.
func TestSeedQueryNamesDelegation(t *testing.T) {
	script := &providerScript{replies: []scriptReply{coverageReply(), finishReply(), finalReply()}}
	server := script.server(t)
	defer server.Close()

	var out strings.Builder
	opts := testOptions(t, &out, "https://example.com/") // hostOf != "": subdomain-variant branch
	opts.Settings.Model = "deepseek/deepseek-chat"
	opts.Settings.APIKey = "test-key"
	opts.Settings.APIKeySet = true
	opts.Settings.APIBase = server.URL
	opts.Settings.Timeout = 5 * time.Second

	res, err := RunHeadless(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 || res.Reason != "finished_by_tool" {
		t.Fatalf("result=%+v", res)
	}
	first := script.requestJSON(0)
	for _, want := range []string{"every subdomain under it", "Delegate:", "spawn role workers for independent tracks"} {
		if !strings.Contains(first, want) {
			t.Fatalf("first lead request missing %q: %s", want, first)
		}
	}
}

func TestInstructionLengthIsRejectedBeforeModelCall(t *testing.T) {
	var out strings.Builder
	opts := testOptions(t, &out, "https://example.com/")
	opts.Instruction = strings.Repeat("x", 200_001)
	res, err := RunHeadless(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 1 || res.Reason != "config_error" {
		t.Fatalf("result=%+v", res)
	}
}
