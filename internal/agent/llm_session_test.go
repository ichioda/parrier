package agent

import (
	"testing"
)

// TestLLMSessionIDFallsBackToRunName pins the OpenCode routing identity: the
// run name is the conversation, every lead/worker/reviewer request in it shares
// one bucket, and an explicit operator value wins.
func TestLLMSessionIDFallsBackToRunName(t *testing.T) {
	if got := llmSessionID("", "tui-example-13ffd4"); got != "tui-example-13ffd4" {
		t.Fatalf("session id = %q, want the run name", got)
	}
	if got := llmSessionID("pinned-by-operator", "run-x"); got != "pinned-by-operator" {
		t.Fatalf("explicit session id ignored: %q", got)
	}
	if got := llmSessionID("  ", "run-x"); got != "run-x" {
		t.Fatalf("blank override must fall back: %q", got)
	}
}

// TestLLMUserAgentCarriesVersion keeps the OpenCode client identification
// honest: a first-party name with the binary's version, not a generic SDK name.
func TestLLMUserAgentCarriesVersion(t *testing.T) {
	if got := llmUserAgent(); got != "parrier/"+Version {
		t.Fatalf("user agent = %q", got)
	}
}
