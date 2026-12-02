package agent

import (
	"strings"
	"testing"

	"parrier/internal/config"
)

func TestApplyOpsecPostureCaps(t *testing.T) {
	quiet := applyOpsecPosture(config.Settings{OpsecPosture: "quiet", MaxConcurrentAgents: 4})
	if quiet.MaxConcurrentAgents != 1 {
		t.Fatalf("quiet concurrency=%d, want 1", quiet.MaxConcurrentAgents)
	}
	balanced := applyOpsecPosture(config.Settings{OpsecPosture: "balanced", MaxConcurrentAgents: 4})
	if balanced.MaxConcurrentAgents != 2 {
		t.Fatalf("balanced concurrency=%d, want 2", balanced.MaxConcurrentAgents)
	}
	loud := applyOpsecPosture(config.Settings{OpsecPosture: "loud", MaxConcurrentAgents: 2})
	if loud.MaxConcurrentAgents != 4 {
		t.Fatalf("loud concurrency=%d, want 4", loud.MaxConcurrentAgents)
	}
	loud.MaxConcurrentAgents = 99
	loud = applyOpsecPosture(loud)
	if loud.MaxConcurrentAgents != 8 {
		t.Fatalf("loud ceiling=%d, want 8", loud.MaxConcurrentAgents)
	}
}

func TestPosturePromptRequiresEscalation(t *testing.T) {
	balanced := posturePrompt("balanced")
	for _, want := range []string{"MANDATORY escalation", "testable hypothesis", "ruled_out", "impact and severity"} {
		if !strings.Contains(balanced, want) {
			t.Fatalf("balanced prompt lacks %q:\n%s", want, balanced)
		}
	}
	quiet := posturePrompt("quiet")
	if !strings.Contains(quiet, "active validation") || !strings.Contains(quiet, "Never record ruled_out") {
		t.Fatalf("quiet prompt permits passive-only testing:\n%s", quiet)
	}
	loud := posturePrompt("loud")
	if !strings.Contains(loud, "scope") || !strings.Contains(loud, "stop conditions") {
		t.Fatalf("loud prompt dropped safety limits:\n%s", loud)
	}
}
