package agent

import (
	"strings"
	"testing"

	"parrier/internal/report"
)

// The lead must be told it leads a team: without an explicit delegation rule
// the model works solo and the operator's agent rail stays empty.
func TestSystemPromptPushesDelegation(t *testing.T) {
	p := systemPrompt(report.TargetInfo{Original: "example.com", Type: "web"}, "deep", "", "", "balanced", false)
	for _, want := range []string{"spawn_agents", "list_agents", "Delegate"} {
		if !strings.Contains(p, want) {
			t.Fatalf("prompt missing %q:\n%s", want, p)
		}
	}
}

// The old delegation bullet had a self-assessed, indefinitely deferrable
// precondition ("mapped enough"). The fix needs a concrete numeric trigger
// the lead cannot argue around.
func TestSystemPromptDelegationHasConcreteNumericTrigger(t *testing.T) {
	p := systemPrompt(report.TargetInfo{Original: "example.com", Type: "web"}, "deep", "", "", "balanced", false)
	if !strings.Contains(p, "mandatory") {
		t.Fatalf("delegation bullet does not state it is mandatory:\n%s", p)
	}
	if !strings.Contains(p, "2 or more open independent tracks") {
		t.Fatalf("delegation bullet missing concrete numeric trigger:\n%s", p)
	}
	if !strings.Contains(p, "spawn_agents") {
		t.Fatalf("delegation bullet missing spawn_agents:\n%s", p)
	}
}

// The recon bullet used to say "Before spawning workers, run recon_crawl/...
// yourself", which contradicts the delegation bullet by telling the lead to
// do a whole track itself first. It must now only license a quick seeding
// pass and explicitly hand deeper recon to a worker.
func TestSystemPromptReconBulletDoesNotForbidSpawning(t *testing.T) {
	p := systemPrompt(report.TargetInfo{Original: "example.com", Type: "web"}, "deep", "", "", "balanced", false)
	if strings.Contains(p, "Before spawning workers, run recon_crawl") {
		t.Fatalf("recon bullet still tells the lead to run recon itself before spawning:\n%s", p)
	}
	if !strings.Contains(p, "hand deeper recon to the recon worker") {
		t.Fatalf("recon bullet does not hand off deeper recon to a worker:\n%s", p)
	}
	if !strings.Contains(p, "record_coverage") {
		t.Fatalf("recon bullet lost the coverage-recording requirement:\n%s", p)
	}
}
