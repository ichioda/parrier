package llm

import "testing"

// Each effort level maps to a valid parameter per protocol: Anthropic budgets
// start at its 1024 floor and grow; OpenAI gets only documented words (none
// clamps to low, max to high); auto sends nothing on OpenAI.
func TestReasoningEffortMapping(t *testing.T) {
	budgets := map[string]int{"none": 0, "low": 1024, "medium": 4096, "high": 16000, "max": 32000}
	for e, want := range budgets {
		if got := thinkingBudget(e); got != want {
			t.Fatalf("thinkingBudget(%q)=%d want %d", e, got, want)
		}
	}
	efforts := map[string]string{"": "", "none": "low", "low": "low", "medium": "medium", "high": "high", "max": "high"}
	for e, want := range efforts {
		if got := openAIEffort(e); got != want {
			t.Fatalf("openAIEffort(%q)=%q want %q", e, got, want)
		}
	}
}
