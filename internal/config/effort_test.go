package config

import "testing"

// PARRIER_REASONING_EFFORT accepts the six levels ("auto" and empty mean the
// provider default) and refuses anything else loudly.
func TestReasoningEffortSetting(t *testing.T) {
	for in, want := range map[string]string{"": "", "auto": "", "none": "none", "LOW": "low", "medium": "medium", "high": "high", "max": "max"} {
		s, err := Load(mapEnv(map[string]string{"PARRIER_CONFIG": "", "PARRIER_REASONING_EFFORT": in}))
		if err != nil || s.ReasoningEffort != want {
			t.Fatalf("%q: got %q err=%v, want %q", in, s.ReasoningEffort, err, want)
		}
	}
	if _, err := Load(mapEnv(map[string]string{"PARRIER_REASONING_EFFORT": "extreme"})); err == nil {
		t.Fatal("an unknown effort must be an error, not a silent default")
	}
}
