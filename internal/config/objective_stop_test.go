package config

import "testing"

func TestObjectiveStopEnv(t *testing.T) {
	s, err := Load(mapEnv(map[string]string{
		"PARRIER_OBJECTIVE":      `FLAG\{.*\}`,
		"PARRIER_OBJECTIVE_STOP": "1",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if s.Objective != `FLAG\{.*\}` {
		t.Fatalf("objective=%q", s.Objective)
	}
	if !s.ObjectiveStop {
		t.Fatal("ObjectiveStop should be true for =1")
	}
	// Default and explicit-off.
	if d, _ := Load(mapEnv(nil)); d.ObjectiveStop {
		t.Fatal("ObjectiveStop should default off")
	}
	if off, _ := Load(mapEnv(map[string]string{"PARRIER_OBJECTIVE_STOP": "0"})); off.ObjectiveStop {
		t.Fatal("=0 should be off")
	}
}
