package config

import "testing"

func TestStopWhenDoneEnv(t *testing.T) {
	on, err := Load(mapEnv(map[string]string{"PARRIER_STOP_WHEN_DONE": "1"}))
	if err != nil || !on.StopWhenDone {
		t.Fatalf("=1 should enable: %v %v", on.StopWhenDone, err)
	}
	if d, _ := Load(mapEnv(nil)); d.StopWhenDone {
		t.Fatal("should default off")
	}
	if off, _ := Load(mapEnv(map[string]string{"PARRIER_STOP_WHEN_DONE": "0"})); off.StopWhenDone {
		t.Fatal("=0 should be off")
	}
}
