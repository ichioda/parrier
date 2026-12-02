package main

import "testing"

func TestRunRefusesIncompleteConfig(t *testing.T) {
	if code := run(func(string) string { return "" }); code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
}
