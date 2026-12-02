package config

import "testing"

// PARRIER_COVERAGE_PROFILE defaults to "light" (no finish-gate change) and
// accepts the four opt-in profiles case-insensitively; anything else is a
// config error, never a silent fallback.
func TestCoverageProfileSetting(t *testing.T) {
	if s, err := Load(mapEnv(map[string]string{"PARRIER_CONFIG": ""})); err != nil {
		t.Fatal(err)
	} else if s.CoverageProfile != "light" {
		t.Fatalf("default coverage profile=%q, want light", s.CoverageProfile)
	}
	for in, want := range map[string]string{
		"light": "light", "WEB-DEFAULT": "web-default", "api-default": "api-default",
		"Android": "android",
	} {
		s, err := Load(mapEnv(map[string]string{"PARRIER_CONFIG": "", "PARRIER_COVERAGE_PROFILE": in}))
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if s.CoverageProfile != want {
			t.Fatalf("%q: got %q, want %q", in, s.CoverageProfile, want)
		}
	}
	for _, bad := range []string{"mobile", "repo"} {
		if _, err := Load(mapEnv(map[string]string{"PARRIER_COVERAGE_PROFILE": bad})); err == nil {
			t.Fatalf("unknown coverage profile %q must be a config error, not a silent default", bad)
		}
	}
}
