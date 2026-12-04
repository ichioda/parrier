package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func envMap(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

// Canonical vectors shared with the platform's targetPolicy implementation.
func TestCanonicalCases(t *testing.T) {
	data, err := os.ReadFile("testdata/cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Target string `json:"target"`
		Banned bool   `json:"banned"`
		Rule   string `json:"rule"`
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	checker := NewChecker(testRules())
	for _, tc := range cases {
		t.Run(tc.Target, func(t *testing.T) {
			got := checker.CheckTargetString(tc.Target)
			if tc.Banned != got.Banned {
				t.Fatalf("banned=%v, want %v (verdict %+v)", got.Banned, tc.Banned, got)
			}
			if tc.Banned && got.Rule != tc.Rule {
				t.Fatalf("rule=%q, want %q", got.Rule, tc.Rule)
			}
		})
	}
}

// The shipped default is PERMISSIVE (single-operator console): no bans, and
// no built-in government or military list. Only operator config bans hosts.
func TestDefaultIsPermissive(t *testing.T) {
	c := NewChecker(DefaultRules())
	for _, host := range []string{"agency.gov", "sub.agency.gov", "x.gov.evil.io", "notgov.example", "sub.agency.gov.uk", "www.mod.uk", "planalto.gov.br"} {
		if v := c.Check(host); v.Banned {
			t.Errorf("%s: default must admit, got %+v", host, v)
		}
	}
}

func TestLabelBoundaryOnly(t *testing.T) {
	c := NewChecker(Rules{BannedDomains: []string{"gov"}})
	for _, host := range []string{"x.gov.evil.io", "notgov.example", "gov.example.com"} {
		if v := c.Check(host); v.Banned {
			t.Errorf("%s admitted, got ban %+v", host, v)
		}
	}
	for _, host := range []string{"agency.gov", "agency.gov.", "sub.agency.gov."} {
		if v := c.Check(host); !v.Banned || v.Rule != "gov" {
			t.Errorf("%s: want gov ban, got %+v", host, v)
		}
	}
}

func TestRefusalWording(t *testing.T) {
	v := NewChecker(Rules{BannedDomains: []string{"gov"}}).Check("agency.gov")
	msg := v.Refusal("https://agency.gov/x")
	for _, want := range []string{
		"Refusing to scan target 'https://agency.gov/x'",
		"'agency.gov'",
		"operator ban list",
		"('gov')",
		"Parrier excludes banned targets",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("refusal %q missing %q", msg, want)
		}
	}
}

func TestLoadRulesBansAndAllow(t *testing.T) {
	dir := t.TempDir()
	bans := filepath.Join(dir, "bans.json")
	if err := os.WriteFile(bans, []byte(`{"domains":["internal","corp.example"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	allow := filepath.Join(dir, "allow.json")
	if err := os.WriteFile(allow, []byte(`{"domains":["lab.internal"]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	rules, err := LoadRules(envMap(map[string]string{
		"PARRIER_TARGET_BANS_FILE":  bans,
		"PARRIER_TARGET_ALLOW_FILE": allow,
	}))
	if err != nil {
		t.Fatal(err)
	}
	c := NewChecker(rules)
	if v := c.Check("host.internal"); !v.Banned || v.Rule != "internal" {
		t.Errorf("extra ban not applied: %+v", v)
	}
	if v := c.Check("a.corp.example"); !v.Banned {
		t.Errorf("extra domain ban not applied: %+v", v)
	}
	if v := c.Check("lab.internal"); !v.Exempt || v.Banned {
		t.Errorf("allow domain did not override ban: %+v", v)
	}
	if v := c.Check("host.unknown-domain"); v.Banned {
		t.Errorf("unexpected ban on an unconfigured domain: %+v", v)
	}
}

func TestLoadRulesInlineEnv(t *testing.T) {
	rules, err := LoadRules(envMap(map[string]string{
		"PARRIER_TARGET_BANS":  "added-domain, .other-domain",
		"PARRIER_TARGET_ALLOW": "ok.added-domain",
	}))
	if err != nil {
		t.Fatal(err)
	}
	c := NewChecker(rules)
	if v := c.Check("x.added-domain"); !v.Banned {
		t.Errorf("inline bans ignored: %+v", v)
	}
	if v := c.Check("ok.added-domain"); !v.Exempt {
		t.Errorf("inline allow ignored: %+v", v)
	}
}

func TestLoadRulesMalformedFailsLoud(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"domains":`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRules(envMap(map[string]string{"PARRIER_TARGET_BANS_FILE": bad})); err == nil {
		t.Fatal("want error for malformed bans file")
	}
	if _, err := LoadRules(envMap(map[string]string{"PARRIER_TARGET_BANS": "{not json"})); err == nil {
		t.Fatal("want error for malformed inline bans")
	}
	missing := filepath.Join(dir, "missing.json")
	if _, err := LoadRules(envMap(map[string]string{"PARRIER_TARGET_ALLOW_FILE": missing})); err == nil {
		t.Fatal("want error for unreadable allow file")
	}
}

// The removed "suffixes" key must fail loud rather than silently stop banning.
func TestLoadRulesRejectsRemovedSuffixKey(t *testing.T) {
	if _, err := LoadRules(envMap(map[string]string{"PARRIER_TARGET_BANS": `{"suffixes":["gov"]}`})); err == nil {
		t.Fatal("want error for removed suffixes key")
	}
}

func TestHostOf(t *testing.T) {
	cases := []struct {
		in   string
		host string
		ok   bool
	}{
		{"https://agency.gov./x", "agency.gov", true},
		{"https://Example.COM:8443/app", "example.com", true},
		{"http://user:pass@mil.example.com/x", "mil.example.com", true},
		{"GIT@github.com:org/repo.git", "github.com", true},
		{"git@github.com:org/repo.git", "github.com", true},
		{"example.com/path", "example.com", true},
		{"sub.agency.gov", "sub.agency.gov", true},
		{"[::1]", "", false}, // bracket literals: no dotted hostname
		{"android://com.example.app", "", false},
		{"postman://collection/1", "", false},
		{"./local/path", "", false},
		{"C:\\work\\repo", "", false},
		{"", "", false},
	}
	for _, tc := range cases {
		host, ok := HostOf(tc.in)
		if host != tc.host || ok != tc.ok {
			t.Errorf("HostOf(%q) = %q,%v want %q,%v", tc.in, host, ok, tc.host, tc.ok)
		}
	}
}

func TestIPLiteralsAndPrivate(t *testing.T) {
	c := NewChecker(DefaultRules())
	for host, private := range map[string]bool{"127.0.0.1": true, "10.1.3.3": true, "172.16.0.1": true, "8.8.8.8": false, "::1": true} {
		v := c.Check(host)
		if v.Banned {
			t.Errorf("%s unexpectedly banned", host)
		}
		if v.Private != private {
			t.Errorf("%s private=%v want %v", host, v.Private, private)
		}
	}
}

func TestCheckerConcurrent(t *testing.T) {
	c := NewChecker(testRules())
	done := make(chan bool)
	for i := 0; i < 20; i++ {
		go func() {
			defer func() { done <- true }()
			for j := 0; j < 200; j++ {
				if v := c.Check("agency.gov"); !v.Banned {
					t.Errorf("missed ban under concurrency: %+v", v)
				}
			}
		}()
	}
	for i := 0; i < 20; i++ {
		<-done
	}
}

func TestCheckCommandBansTargetsButNotProse(t *testing.T) {
	c := NewChecker(testRules())
	banned := []string{
		"curl https://sub.agency.gov/x",
		"wget 'https://agency.gov'",
		"nmap -p 443 agency.gov",
		"dig @8.8.8.8 agency.gov",
		"ssh user@agency.gov",
		"git clone git@agency.gov:org/repo.git",
		"python3 poc.py https://agency.gov/x",
		"agent-browser open https://agency.gov/",
		"curl agency.gov/path",
		"git clone agency.gov/repo",
		"FOO=1 curl agency.gov",
	}
	for _, cmd := range banned {
		if v := c.CheckCommand(cmd); v == nil || !v.Banned {
			t.Errorf("%q was not banned", cmd)
		}
	}
	allowed := []string{
		"echo agency.gov",
		"cat /workspace/notes/agency.gov.txt",
		"curl https://x.gov.evil.io/x",
		"printf 'agency.gov\n'",
		"grep agency.gov /workspace/notes.txt",
		`git commit -m "fix agency.gov prose"`,
		"echo curl agency.gov",
	}
	for _, cmd := range allowed {
		if v := c.CheckCommand(cmd); v != nil && v.Banned {
			t.Errorf("%q false positive: %+v", cmd, *v)
		}
	}
}

// testRules is an operator-style ban set used only by these tests, so the
// matrix, concurrency and command-parsing tests exercise real bans.
func testRules() Rules {
	return Rules{BannedDomains: []string{"gov"}}
}
