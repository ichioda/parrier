package agent

import "testing"

func TestPolicyMatrixDefaults(t *testing.T) {
	m, err := NewPolicyMatrix("")
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	cases := []struct {
		tool, args string
		want       Risk
	}{
		{"read_file", `{"path":"x"}`, RiskL0},           // unlisted => L0
		{"http_request", `{"method":"GET"}`, RiskL0},    // recon
		{"http_request", `{"method":"POST"}`, RiskL1},   // write escalates
		{"http_request", `{"method":"delete"}`, RiskL1}, // case-insensitive
		{"exec_command", `{"command":"ls"}`, RiskL1},    // base write
		{"exec_command", `{"command":"rm -rf /"}`, RiskForbidden},
		{"exec_command", `{"command":":(){ :|:& };:"}`, RiskForbidden},
		{"record_finding", `{}`, RiskL0},
	}
	for _, c := range cases {
		if got := m.Classify(c.tool, c.args); got != c.want {
			t.Errorf("Classify(%s,%s)=%s want %s", c.tool, c.args, got, c.want)
		}
	}
}

func TestPolicyMatrixModes(t *testing.T) {
	// supervised: L1+ gated, L0 free, FORBIDDEN never "approvable".
	sup, _ := NewPolicyMatrix("")
	if sup.RequiresApproval("http_request", `{"method":"GET"}`) {
		t.Error("supervised gated an L0")
	}
	if !sup.RequiresApproval("exec_command", `{"command":"ls"}`) {
		t.Error("supervised did not gate an L1")
	}
	if sup.RequiresApproval("exec_command", `{"command":"rm -rf /"}`) {
		t.Error("FORBIDDEN must route to refusal, not approval")
	}
	if !sup.IsForbidden("exec_command", `{"command":"rm -rf /"}`) {
		t.Error("destructive shell not forbidden")
	}

	// auto: nothing gated (but FORBIDDEN still forbidden).
	auto, err := NewPolicyMatrix(`{"mode":"auto"}`)
	if err != nil {
		t.Fatalf("auto: %v", err)
	}
	if auto.RequiresApproval("exec_command", `{"command":"ls"}`) {
		t.Error("auto gated an L1")
	}
	if !auto.IsForbidden("exec_command", `{"command":"rm -rf /"}`) {
		t.Error("auto must still forbid destructive shell")
	}

	// manual: every non-L0 gated.
	man, _ := NewPolicyMatrix(`{"mode":"manual"}`)
	if man.RequiresApproval("http_request", `{"method":"GET"}`) {
		t.Error("manual gated an L0")
	}
	if !man.RequiresApproval("proxy_repeat_request", `{"method":"GET"}`) {
		t.Error("manual did not gate an L1 tool")
	}
}

func TestPolicyMatrixOverride(t *testing.T) {
	m, err := NewPolicyMatrix(`{"tools":{"http_request":"L2","exec_command":"FORBIDDEN"}}`)
	if err != nil {
		t.Fatalf("override: %v", err)
	}
	if got := m.Classify("http_request", `{"method":"GET"}`); got != RiskL2 {
		t.Errorf("override http_request=%s want L2", got)
	}
	// An explicit FORBIDDEN override wins over the arg-based classifier.
	if got := m.Classify("exec_command", `{"command":"ls"}`); got != RiskForbidden {
		t.Errorf("override exec_command=%s want FORBIDDEN", got)
	}
}

// TestPolicyMatrixIdentityTools pins the identity-matrix slice's risk
// classification: replaying a request as a stored identity is target
// traffic like http_request/caido_replay (L1, gated in supervised mode),
// while identity_add/identity_list are bookkeeping and stay at the L0
// default (no entry needed, but asserted here so a future change notices).
func TestPolicyMatrixIdentityTools(t *testing.T) {
	m, err := NewPolicyMatrix("")
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	cases := []struct {
		tool string
		want Risk
	}{
		{"identity_replay", RiskL1},
		{"compare_identities", RiskL1},
		{"identity_add", RiskL0},
		{"identity_list", RiskL0},
	}
	for _, c := range cases {
		if got := m.Classify(c.tool, "{}"); got != c.want {
			t.Errorf("Classify(%s)=%s want %s", c.tool, got, c.want)
		}
	}
	if !m.RequiresApproval("identity_replay", "{}") {
		t.Error("supervised did not gate identity_replay")
	}
	if !m.RequiresApproval("compare_identities", "{}") {
		t.Error("supervised did not gate compare_identities")
	}
	if m.RequiresApproval("identity_add", "{}") || m.RequiresApproval("identity_list", "{}") {
		t.Error("supervised gated an L0 identity bookkeeping tool")
	}
}

// TestPolicyMatrixProbeBClasses pins the risk classification for the probe_
// playbooks added alongside probe_sqli/xss/idor: probe_ssrf/upload/graphql/
// race send payloads or write requests against the target (L1, gated in
// supervised mode); probe_jwt (decode-only) and probe_business_logic
// (no network at all) stay at the L0 default.
func TestPolicyMatrixProbeBClasses(t *testing.T) {
	m, err := NewPolicyMatrix("")
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	cases := []struct {
		tool string
		want Risk
	}{
		{"probe_ssrf", RiskL1},
		{"probe_upload", RiskL1},
		{"probe_graphql", RiskL1},
		{"probe_race", RiskL1},
		{"probe_jwt", RiskL0},
		{"probe_business_logic", RiskL0},
	}
	for _, c := range cases {
		if got := m.Classify(c.tool, "{}"); got != c.want {
			t.Errorf("Classify(%s)=%s want %s", c.tool, got, c.want)
		}
	}
	for _, gated := range []string{"probe_ssrf", "probe_upload", "probe_graphql", "probe_race"} {
		if !m.RequiresApproval(gated, "{}") {
			t.Errorf("supervised did not gate %s", gated)
		}
	}
	for _, free := range []string{"probe_jwt", "probe_business_logic"} {
		if m.RequiresApproval(free, "{}") {
			t.Errorf("supervised gated L0 tool %s", free)
		}
	}
}

func TestPolicyMatrixBadConfig(t *testing.T) {
	if _, err := NewPolicyMatrix(`{bad json`); err == nil {
		t.Error("expected error for malformed policy json")
	}
	if _, err := NewPolicyMatrix(`{"mode":"yolo"}`); err == nil {
		t.Error("expected error for invalid mode")
	}
	if _, err := NewPolicyMatrix(`{"tools":{"x":"L9"}}`); err == nil {
		t.Error("expected error for invalid risk level")
	}
}

func TestPolicyMatrixTargetSessionAndFrida(t *testing.T) {
	m, err := NewPolicyMatrix(`{"mode":"supervised"}`)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		tool, args string
		want       Risk
	}{
		{"proxy_repeat_request", `{"method":"GET"}`, RiskL1},
		{"proxy_repeat_request", `{"method":"POST"}`, RiskL1},
		{"session_start", `{"command":"id"}`, RiskL1},
		{"session_send", `{"input":"id"}`, RiskL1},
		{"frida_attach", `{}`, RiskL2},
		{"frida_spawn_hook", `{}`, RiskL2},
		{"frida_list_procs", `{}`, RiskL0},
	}
	for _, c := range cases {
		if got := m.Classify(c.tool, c.args); got != c.want {
			t.Errorf("Classify(%s)=%s want %s", c.tool, got, c.want)
		}
	}
	if !m.RequiresApproval("proxy_repeat_request", `{"method":"GET"}`) {
		t.Error("supervised must gate proxy_repeat_request")
	}
	if !m.RequiresApproval("session_send", `{"input":"id"}`) {
		t.Error("supervised must gate session_send")
	}
}
