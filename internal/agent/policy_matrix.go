package agent

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// Risk is a control-plane action class. The model proposes a tool call; the
// policy matrix — not the prompt — decides the class, and the operator decides
// the ones that need a human. This mirrors the "LLM propõe, motor de política
// decide, falha = nega" rule from the interactive-economics review.
type Risk string

const (
	// RiskL0 is read/recon: executed automatically, never gated.
	RiskL0 Risk = "L0"
	// RiskL1 is a write / scan-with-payload: needs operator approval.
	RiskL1 Risk = "L1"
	// RiskL2 is exploit / lateral / privilege work: needs operator approval.
	RiskL2 Risk = "L2"
	// RiskL3 is high-impact action: needs operator approval.
	RiskL3 Risk = "L3"
	// RiskForbidden is destructive/DoS: refused without asking.
	RiskForbidden Risk = "FORBIDDEN"
)

// RequiresApproval is true for every class a human must sign off on. L0 runs
// free; FORBIDDEN is refused before it ever reaches approval.
func (r Risk) RequiresApproval() bool {
	switch r {
	case RiskL1, RiskL2, RiskL3:
		return true
	default:
		return false
	}
}

// defaultToolRisk is the built-in classification by tool name. Unlisted tools
// default to L0 (read/recon) because the Parrier tool surface is read-heavy;
// anything that writes to the target, carries a payload, or escalates is listed
// explicitly. Operators override per-tool via PARRIER_APPROVAL_POLICY.
var defaultToolRisk = map[string]Risk{
	// exploit / lateral / escalation
	"exec_command":         RiskL1, // arg-escalated to FORBIDDEN on destructive shapes
	"http_request":         RiskL0, // GET/HEAD is recon; escalated by method below
	"proxy_repeat_request": RiskL1, // replay of an arbitrary captured request
	"caido_replay":         RiskL1, // legacy name kept for older operator policies
	"browser":              RiskL0, // navigate/snapshot; actions are not requests by themselves
	"session_start":        RiskL1, // starts a shell/session against the target
	"session_send":         RiskL1, // sends a command into that session
	"frida_attach":         RiskL2, // dynamic instrumentation of a target process
	"frida_spawn_hook":     RiskL2,
	"frida_enumerate":      RiskL2,
	// identity_add/identity_list are bookkeeping (store/list credentials, no
	// target traffic) and stay at the L0 default; replaying a request as a
	// stored identity is target traffic like http_request/proxy_repeat_request.
	"identity_replay":    RiskL1,
	"compare_identities": RiskL1,
	// validate_finding sends one request at the target like http_request's
	// POST case, to reproduce a finding's claim.
	"validate_finding": RiskL1,
	// lifecycle writes stay L0: they mutate Parrier state, not the target.
	"record_finding":  RiskL0,
	"record_coverage": RiskL0,
	"delete_finding":  RiskL0,
	"finish_scan":     RiskL0,
	// chain_propose is pure planning over findings already recorded: no
	// network, no target traffic, no new capability — L0 like the other
	// lifecycle reads/writes above.
	"chain_propose": RiskL0,
	// Worker roster and background-result reads: pure bookkeeping, no target traffic.
	"list_agents":      RiskL0,
	"shared_state":     RiskL0,
	"wait_for_workers": RiskL0,
	// recon_* are deterministic surface-discovery (GET crawl, JS/secret
	// scraping, OpenAPI). recon_graphql is the one POST among them
	// (introspection query), so it is a write/scan-with-payload like
	// http_request's POST case.
	"recon_crawl":   RiskL0,
	"recon_js":      RiskL0,
	"recon_openapi": RiskL0,
	"recon_graphql": RiskL1,
	// probe_* are active-testing playbooks: they send payloads/replay
	// requests against the authorized target, like http_request's POST case.
	"probe_sqli": RiskL1,
	"probe_xss":  RiskL1,
	"probe_idor": RiskL1,
	// probe_ssrf/upload/graphql/race send payloads or write requests against
	// the target (SSRF indicator params, a multipart upload, a GraphQL POST,
	// concurrent requests), like the probes above. probe_jwt is decode-only
	// (and its one optional request replays the token unmodified, read-only);
	// probe_business_logic makes no network call at all — both stay L0.
	"probe_ssrf":           RiskL1,
	"probe_upload":         RiskL1,
	"probe_jwt":            RiskL0,
	"probe_graphql":        RiskL1,
	"probe_race":           RiskL1,
	"probe_business_logic": RiskL0,
	// Wrapped scanners: sqlmap sends injection payloads and nuclei sends
	// template probes at the target (scan-with-payload, like the probes above).
	// jwt_tool is decode/forge/crack only — it makes no network request — so it
	// stays at the L0 read default.
	"sqlmap":   RiskL1,
	"nuclei":   RiskL1,
	"jwt_tool": RiskL0,
}

// writeHTTPMethods are the HTTP verbs that mutate target state; a GET/HEAD/
// OPTIONS stays recon (L0), anything else is a write (L1).
var writeHTTPMethods = map[string]bool{
	"POST": true, "PUT": true, "PATCH": true, "DELETE": true,
}

// destructiveShell matches shell command shapes that destroy data or deny
// service on the target/host. These are refused outright regardless of the
// tool's base class, because no amount of operator approval makes a `rm -rf /`
// or a fork bomb a legitimate pentest action.
var destructiveShell = regexp.MustCompile(
	`(?i)(\brm\s+-rf\s+/(?:\s|$)|\bmkfs\b|\bdd\s+if=.*of=/dev/|:\(\)\s*\{\s*:\|:&\s*\}|\bshutdown\b|\breboot\b|\bhalt\b|>\s*/dev/sd|\bchmod\s+-R\s+0*\s+/)`,
)

// PolicyMatrix classifies a (tool, args) pair into a Risk. It is pure and lives
// outside the model so classification can be unit-tested and audited.
type PolicyMatrix struct {
	// toolRisk is the effective per-tool base class (defaults + overrides).
	toolRisk map[string]Risk
	// mode is the operator posture. "auto" runs every non-FORBIDDEN class
	// without approval (batch autonomy); "supervised" (default) gates L1-L3;
	// "manual" gates everything above L0.
	mode string
}

// NewPolicyMatrix builds the default matrix, applying an optional JSON override
// read from PARRIER_APPROVAL_POLICY. The JSON shape is:
//
//	{"mode":"supervised","tools":{"exec_command":"L2","http_request":"L1"}}
//
// An empty or malformed value falls back to defaults (reported via the error),
// so a typo in an env var can never silently disable approval.
func NewPolicyMatrix(policyJSON string) (*PolicyMatrix, error) {
	m := &PolicyMatrix{toolRisk: map[string]Risk{}, mode: "supervised"}
	for k, v := range defaultToolRisk {
		m.toolRisk[k] = v
	}
	policyJSON = strings.TrimSpace(policyJSON)
	if policyJSON == "" {
		return m, nil
	}
	var cfg struct {
		Mode  string            `json:"mode"`
		Tools map[string]string `json:"tools"`
	}
	if err := json.Unmarshal([]byte(policyJSON), &cfg); err != nil {
		return m, fmt.Errorf("invalid PARRIER_APPROVAL_POLICY: %w", err)
	}
	if mode := strings.TrimSpace(cfg.Mode); mode != "" {
		switch mode {
		case "auto", "supervised", "manual":
			m.mode = mode
		default:
			return m, fmt.Errorf("invalid approval mode %q (want auto|supervised|manual)", mode)
		}
	}
	for tool, lvl := range cfg.Tools {
		r := Risk(strings.ToUpper(strings.TrimSpace(lvl)))
		switch r {
		case RiskL0, RiskL1, RiskL2, RiskL3, RiskForbidden:
			m.toolRisk[strings.TrimSpace(tool)] = r
		default:
			return m, fmt.Errorf("invalid risk %q for tool %q", lvl, tool)
		}
	}
	return m, nil
}

// Mode returns the operator posture (auto|supervised|manual).
func (m *PolicyMatrix) Mode() string {
	if m == nil {
		return "supervised"
	}
	return m.mode
}

// Classify returns the risk class of a tool call. Destructive shell shapes and
// explicit FORBIDDEN overrides win over everything; otherwise the per-tool base
// class, escalated by argument content (HTTP write methods).
func (m *PolicyMatrix) Classify(toolName, argsJSON string) Risk {
	if m == nil {
		return RiskL0
	}
	base, ok := m.toolRisk[toolName]
	if !ok {
		base = RiskL0
	}
	if base == RiskForbidden {
		return RiskForbidden
	}
	switch toolName {
	case "exec_command":
		if destructiveShell.MatchString(argStringField(argsJSON, "command")) {
			return RiskForbidden
		}
	case "http_request", "proxy_repeat_request", "caido_replay":
		method := strings.ToUpper(strings.TrimSpace(argStringField(argsJSON, "method")))
		if method == "" {
			method = "GET"
		}
		if writeHTTPMethods[method] && base == RiskL0 {
			base = RiskL1
		}
	}
	return base
}

// RequiresApproval decides, for the current mode, whether a (tool, args) pair
// must be gated. FORBIDDEN is never "approvable" — the approval wrapper refuses
// it; this returns false for FORBIDDEN so callers route it to refusal, not to a
// decision prompt.
func (m *PolicyMatrix) RequiresApproval(toolName, argsJSON string) bool {
	return m.gatesRisk(m.Classify(toolName, argsJSON))
}

// gatesRisk is the mode decision for an already-classified call.
func (m *PolicyMatrix) gatesRisk(r Risk) bool {
	if m == nil || r == RiskForbidden {
		return false
	}
	switch m.mode {
	case "auto":
		return false
	case "manual":
		return r != RiskL0
	default: // supervised
		return r.RequiresApproval()
	}
}

// IsForbidden is the refuse-outright check, independent of mode.
func (m *PolicyMatrix) IsForbidden(toolName, argsJSON string) bool {
	return m.Classify(toolName, argsJSON) == RiskForbidden
}

// argStringField pulls one top-level string field out of a tool-call argument
// blob without a typed struct, tolerating the empty/whitespace args models send
// for no-parameter tools.
func argStringField(argsJSON, field string) string {
	argsJSON = strings.TrimSpace(argsJSON)
	if argsJSON == "" {
		return ""
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(argsJSON), &m); err != nil {
		return ""
	}
	if v, ok := m[field].(string); ok {
		return v
	}
	return ""
}
