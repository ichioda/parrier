package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// mustRecordFinding files a confirmed finding and returns its id.
func mustRecordFinding(t *testing.T, h *lifecycleHarness, title, severity string) string {
	t.Helper()
	msg, err := h.lc.RecordFinding("lead", recordFindingArgs{Title: title, Severity: severity})
	if err != nil {
		t.Fatalf("record_finding %q: %v", title, err)
	}
	return idFromRecordMsg(t, msg)
}

// mustRecordLead files an open lead and returns its id.
func mustRecordLead(t *testing.T, h *lifecycleHarness, title, severity string) string {
	t.Helper()
	msg, err := h.lc.RecordLead("lead", recordFindingArgs{Title: title, Severity: severity})
	if err != nil {
		t.Fatalf("record_lead %q: %v", title, err)
	}
	return idFromRecordMsg(t, msg)
}

// idFromRecordMsg pulls the vuln-NNNN id out of record_finding/record_lead's
// "recorded finding vuln-0001" style confirmation message.
func idFromRecordMsg(t *testing.T, msg string) string {
	t.Helper()
	fields := strings.Fields(msg)
	for _, f := range fields {
		if strings.HasPrefix(f, "vuln-") {
			return f
		}
	}
	t.Fatalf("no finding id in message %q", msg)
	return ""
}

// setCapabilities assigns an explicit capability set via record_impact,
// the only lifecycle path that writes Finding.Capabilities.
func setCapabilities(t *testing.T, h *lifecycleHarness, id string, caps []string) {
	t.Helper()
	if _, err := h.lc.RecordImpact("lead", recordImpactArgs{
		FindingID: id, Status: "proven", Evidence: "test evidence", Capabilities: caps,
	}); err != nil {
		t.Fatalf("record_impact %s: %v", id, err)
	}
}

func runChainPropose(t *testing.T, lc *lifecycle, args chainProposeArgs) chainProposeResult {
	t.Helper()
	out, err := ChainPropose(lc, args)
	if err != nil {
		t.Fatalf("ChainPropose: %v", err)
	}
	var result chainProposeResult
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("decode chain_propose output %q: %v", out, err)
	}
	return result
}

// TestChainProposeExplicitCapabilities: four findings with explicit,
// disjoint capabilities spelling out the info->cred->authz->exec template
// should produce that chain, in order, at high confidence (all confirmed,
// all explicit), ending in EXEC/WRITE.
func TestChainProposeExplicitCapabilities(t *testing.T) {
	h := newHarness(t, "")
	a := mustRecordFinding(t, h, "Debug endpoint leaks config", "medium")
	setCapabilities(t, h, a, []string{"INFO", "READ"})
	b := mustRecordFinding(t, h, "Config contains service credential", "high")
	setCapabilities(t, h, b, []string{"CRED"})
	c := mustRecordFinding(t, h, "Credential bypasses tenant check", "high")
	setCapabilities(t, h, c, []string{"AUTHZ"})
	d := mustRecordFinding(t, h, "Admin API allows arbitrary write", "critical")
	setCapabilities(t, h, d, []string{"EXEC", "WRITE"})

	result := runChainPropose(t, h.lc, chainProposeArgs{})
	if len(result.Chains) == 0 {
		t.Fatal("expected at least one chain")
	}
	top := result.Chains[0]
	wantIDs := []string{a, b, c, d}
	if len(top.Steps) != len(wantIDs) {
		t.Fatalf("top chain has %d steps, want %d: %+v", len(top.Steps), len(wantIDs), top)
	}
	for i, id := range wantIDs {
		if top.Steps[i].FindingID != id {
			t.Errorf("step %d = %s, want %s", i, top.Steps[i].FindingID, id)
		}
		if top.Steps[i].Status != "confirmed" {
			t.Errorf("step %d status = %s, want confirmed", i, top.Steps[i].Status)
		}
	}
	if top.Confidence != "high" {
		t.Errorf("confidence = %s, want high (all confirmed, all explicit)", top.Confidence)
	}
	if top.MissingStep != "" {
		t.Errorf("missing_step = %q, want empty for a complete chain", top.MissingStep)
	}
	if top.Steps[0].Role != "entry" || top.Steps[len(top.Steps)-1].Role != "terminal" {
		t.Errorf("roles = %s .. %s, want entry .. terminal", top.Steps[0].Role, top.Steps[len(top.Steps)-1].Role)
	}
	if len(top.RequiredTests) == 0 {
		t.Error("expected required_tests describing proof steps")
	}
	for _, id := range wantIDs {
		found := false
		for _, cid := range result.FindingsConsidered {
			if cid == id {
				found = true
			}
		}
		if !found {
			t.Errorf("findings_considered missing %s", id)
		}
	}
}

// TestChainProposeInfersFromTitleAndCWE: no Capabilities set on any finding;
// the planner must infer them from title/description/CWE text and still
// find the chain, but at a lower (not high) confidence since nothing is
// explicit.
func TestChainProposeInfersFromTitleAndCWE(t *testing.T) {
	h := newHarness(t, "")
	a := mustRecordFinding(t, h, "Information disclosure in debug endpoint", "low")
	b, err := h.lc.RecordFinding("lead", recordFindingArgs{
		Title: "Hardcoded API key in config", Severity: "medium", CWE: "CWE-798",
	})
	if err != nil {
		t.Fatal(err)
	}
	bID := idFromRecordMsg(t, b)
	c := mustRecordFinding(t, h, "IDOR allows cross-tenant object access", "high")
	d, err := h.lc.RecordFinding("lead", recordFindingArgs{
		Title: "Remote code execution via insecure deserialization", Severity: "critical", CWE: "CWE-502",
	})
	if err != nil {
		t.Fatal(err)
	}
	dID := idFromRecordMsg(t, d)

	result := runChainPropose(t, h.lc, chainProposeArgs{})
	var match *proposedChain
	for i := range result.Chains {
		ch := result.Chains[i]
		if len(ch.Steps) == 4 && ch.Steps[0].FindingID == a && ch.Steps[1].FindingID == bID &&
			ch.Steps[2].FindingID == c && ch.Steps[3].FindingID == dID {
			match = &result.Chains[i]
			break
		}
	}
	if match == nil {
		t.Fatalf("expected inferred info->cred->authz->exec chain in %+v", result.Chains)
	}
	if match.Confidence == "high" {
		t.Errorf("confidence = high, want medium/low since no finding has explicit Capabilities")
	}
	if match.MissingStep != "" {
		t.Errorf("missing_step = %q, want empty", match.MissingStep)
	}
}

// TestChainProposeLeadsUnconfirmedAndRankedBelow: a lead-only chain and a
// confirmed-only chain both satisfy the authz->data template. The confirmed
// chain must rank first, and the lead chain's steps must read "unconfirmed".
func TestChainProposeLeadsUnconfirmedAndRankedBelow(t *testing.T) {
	h := newHarness(t, "")
	confirmedAuthz := mustRecordFinding(t, h, "IDOR on order API", "high")
	setCapabilities(t, h, confirmedAuthz, []string{"AUTHZ"})
	confirmedRead := mustRecordFinding(t, h, "Order API returns other tenants' data", "high")
	setCapabilities(t, h, confirmedRead, []string{"READ"})

	leadAuthz := mustRecordLead(t, h, "Possible IDOR on invoice API", "medium")
	setCapabilities(t, h, leadAuthz, []string{"AUTHZ"})
	leadRead := mustRecordLead(t, h, "Possible invoice cross-tenant read", "medium")
	setCapabilities(t, h, leadRead, []string{"READ"})

	result := runChainPropose(t, h.lc, chainProposeArgs{MaxChains: 20})
	if len(result.Chains) == 0 {
		t.Fatal("expected chains")
	}
	top := result.Chains[0]
	if !allStepsConfirmed(top) {
		t.Errorf("top-ranked chain is not fully confirmed: %+v", top)
	}

	foundUnconfirmed := false
	for _, ch := range result.Chains {
		for _, s := range ch.Steps {
			if s.FindingID == leadAuthz || s.FindingID == leadRead {
				if s.Status != "unconfirmed" {
					t.Errorf("lead step %s status = %s, want unconfirmed", s.FindingID, s.Status)
				}
				foundUnconfirmed = true
			}
		}
	}
	if !foundUnconfirmed {
		t.Error("expected at least one chain containing the lead findings")
	}
}

// TestChainProposeMaxChainsAndDedupe: max_chains caps the result, and the
// same ordered finding-id sequence never appears twice.
func TestChainProposeMaxChainsAndDedupe(t *testing.T) {
	h := newHarness(t, "")
	// Two AUTHZ findings and two READ findings: authz-data template alone
	// produces 2x2 = 4 distinct chains.
	for _, title := range []string{"IDOR A", "IDOR B"} {
		id := mustRecordFinding(t, h, title, "high")
		setCapabilities(t, h, id, []string{"AUTHZ"})
	}
	for _, title := range []string{"Leak A", "Leak B"} {
		id := mustRecordFinding(t, h, title, "high")
		setCapabilities(t, h, id, []string{"READ"})
	}

	capped := runChainPropose(t, h.lc, chainProposeArgs{MaxChains: 1})
	if len(capped.Chains) != 1 {
		t.Fatalf("max_chains=1 returned %d chains", len(capped.Chains))
	}

	full := runChainPropose(t, h.lc, chainProposeArgs{MaxChains: 20})
	if len(full.Chains) != 4 {
		t.Fatalf("expected 4 distinct chains, got %d: %+v", len(full.Chains), full.Chains)
	}
	seen := map[string]bool{}
	for _, ch := range full.Chains {
		key := chainKey(ch)
		if seen[key] {
			t.Errorf("duplicate chain %q", key)
		}
		seen[key] = true
	}

	def := runChainPropose(t, h.lc, chainProposeArgs{})
	if len(def.Chains) > chainDefaultMaxChains {
		t.Errorf("default cap exceeded: got %d, want <= %d", len(def.Chains), chainDefaultMaxChains)
	}
}

// TestChainProposeNoCompatiblePair: every finding carries a capability
// (WRITE) that never appears as a template's entry step, so no chain can
// even start — the result must be an empty chain list, not a partial one.
func TestChainProposeNoCompatiblePair(t *testing.T) {
	h := newHarness(t, "")
	for _, title := range []string{"Oddity A", "Oddity B", "Oddity C"} {
		id := mustRecordFinding(t, h, title, "medium")
		setCapabilities(t, h, id, []string{"WRITE"})
	}
	result := runChainPropose(t, h.lc, chainProposeArgs{})
	if len(result.Chains) != 0 {
		t.Errorf("expected no chains, got %+v", result.Chains)
	}
	if len(result.FindingsConsidered) != 3 {
		t.Errorf("findings_considered = %v, want 3 entries", result.FindingsConsidered)
	}
}

// TestChainProposeFindingIDsFilter restricts the pool to the given ids.
func TestChainProposeFindingIDsFilter(t *testing.T) {
	h := newHarness(t, "")
	a := mustRecordFinding(t, h, "IDOR on A", "high")
	setCapabilities(t, h, a, []string{"AUTHZ"})
	b := mustRecordFinding(t, h, "Leak on B", "high")
	setCapabilities(t, h, b, []string{"READ"})
	c := mustRecordFinding(t, h, "Leak on C", "high")
	setCapabilities(t, h, c, []string{"READ"})

	result := runChainPropose(t, h.lc, chainProposeArgs{FindingIDs: []string{a, b}})
	if len(result.FindingsConsidered) != 2 {
		t.Fatalf("findings_considered = %v, want exactly [%s %s]", result.FindingsConsidered, a, b)
	}
	for _, ch := range result.Chains {
		for _, s := range ch.Steps {
			if s.FindingID == c {
				t.Errorf("filtered-out finding %s appeared in a chain", c)
			}
		}
	}
}

// TestChainProposePolicyL0 verifies chain_propose classifies as L0 (never
// gated) in every approval mode, matching the other lifecycle planning/
// bookkeeping tools.
func TestChainProposePolicyL0(t *testing.T) {
	for _, mode := range []string{"", `{"mode":"auto"}`, `{"mode":"supervised"}`, `{"mode":"manual"}`} {
		m, err := NewPolicyMatrix(mode)
		if err != nil {
			t.Fatalf("mode %q: %v", mode, err)
		}
		if got := m.Classify("chain_propose", "{}"); got != RiskL0 {
			t.Errorf("mode %q: Classify(chain_propose) = %s, want L0", mode, got)
		}
		if m.RequiresApproval("chain_propose", "{}") {
			t.Errorf("mode %q: chain_propose required approval", mode)
		}
	}
}

// TestChainProposeToolNoNetwork constructs the actual InvokableTool (the one
// wired into the lead's tool set) and drives it exactly as the model would,
// confirming it is named chain_propose, takes no network/workspace handle,
// and returns valid JSON for empty args.
func TestChainProposeToolNoNetwork(t *testing.T) {
	h := newHarness(t, "")
	id := mustRecordFinding(t, h, "IDOR on A", "high")
	setCapabilities(t, h, id, []string{"AUTHZ"})

	toolImpl, err := NewChainProposeTool(h.lc)
	if err != nil {
		t.Fatalf("NewChainProposeTool: %v", err)
	}
	info, err := toolImpl.Info(context.Background())
	if err != nil {
		t.Fatalf("Info: %v", err)
	}
	if info.Name != "chain_propose" {
		t.Errorf("tool name = %q, want chain_propose", info.Name)
	}
	out, err := toolImpl.InvokableRun(context.Background(), "{}")
	if err != nil {
		t.Fatalf("InvokableRun: %v", err)
	}
	var result chainProposeResult
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("tool output is not valid JSON: %v (%q)", err, out)
	}
}
