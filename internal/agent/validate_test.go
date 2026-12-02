package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"parrier/internal/policy"
	"parrier/internal/tools"
)

// recordLeadForTest files a lead on h.lc and returns its durable id.
func recordLeadForTest(t *testing.T, h *lifecycleHarness, title, severity string) string {
	t.Helper()
	if _, err := h.lc.RecordLead("lead", recordFindingArgs{Title: title, Severity: severity}); err != nil {
		t.Fatalf("RecordLead: %v", err)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.findings) == 0 {
		t.Fatal("RecordLead: no finding persisted")
	}
	return h.findings[len(h.findings)-1].ID
}

func decodeValidateResult(t *testing.T, out string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		t.Fatalf("validate_finding output not JSON: %v\noutput: %s", err, out)
	}
	return m
}

func TestValidateFindingReproducedTrue(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("marker-present-in-body"))
	}))
	defer server.Close()

	h := newHarness(t, "")
	id := recordLeadForTest(t, h, "Reflected marker", "medium")

	checker := policy.NewChecker(policy.DefaultRules())
	validateTool, err := NewValidateFindingTool(h.lc, checker, tools.HTTPConfig{}, nil)
	if err != nil {
		t.Fatal(err)
	}

	args := fmt.Sprintf(`{"finding_id":%q,"url":%q,"expect_status":200,"expect_substring":"marker-present-in-body"}`, id, server.URL)
	out, err := validateTool.InvokableRun(context.Background(), args)
	if err != nil {
		t.Fatalf("InvokableRun: %v", err)
	}
	res := decodeValidateResult(t, out)
	if res["reproduced"] != true {
		t.Fatalf("expected reproduced=true, got %v (full: %s)", res["reproduced"], out)
	}

	f := h.lc.FindByID(id)
	if f == nil {
		t.Fatal("finding vanished")
	}
	if f.ValidatedBy != "validator" {
		t.Errorf("ValidatedBy = %q, want %q", f.ValidatedBy, "validator")
	}
	if !strings.Contains(f.ReproTranscript, "reproduced=true") {
		t.Errorf("ReproTranscript missing reproduced=true: %q", f.ReproTranscript)
	}
	if f.EffectiveStatus() != "lead" {
		t.Errorf("status changed by validate_finding: got %q, want lead", f.EffectiveStatus())
	}
}

func TestValidateFindingWrongExpectation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ordinary page"))
	}))
	defer server.Close()

	h := newHarness(t, "")
	id := recordLeadForTest(t, h, "Mismatch case", "medium")

	checker := policy.NewChecker(policy.DefaultRules())
	validateTool, err := NewValidateFindingTool(h.lc, checker, tools.HTTPConfig{}, nil)
	if err != nil {
		t.Fatal(err)
	}

	args := fmt.Sprintf(`{"finding_id":%q,"url":%q,"expect_status":404}`, id, server.URL)
	out, err := validateTool.InvokableRun(context.Background(), args)
	if err != nil {
		t.Fatalf("InvokableRun: %v", err)
	}
	res := decodeValidateResult(t, out)
	if res["reproduced"] != false {
		t.Fatalf("expected reproduced=false, got %v", res["reproduced"])
	}

	f := h.lc.FindByID(id)
	if f.ReproTranscript == "" {
		t.Error("transcript not recorded for a failed reproduction")
	}
	if f.ValidatedBy != "validator" {
		t.Errorf("ValidatedBy not set on failed reproduction: %q", f.ValidatedBy)
	}
}

func TestValidateFindingNoExpectation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()

	h := newHarness(t, "")
	id := recordLeadForTest(t, h, "No expectation case", "medium")

	checker := policy.NewChecker(policy.DefaultRules())
	validateTool, err := NewValidateFindingTool(h.lc, checker, tools.HTTPConfig{}, nil)
	if err != nil {
		t.Fatal(err)
	}

	args := fmt.Sprintf(`{"finding_id":%q,"url":%q}`, id, server.URL)
	out, err := validateTool.InvokableRun(context.Background(), args)
	if err != nil {
		t.Fatalf("InvokableRun: %v", err)
	}
	res := decodeValidateResult(t, out)
	if res["reproduced"] != false {
		t.Fatalf("a bare response with no expectation must not be reproduced=true, got %v", res["reproduced"])
	}
	note, _ := res["note"].(string)
	if !strings.Contains(note, "no expectation") {
		t.Errorf("expected a note explaining the bare-response verdict, got %q", note)
	}
}

func TestValidateFindingUnknownRefused(t *testing.T) {
	h := newHarness(t, "")
	checker := policy.NewChecker(policy.DefaultRules())
	validateTool, err := NewValidateFindingTool(h.lc, checker, tools.HTTPConfig{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = validateTool.InvokableRun(context.Background(), `{"finding_id":"vuln-9999","url":"https://example.com/"}`)
	if err == nil {
		t.Fatal("expected refusal for unknown finding id")
	}
}

func TestValidateFindingRejectedRefused(t *testing.T) {
	h := newHarness(t, "")
	id := recordLeadForTest(t, h, "Will be dropped", "low")
	if _, err := h.lc.DropLead("lead", id, "false positive"); err != nil {
		t.Fatalf("DropLead: %v", err)
	}

	checker := policy.NewChecker(policy.DefaultRules())
	validateTool, err := NewValidateFindingTool(h.lc, checker, tools.HTTPConfig{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	args := fmt.Sprintf(`{"finding_id":%q,"url":"https://example.com/"}`, id)
	_, err = validateTool.InvokableRun(context.Background(), args)
	if err == nil {
		t.Fatal("expected refusal for a rejected finding")
	}
}

func TestValidateFindingBannedURLRefusedWithoutRequest(t *testing.T) {
	hit := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
	}))
	defer server.Close()

	h := newHarness(t, "")
	id := recordLeadForTest(t, h, "Banned target case", "medium")

	// The URL's host (not server.URL's loopback IP, which the checker never
	// bans) carries the banned domain; CheckURL only parses the hostname
	// string, so no DNS resolution or network call happens before the refusal.
	checker := policy.NewChecker(policy.Rules{BannedDomains: []string{"banned.test"}})
	validateTool, err := NewValidateFindingTool(h.lc, checker, tools.HTTPConfig{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	args := fmt.Sprintf(`{"finding_id":%q,"url":"http://banned.test/path"}`, id)
	_, err = validateTool.InvokableRun(context.Background(), args)
	if err == nil {
		t.Fatal("expected refusal for a banned URL")
	}
	if !strings.Contains(err.Error(), "restricted") {
		t.Errorf("expected a restricted-host error, got %v", err)
	}
	if hit {
		t.Error("banned URL must refuse before any request is sent")
	}

	f := h.lc.FindByID(id)
	if f.ValidatedBy != "" || f.ReproTranscript != "" {
		t.Error("a refused banned-URL call must not record a validation")
	}
	_ = server.URL // server kept only to prove hit stays false
}

func TestValidateFindingIdentityAppliedSecretNotLeaked(t *testing.T) {
	const secretToken = "super-secret-token-xyz"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer "+secretToken && r.Header.Get("X-Tenant") == "tenant-a" {
			_, _ = w.Write([]byte("tenant-a-only-body"))
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer server.Close()

	tmp := t.TempDir()
	store, err := tools.NewIdentityStore(filepath.Join(tmp, "identities.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Add(tools.Identity{
		Name: "user-a", Token: secretToken, Headers: map[string]string{"X-Tenant": "tenant-a"},
	}); err != nil {
		t.Fatal(err)
	}

	h := newHarness(t, "")
	id := recordLeadForTest(t, h, "Identity-gated resource", "medium")

	checker := policy.NewChecker(policy.DefaultRules())
	validateTool, err := NewValidateFindingTool(h.lc, checker, tools.HTTPConfig{}, store)
	if err != nil {
		t.Fatal(err)
	}
	args := fmt.Sprintf(`{"finding_id":%q,"url":%q,"identity":"user-a","expect_status":200,"expect_substring":"tenant-a-only-body"}`, id, server.URL)
	out, err := validateTool.InvokableRun(context.Background(), args)
	if err != nil {
		t.Fatalf("InvokableRun: %v", err)
	}
	res := decodeValidateResult(t, out)
	if res["reproduced"] != true {
		t.Fatalf("expected reproduced=true via identity headers, got %v (full: %s)", res["reproduced"], out)
	}
	if strings.Contains(out, secretToken) {
		t.Error("tool output leaked the identity's bearer token")
	}

	f := h.lc.FindByID(id)
	if strings.Contains(f.ReproTranscript, secretToken) {
		t.Error("ReproTranscript leaked the identity's bearer token")
	}
	h.mu.Lock()
	for _, ev := range h.events {
		if b, _ := json.Marshal(ev); strings.Contains(string(b), secretToken) {
			t.Error("an emitted event leaked the identity's bearer token")
		}
	}
	h.mu.Unlock()
}

func TestValidateFindingPolicyL1(t *testing.T) {
	m, err := NewPolicyMatrix("")
	if err != nil {
		t.Fatal(err)
	}
	if got := m.Classify("validate_finding", "{}"); got != RiskL1 {
		t.Errorf("validate_finding classified as %s, want %s", got, RiskL1)
	}
}
