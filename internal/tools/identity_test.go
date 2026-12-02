package tools

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"parrier/internal/policy"
	"parrier/internal/sandbox/sandboxtest"
)

// tenantServer returns a different body per tenant (X-Tenant header, falling
// back to a "tenant" cookie) at /object, and 403 for no/unknown tenant —
// enough to exercise an authorization/IDOR/BOLA diff.
func tenantServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/object" {
			http.NotFound(w, r)
			return
		}
		tenant := r.Header.Get("X-Tenant")
		if tenant == "" {
			if c, err := r.Cookie("tenant"); err == nil {
				tenant = c.Value
			}
		}
		switch tenant {
		case "a":
			_, _ = w.Write([]byte("object-belongs-to-tenant-A"))
		case "b":
			_, _ = w.Write([]byte("object-belongs-to-tenant-B"))
		default:
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("forbidden"))
		}
	}))
}

func newTestIdentityStore(t *testing.T) *IdentityStore {
	t.Helper()
	s, err := NewIdentityStore(filepath.Join(t.TempDir(), "identities.json"))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestIdentityStoreRoundTripAndPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identities.json")
	s, err := NewIdentityStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.List(); len(got) != 0 {
		t.Fatalf("fresh store not empty: %v", got)
	}
	id := Identity{
		Name: "user-a", Role: "member", Tenant: "a",
		Headers: map[string]string{"X-Tenant": "a"}, Cookies: map[string]string{"tenant": "a"},
		Token: "super-secret-token", Notes: "test account",
	}
	if err := s.Add(id); err != nil {
		t.Fatal(err)
	}

	if runtime.GOOS == "windows" {
		t.Log("windows reports synthetic mode bits; the 0600 request is unverifiable here")
	} else {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Fatalf("perm = %o, want 0600", perm)
		}
	}

	// Round-trip: a fresh store opened on the same path sees the full
	// identity, secrets included, via Get/Snapshot.
	reopened, err := NewIdentityStore(path)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := reopened.Get("user-a")
	if !ok || got.Token != "super-secret-token" || got.Cookies["tenant"] != "a" {
		t.Fatalf("round trip lost data: %+v ok=%v", got, ok)
	}

	// List never carries secrets.
	sums := reopened.List()
	if len(sums) != 1 || sums[0].Name != "user-a" || sums[0].Role != "member" || sums[0].Tenant != "a" {
		t.Fatalf("list summary wrong: %+v", sums)
	}

	snap := reopened.Snapshot()
	if len(snap) != 1 || snap[0].Token != "super-secret-token" {
		t.Fatalf("snapshot wrong: %+v", snap)
	}
}

func TestIdentityAddAndListNoSecrets(t *testing.T) {
	store := newTestIdentityStore(t)
	addTool, err := newIdentityAddTool(store)
	if err != nil {
		t.Fatal(err)
	}
	out, err := addTool.InvokableRun(context.Background(), mustJSON(t, map[string]any{
		"name": "admin", "role": "admin", "tenant": "a", "token": "sekrit-token-value",
		"headers": map[string]string{"X-Tenant": "a"}, "cookies": map[string]string{"tenant": "a"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "sekrit-token-value") {
		t.Fatalf("identity_add echoed the secret: %q", out)
	}

	listTool, err := newIdentityListTool(store)
	if err != nil {
		t.Fatal(err)
	}
	out, err = listTool.InvokableRun(context.Background(), "{}")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "admin") || !strings.Contains(out, "role=admin") || !strings.Contains(out, "tenant=a") {
		t.Fatalf("identity_list missing summary: %q", out)
	}
	if strings.Contains(out, "sekrit-token-value") {
		t.Fatalf("identity_list leaked the secret: %q", out)
	}
}

func TestIdentityReplayMissingIdentity(t *testing.T) {
	store := newTestIdentityStore(t)
	checker := policy.NewChecker(policy.DefaultRules())
	replayTool, err := newIdentityReplayTool(store, checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = replayTool.InvokableRun(context.Background(), mustJSON(t, map[string]any{
		"identity": "nobody", "url": "https://example.invalid/object",
	}))
	if err == nil || !strings.Contains(err.Error(), "no identity named") {
		t.Fatalf("expected missing-identity error, got %v", err)
	}
}

func TestCompareIdentitiesDiffersAcrossTenants(t *testing.T) {
	server := tenantServer(t)
	defer server.Close()
	store := newTestIdentityStore(t)
	if err := store.Add(Identity{Name: "user-a", Role: "member", Tenant: "a", Headers: map[string]string{"X-Tenant": "a"}}); err != nil {
		t.Fatal(err)
	}
	if err := store.Add(Identity{Name: "user-b", Role: "member", Tenant: "b", Headers: map[string]string{"X-Tenant": "b"}}); err != nil {
		t.Fatal(err)
	}
	checker := policy.NewChecker(policy.DefaultRules())
	compareTool, err := newCompareIdentitiesTool(store, checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	out, err := compareTool.InvokableRun(context.Background(), mustJSON(t, map[string]any{
		"identities": []string{"user-a", "user-b"}, "url": server.URL + "/object",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "user-a") || !strings.Contains(out, "user-b") {
		t.Fatalf("compare table missing identities: %q", out)
	}
	if !strings.Contains(out, "user-b\t200") || !strings.Contains(out, "true") {
		t.Fatalf("compare table did not flag a difference: %q", out)
	}
	if !strings.Contains(out, "object-belongs-to-tenant-A") || !strings.Contains(out, "object-belongs-to-tenant-B") {
		t.Fatalf("compare table missing body previews: %q", out)
	}
}

func TestCompareIdentitiesSameTenantNoDiff(t *testing.T) {
	server := tenantServer(t)
	defer server.Close()
	store := newTestIdentityStore(t)
	if err := store.Add(Identity{Name: "user-a1", Tenant: "a", Headers: map[string]string{"X-Tenant": "a"}}); err != nil {
		t.Fatal(err)
	}
	if err := store.Add(Identity{Name: "user-a2", Tenant: "a", Headers: map[string]string{"X-Tenant": "a"}}); err != nil {
		t.Fatal(err)
	}
	checker := policy.NewChecker(policy.DefaultRules())
	compareTool, err := newCompareIdentitiesTool(store, checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	out, err := compareTool.InvokableRun(context.Background(), mustJSON(t, map[string]any{
		"identities": []string{"user-a1", "user-a2"}, "url": server.URL + "/object",
	}))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "user-a2\t") && strings.HasSuffix(line, "true") {
			t.Fatalf("same-tenant identities reported a difference: %q", out)
		}
	}
	if !strings.Contains(out, "user-a2\t200\t26\t") {
		t.Fatalf("expected identical status/length for same tenant: %q", out)
	}
}

func TestCompareIdentitiesBannedURLRefused(t *testing.T) {
	store := newTestIdentityStore(t)
	if err := store.Add(Identity{Name: "user-a"}); err != nil {
		t.Fatal(err)
	}
	if err := store.Add(Identity{Name: "user-b"}); err != nil {
		t.Fatal(err)
	}
	checker := policy.NewChecker(policy.Rules{BannedDomains: []string{"gov"}})
	compareTool, err := newCompareIdentitiesTool(store, checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := compareTool.InvokableRun(context.Background(), mustJSON(t, map[string]any{
		"identities": []string{"user-a", "user-b"}, "url": "https://agency.gov/object",
	})); err == nil {
		t.Fatal("banned URL accepted")
	}
}

func TestIdentityReplayBannedURLRefused(t *testing.T) {
	store := newTestIdentityStore(t)
	if err := store.Add(Identity{Name: "user-a", Token: "top-secret"}); err != nil {
		t.Fatal(err)
	}
	checker := policy.NewChecker(policy.Rules{BannedDomains: []string{"gov"}})
	replayTool, err := newIdentityReplayTool(store, checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = replayTool.InvokableRun(context.Background(), mustJSON(t, map[string]any{
		"identity": "user-a", "url": "https://agency.gov/object",
	}))
	if err == nil || !strings.Contains(err.Error(), "restricted") {
		t.Fatalf("banned URL not refused: %v", err)
	}
}

func TestIdentityReplaySecretsNeverInOutput(t *testing.T) {
	server := tenantServer(t)
	defer server.Close()
	store := newTestIdentityStore(t)
	const secretToken = "bearer-secret-xyz"
	if err := store.Add(Identity{
		Name: "user-a", Tenant: "a", Token: secretToken,
		Headers: map[string]string{"X-Tenant": "a"}, Cookies: map[string]string{"session": "sid-secret"},
	}); err != nil {
		t.Fatal(err)
	}
	checker := policy.NewChecker(policy.DefaultRules())
	replayTool, err := newIdentityReplayTool(store, checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	out, err := replayTool.InvokableRun(context.Background(), mustJSON(t, map[string]any{
		"identity": "user-a", "url": server.URL + "/object",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, secretToken) || strings.Contains(out, "sid-secret") {
		t.Fatalf("identity_replay leaked a secret: %q", out)
	}
	if !strings.Contains(out, "object-belongs-to-tenant-A") {
		t.Fatalf("identity_replay did not reach the target as tenant a: %q", out)
	}
}

func TestBuildAppendsIdentityToolsWhenConfigured(t *testing.T) {
	ws, err := NewWorkspace(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	store := newTestIdentityStore(t)
	toolSet, err := Build(Config{
		Workspace: ws, Executor: sandboxtest.LocalRunner{Dir: ws.Root}, Checker: policy.NewChecker(policy.DefaultRules()),
		Identities: store,
	})
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, tl := range toolSet {
		if info, err := tl.Info(context.Background()); err == nil {
			names[info.Name] = true
		}
	}
	for _, want := range []string{"identity_add", "identity_list", "identity_replay", "compare_identities"} {
		if !names[want] {
			t.Fatalf("Build with Identities configured did not append %s; got %v", want, names)
		}
	}
}

func TestBuildOmitsIdentityToolsWhenNotConfigured(t *testing.T) {
	ws, err := NewWorkspace(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	toolSet, err := Build(Config{Workspace: ws, Executor: sandboxtest.LocalRunner{Dir: ws.Root}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tl := range toolSet {
		if info, err := tl.Info(context.Background()); err == nil && info.Name == "identity_add" {
			t.Fatal("identity_add present without an IdentityStore configured")
		}
	}
}
