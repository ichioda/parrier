package tools

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"parrier/internal/policy"
)

// ---- probe_ssrf -----------------------------------------------------------

// ssrfDiffServer returns a short "ok" page normally, but a distinct longer
// error page whenever the "u" param contains the configured callback host —
// simulating a backend that tries (and fails differently) to reach an
// attacker-controlled fetch target.
func ssrfDiffServer(t *testing.T, callbackHost string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := r.URL.Query().Get("u")
		if strings.Contains(u, callbackHost) {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("upstream fetch failed: could not connect to " + callbackHost))
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
}

func TestProbeSSRFResponseDiffIndicator(t *testing.T) {
	server := ssrfDiffServer(t, "attacker.invalid")
	defer server.Close()
	checker := policy.NewChecker(policy.DefaultRules())
	client, err := newPolicyHTTPClient(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := newProbeSSRFTool(checker, noRedirectClient(client))
	if err != nil {
		t.Fatal(err)
	}
	out, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{
		"url": server.URL + "/?u=https://safe.invalid/x", "param": "u",
		"callback_url": "https://attacker.invalid/cb",
	}))
	if err != nil {
		t.Fatalf("probe_ssrf: %v", err)
	}
	var decoded struct {
		Indicator string `json:"indicator"`
		Results   []struct {
			Variant   string `json:"variant"`
			Indicator string `json:"indicator"`
		} `json:"results"`
	}
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("decode: %v\n%s", err, out)
	}
	if decoded.Indicator != "response_diff" {
		t.Fatalf("overall indicator = %q, want response_diff: %s", decoded.Indicator, out)
	}
	found := false
	for _, r := range decoded.Results {
		if r.Variant == "full" {
			found = true
			if r.Indicator != "response_diff" {
				t.Errorf("full variant indicator = %q, want response_diff", r.Indicator)
			}
		}
	}
	if !found {
		t.Fatalf("missing full variant result: %s", out)
	}
}

func TestProbeSSRFCleanNoIndicator(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("static, never changes"))
	}))
	defer server.Close()
	checker := policy.NewChecker(policy.DefaultRules())
	client, err := newPolicyHTTPClient(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := newProbeSSRFTool(checker, noRedirectClient(client))
	if err != nil {
		t.Fatal(err)
	}
	out, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{
		"url": server.URL + "/?u=x", "param": "u",
		"callback_url": "https://attacker.invalid/cb",
	}))
	if err != nil {
		t.Fatalf("probe_ssrf: %v", err)
	}
	var decoded struct {
		Indicator string `json:"indicator"`
	}
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("decode: %v\n%s", err, out)
	}
	if decoded.Indicator != "none" {
		t.Fatalf("overall indicator = %q, want none: %s", decoded.Indicator, out)
	}
}

func TestProbeSSRFRejectsLocalCallback(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()
	checker := policy.NewChecker(policy.DefaultRules())
	client, err := newPolicyHTTPClient(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := newProbeSSRFTool(checker, noRedirectClient(client))
	if err != nil {
		t.Fatal(err)
	}
	cases := []string{
		"http://localhost/cb",
		"http://127.0.0.1/cb",
		"http://169.254.169.254/latest/meta-data/",
		"http://metadata.google.internal/computeMetadata/v1/",
		"http://10.0.0.5/cb",
	}
	for _, cb := range cases {
		if _, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{
			"url": server.URL + "/?u=x", "param": "u", "callback_url": cb,
		})); err == nil {
			t.Errorf("callback_url %q accepted, want refusal", cb)
		}
	}
}

func TestProbeSSRFMissingCallbackRejected(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()
	checker := policy.NewChecker(policy.DefaultRules())
	client, err := newPolicyHTTPClient(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := newProbeSSRFTool(checker, noRedirectClient(client))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{
		"url": server.URL + "/?u=x", "param": "u",
	})); err == nil {
		t.Fatal("missing callback_url accepted")
	}
}

func TestProbeSSRFBannedURLRefusedWithoutRequest(t *testing.T) {
	requested := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requested = true
	}))
	defer server.Close()
	checker := policy.NewChecker(policy.Rules{BannedDomains: []string{"agency.gov"}})
	client, err := newPolicyHTTPClient(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := newProbeSSRFTool(checker, noRedirectClient(client))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{
		"url": "https://agency.gov/?u=x", "param": "u", "callback_url": "https://attacker.invalid/cb",
	})); err == nil {
		t.Fatal("banned URL accepted")
	}
	if requested {
		t.Fatal("banned URL reached the network")
	}
	_ = server
}

// ---- probe_upload ----------------------------------------------------------

func uploadServer(t *testing.T, accept bool) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte("bad multipart"))
			return
		}
		if !accept {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte("invalid file type"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("uploaded ok"))
	}))
}

func TestProbeUploadAccepted(t *testing.T) {
	server := uploadServer(t, true)
	defer server.Close()
	checker := policy.NewChecker(policy.DefaultRules())
	client, err := newPolicyHTTPClient(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := newProbeUploadTool(checker, noRedirectClient(client))
	if err != nil {
		t.Fatal(err)
	}
	out, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{
		"url": server.URL + "/upload", "file_field": "file",
		"filename": "marker.txt", "content_type": "text/plain", "content": "parrier-probe-marker",
	}))
	if err != nil {
		t.Fatalf("probe_upload: %v", err)
	}
	var decoded struct {
		Accepted bool `json:"accepted"`
		Status   int  `json:"status"`
	}
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("decode: %v\n%s", err, out)
	}
	if !decoded.Accepted || decoded.Status != 200 {
		t.Fatalf("accepted=%v status=%d, want true/200: %s", decoded.Accepted, decoded.Status, out)
	}
}

func TestProbeUploadRejectedBySignature(t *testing.T) {
	server := uploadServer(t, false)
	defer server.Close()
	checker := policy.NewChecker(policy.DefaultRules())
	client, err := newPolicyHTTPClient(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := newProbeUploadTool(checker, noRedirectClient(client))
	if err != nil {
		t.Fatal(err)
	}
	out, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{
		"url": server.URL + "/upload", "file_field": "file",
		"filename": "marker.txt", "content_type": "text/plain", "content": "parrier-probe-marker",
	}))
	if err != nil {
		t.Fatalf("probe_upload: %v", err)
	}
	var decoded struct {
		Accepted bool `json:"accepted"`
	}
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("decode: %v\n%s", err, out)
	}
	if decoded.Accepted {
		t.Fatalf("accepted=true, want false (server signaled invalid file type): %s", out)
	}
}

func TestProbeUploadRefusesExecutableExtension(t *testing.T) {
	server := uploadServer(t, true)
	defer server.Close()
	checker := policy.NewChecker(policy.DefaultRules())
	client, err := newPolicyHTTPClient(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := newProbeUploadTool(checker, noRedirectClient(client))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"shell.php", "../../etc/x.jsp", "x.exe", "x.py"} {
		if _, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{
			"url": server.URL + "/upload", "file_field": "file",
			"filename": name, "content_type": "text/plain", "content": "x",
		})); err == nil {
			t.Errorf("filename %q accepted, want refusal", name)
		}
	}
}

func TestProbeUploadRefusesOversizedContent(t *testing.T) {
	server := uploadServer(t, true)
	defer server.Close()
	checker := policy.NewChecker(policy.DefaultRules())
	client, err := newPolicyHTTPClient(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := newProbeUploadTool(checker, noRedirectClient(client))
	if err != nil {
		t.Fatal(err)
	}
	big := strings.Repeat("a", 2000)
	if _, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{
		"url": server.URL + "/upload", "file_field": "file",
		"filename": "marker.txt", "content_type": "text/plain", "content": big,
	})); err == nil {
		t.Fatal("oversized content accepted")
	}
}

// ---- probe_jwt --------------------------------------------------------

func makeTestJWT(t *testing.T, header, payload map[string]any) string {
	t.Helper()
	hb, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	pb, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(pb) + ".sig"
}

func TestProbeJWTDecodeAndFlags(t *testing.T) {
	checker := policy.NewChecker(policy.DefaultRules())
	client, err := newPolicyHTTPClient(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := newProbeJWTTool(checker, noRedirectClient(client))
	if err != nil {
		t.Fatal(err)
	}
	token := makeTestJWT(t,
		map[string]any{"alg": "none", "typ": "JWT"},
		map[string]any{"sub": "user1"}, // no exp
	)
	out, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{"token": token}))
	if err != nil {
		t.Fatalf("probe_jwt: %v", err)
	}
	var decoded struct {
		Alg   string   `json:"alg"`
		Flags []string `json:"flags"`
	}
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("decode: %v\n%s", err, out)
	}
	if decoded.Alg != "none" {
		t.Fatalf("alg = %q, want none: %s", decoded.Alg, out)
	}
	joined := strings.Join(decoded.Flags, " | ")
	if !strings.Contains(joined, "alg:none") {
		t.Errorf("flags missing alg:none: %v", decoded.Flags)
	}
	if !strings.Contains(joined, "missing exp") {
		t.Errorf("flags missing missing-exp: %v", decoded.Flags)
	}
}

func TestProbeJWTLongLivedExpFlag(t *testing.T) {
	checker := policy.NewChecker(policy.DefaultRules())
	client, err := newPolicyHTTPClient(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := newProbeJWTTool(checker, noRedirectClient(client))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	token := makeTestJWT(t,
		map[string]any{"alg": "HS256", "typ": "JWT"},
		map[string]any{"sub": "user1", "iat": now.Unix(), "exp": now.Add(2 * 365 * 24 * time.Hour).Unix()},
	)
	out, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{"token": token}))
	if err != nil {
		t.Fatalf("probe_jwt: %v", err)
	}
	var decoded struct {
		Flags []string `json:"flags"`
	}
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("decode: %v\n%s", err, out)
	}
	joined := strings.Join(decoded.Flags, " | ")
	if !strings.Contains(joined, "long-lived") {
		t.Errorf("flags missing long-lived: %v", decoded.Flags)
	}
	if !strings.Contains(joined, "HS256") {
		t.Errorf("flags missing HS256 key-confusion note: %v", decoded.Flags)
	}
}

func TestProbeJWTOptionalRequestReportsStatus(t *testing.T) {
	token := makeTestJWT(t, map[string]any{"alg": "HS256"}, map[string]any{"sub": "u"})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if auth == "Bearer "+token {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()
	checker := policy.NewChecker(policy.DefaultRules())
	client, err := newPolicyHTTPClient(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := newProbeJWTTool(checker, noRedirectClient(client))
	if err != nil {
		t.Fatal(err)
	}
	out, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{
		"token": token, "url": server.URL,
	}))
	if err != nil {
		t.Fatalf("probe_jwt: %v", err)
	}
	var decoded struct {
		Request struct {
			Status int `json:"status"`
		} `json:"request"`
	}
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("decode: %v\n%s", err, out)
	}
	if decoded.Request.Status != 200 {
		t.Fatalf("request.status = %d, want 200 (original token forwarded unmodified): %s", decoded.Request.Status, out)
	}
}

func TestProbeJWTBannedURLRefused(t *testing.T) {
	checker := policy.NewChecker(policy.Rules{BannedDomains: []string{"agency.gov"}})
	client, err := newPolicyHTTPClient(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := newProbeJWTTool(checker, noRedirectClient(client))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{
		"token": "a.b.c", "url": "https://agency.gov/whoami",
	})); err == nil {
		t.Fatal("banned URL accepted")
	}
}

// ---- probe_graphql ------------------------------------------------------

func graphqlServer(t *testing.T, introspectionEnabled bool) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Query string `json:"query"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if strings.Contains(body.Query, "__schema") {
			if !introspectionEnabled {
				_, _ = w.Write([]byte(`{"errors":[{"message":"introspection disabled"}]}`))
				return
			}
			_, _ = w.Write([]byte(`{"data":{"__schema":{"types":[{"name":"Query","kind":"OBJECT","fields":[{"name":"ping","args":[]}]}]}}}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":{"ping":"pong"}}`))
	}))
}

func TestProbeGraphQLIntrospectionEnabled(t *testing.T) {
	server := graphqlServer(t, true)
	defer server.Close()
	checker := policy.NewChecker(policy.DefaultRules())
	client, err := newPolicyHTTPClient(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := newProbeGraphQLTool(checker, noRedirectClient(client))
	if err != nil {
		t.Fatal(err)
	}
	out, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{
		"url": server.URL, "query": "{ping}",
	}))
	if err != nil {
		t.Fatalf("probe_graphql: %v", err)
	}
	var decoded struct {
		IntrospectionEnabled bool `json:"introspection_enabled"`
		QueryResult          struct {
			Data map[string]any `json:"data"`
		} `json:"query_result"`
	}
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("decode: %v\n%s", err, out)
	}
	if !decoded.IntrospectionEnabled {
		t.Fatalf("introspection_enabled = false, want true: %s", out)
	}
	if decoded.QueryResult.Data["ping"] != "pong" {
		t.Fatalf("query_result.data.ping = %v, want pong: %s", decoded.QueryResult.Data["ping"], out)
	}
}

func TestProbeGraphQLIntrospectionDisabled(t *testing.T) {
	server := graphqlServer(t, false)
	defer server.Close()
	checker := policy.NewChecker(policy.DefaultRules())
	client, err := newPolicyHTTPClient(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := newProbeGraphQLTool(checker, noRedirectClient(client))
	if err != nil {
		t.Fatal(err)
	}
	out, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{"url": server.URL}))
	if err != nil {
		t.Fatalf("probe_graphql: %v", err)
	}
	var decoded struct {
		IntrospectionEnabled bool `json:"introspection_enabled"`
	}
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("decode: %v\n%s", err, out)
	}
	if decoded.IntrospectionEnabled {
		t.Fatalf("introspection_enabled = true, want false: %s", out)
	}
}

func TestProbeGraphQLBannedURLRefused(t *testing.T) {
	checker := policy.NewChecker(policy.Rules{BannedDomains: []string{"agency.gov"}})
	client, err := newPolicyHTTPClient(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := newProbeGraphQLTool(checker, noRedirectClient(client))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{
		"url": "https://agency.gov/graphql",
	})); err == nil {
		t.Fatal("banned URL accepted")
	}
}

// ---- probe_race ---------------------------------------------------------

func TestProbeRaceGETConsistent(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("stable"))
	}))
	defer server.Close()
	checker := policy.NewChecker(policy.DefaultRules())
	client, err := newPolicyHTTPClient(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := newProbeRaceTool(checker, noRedirectClient(client))
	if err != nil {
		t.Fatal(err)
	}
	out, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{
		"url": server.URL, "requests": 8,
	}))
	if err != nil {
		t.Fatalf("probe_race: %v", err)
	}
	var decoded struct {
		Indicator string            `json:"indicator"`
		Results   []probeRaceResult `json:"results"`
	}
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("decode: %v\n%s", err, out)
	}
	if decoded.Indicator != "consistent" {
		t.Fatalf("indicator = %q, want consistent: %s", decoded.Indicator, out)
	}
	if len(decoded.Results) != 8 {
		t.Fatalf("got %d results, want 8", len(decoded.Results))
	}
}

func TestProbeRaceRefusesWriteMethodByDefault(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()
	checker := policy.NewChecker(policy.DefaultRules())
	client, err := newPolicyHTTPClient(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := newProbeRaceTool(checker, noRedirectClient(client))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{
		"url": server.URL, "method": "POST",
	})); err == nil {
		t.Fatal("POST accepted without allow_state_change")
	}
}

func TestProbeRaceRefusesDestructiveMethodEvenWithFlag(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()
	checker := policy.NewChecker(policy.DefaultRules())
	client, err := newPolicyHTTPClient(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := newProbeRaceTool(checker, noRedirectClient(client))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{
		"url": server.URL, "method": "DELETE", "allow_state_change": true,
	})); err == nil {
		t.Fatal("DELETE accepted even with allow_state_change")
	}
}

func TestProbeRaceStateChangeCappedAtFive(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()
	checker := policy.NewChecker(policy.DefaultRules())
	client, err := newPolicyHTTPClient(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := newProbeRaceTool(checker, noRedirectClient(client))
	if err != nil {
		t.Fatal(err)
	}
	out, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{
		"url": server.URL, "method": "POST", "allow_state_change": true, "requests": 50,
	}))
	if err != nil {
		t.Fatalf("probe_race: %v", err)
	}
	var decoded struct {
		Requests int `json:"requests"`
	}
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("decode: %v\n%s", err, out)
	}
	if decoded.Requests != 5 {
		t.Fatalf("requests = %d, want capped at 5", decoded.Requests)
	}
}

func TestProbeRaceBannedURLRefusedWithoutRequest(t *testing.T) {
	requested := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requested = true
	}))
	defer server.Close()
	checker := policy.NewChecker(policy.Rules{BannedDomains: []string{"agency.gov"}})
	client, err := newPolicyHTTPClient(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := newProbeRaceTool(checker, noRedirectClient(client))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{
		"url": "https://agency.gov/",
	})); err == nil {
		t.Fatal("banned URL accepted")
	}
	if requested {
		t.Fatal("banned URL reached the network")
	}
	_ = server
}

// ---- probe_business_logic -------------------------------------------------

func TestProbeBusinessLogicChecklistCoversInvariants(t *testing.T) {
	tl, err := newProbeBusinessLogicTool()
	if err != nil {
		t.Fatal(err)
	}
	out, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{
		"flow":  "checkout",
		"roles": []string{"customer", "admin"},
		"steps": []string{"create order", "apply coupon", "pay"},
	}))
	if err != nil {
		t.Fatalf("probe_business_logic: %v", err)
	}
	var decoded struct {
		Checklist []probeBusinessLogicItem `json:"checklist"`
	}
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("decode: %v\n%s", err, out)
	}
	want := []string{
		"sequence_skipping", "replay", "parameter_tampering", "role_tenant_boundary",
		"amount_quantity_price", "idempotency", "approval_bypass", "race",
	}
	got := map[string]bool{}
	for _, item := range decoded.Checklist {
		got[item.Invariant] = true
	}
	for _, w := range want {
		if !got[w] {
			t.Errorf("checklist missing invariant %q: %s", w, out)
		}
	}
}

func TestProbeBusinessLogicRequiresFlow(t *testing.T) {
	tl, err := newProbeBusinessLogicTool()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{})); err == nil {
		t.Fatal("empty flow accepted")
	}
}

// ---- wiring --------------------------------------------------------------

func TestNewProbeToolsNamesComplete(t *testing.T) {
	checker := policy.NewChecker(policy.DefaultRules())
	tools, err := newProbeTools(checker, HTTPConfig{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, tl := range tools {
		info, _ := tl.Info(context.Background())
		names[info.Name] = true
	}
	for _, want := range []string{
		"probe_sqli", "probe_xss", "probe_ssrf", "probe_upload",
		"probe_jwt", "probe_graphql", "probe_race", "probe_business_logic",
	} {
		if !names[want] {
			t.Errorf("missing tool %q among %v", want, names)
		}
	}
}
