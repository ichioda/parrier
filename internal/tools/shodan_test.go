package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cloudwego/eino/components/tool"
)

func shodanTestConfig(t *testing.T, key string, shodanSrv, idbSrv *httptest.Server) ShodanConfig {
	t.Helper()
	cfg := ShodanConfig{
		Client: shodanClientForTest(shodanSrv, idbSrv),
		getenv: func(string) string { return key },
	}
	if shodanSrv != nil {
		cfg.ShodanBase = shodanSrv.URL
	}
	if idbSrv != nil {
		cfg.InternetDBBase = idbSrv.URL
	}
	cfg.lookupAPIKey = func() string { return key }
	return cfg
}

func shodanClientForTest(a, b *httptest.Server) *http.Client {
	if a != nil {
		return a.Client()
	}
	if b != nil {
		return b.Client()
	}
	return &http.Client{}
}

func TestNetExposureKeylessHappyPath(t *testing.T) {
	idb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/8.8.8.8") {
			t.Errorf("path: %s", r.URL.Path)
		}
		if _, ok := r.URL.Query()["key"]; ok {
			t.Error("net_exposure must not send a key")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ip": "8.8.8.8", "ports": []int{53, 443},
			"cpes": []string{"cpe:2.3:a:google:dns"}, "hostnames": []string{"dns.google"},
			"tags": []string{"dns"}, "vulns": []string{"CVE-2020-1234"},
		})
	}))
	defer idb.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("shodan api must not be called by net_exposure: %s", r.URL.Path)
	}))
	defer srv.Close()
	tool, err := newExposureTool(shodanTestConfig(t, "", srv, idb))
	if err != nil {
		t.Fatal(err)
	}
	out := shodanRun(t, tool, `{"ip":"8.8.8.8"}`)
	for _, want := range []string{`"success":true`, `"ip":"8.8.8.8"`, `"CVE-2020-1234"`, `"cpe:2.3:a:google:dns"`} {
		if !strings.Contains(out, want) {
			t.Fatalf("output missing %s:\n%s", want, out)
		}
	}
}

func TestNetExposureRejectsNonIPv4(t *testing.T) {
	tool, err := newExposureTool(shodanTestConfig(t, "", nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tool.InvokableRun(context.Background(), `{"ip":"example.com"}`); err == nil {
		t.Fatal("hostname must be rejected: internetdb is IP-only")
	}
}

func TestShodanLookupNoKeyIsHonest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("no key, no request")
	}))
	defer srv.Close()
	tool, _ := newShodanLookupTool(shodanTestConfig(t, "", srv, nil))
	out := shodanRun(t, tool, `{"target":"1.1.1.1"}`)
	if !strings.Contains(out, `"success":false`) || !strings.Contains(out, shodanKeyEnv) {
		t.Fatalf("no-key honesty broken:\n%s", out)
	}
}

func TestShodanLookupDistills(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/shodan/host/45.1.1.1") {
			t.Errorf("path: %s", r.URL.Path)
		}
		if r.URL.Query().Get("key") != "k1" {
			t.Error("key not sent")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ip_str": "45.1.1.1", "hostnames": []string{"edge.example.com"},
			"os": "Linux", "asn": "AS64512", "isp": "ExampleTel", "last_update": "2026-10-30T00:00:00Z",
			"data": []map[string]any{
				{"port": 443, "transport": "tcp", "product": "nginx", "version": "1.18.0", "vulns": []string{"CVE-2021-23017"}},
				{"port": 22, "transport": "tcp", "product": "OpenSSH", "version": "8.2"},
			},
		})
	}))
	defer srv.Close()
	tool, _ := newShodanLookupTool(shodanTestConfig(t, "k1", srv, nil))
	out := shodanRun(t, tool, `{"target":"45.1.1.1"}`)
	for _, want := range []string{`"product":"nginx"`, `"CVE-2021-23017"`, `"AS64512"`} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %s:\n%s", want, out)
		}
	}
}

func TestShodanLookup403Credit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
		_, _ = w.Write([]byte(`{"error":"No query credits available"}`))
	}))
	defer srv.Close()
	tool, _ := newShodanLookupTool(shodanTestConfig(t, "k1", srv, nil))
	out := shodanRun(t, tool, `{"target":"1.2.3.4"}`)
	if !strings.Contains(out, "credits") {
		t.Fatalf("credit message lost:\n%s", out)
	}
}

func TestShodanSearchDistillsAndClamps(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("query") != "product:jenkins" {
			t.Errorf("query not escaped right: %s", q.Get("query"))
		}
		matches := make([]map[string]any, 0, 30)
		for i := 0; i < 30; i++ {
			matches = append(matches, map[string]any{
				"ip_str": "10.0.0." + itoa(i), "port": 8080, "product": "Jenkins",
				"version": "2.300", "hostnames": []string{"j" + itoa(i) + ".x.com"}, "vulns": []string{},
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"total": 1234, "matches": matches})
	}))
	defer srv.Close()
	tool, _ := newShodanSearchTool(shodanTestConfig(t, "k1", srv, nil))
	out := shodanRun(t, tool, `{"query":"product:jenkins","limit":5}`)
	if !strings.Contains(out, `"total":1234`) {
		t.Fatalf("total lost:\n%s", out)
	}
	if got := strings.Count(out, `"ip":"10.0.0.`); got != 5 {
		t.Fatalf("limit clamp: got %d matches, want 5", got)
	}
}

func itoa(i int) string { return fmt.Sprintf("%d", i) }

func shodanRun(t *testing.T, tl tool.InvokableTool, args string) string {
	t.Helper()
	out, err := tl.InvokableRun(context.Background(), args)
	if err != nil {
		t.Fatal(err)
	}
	return out
}
