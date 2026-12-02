package proxy

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func okProxy(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			w.WriteHeader(http.StatusOK)
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			reader := bufio.NewReader(conn)
			for {
				line, err := reader.ReadString('\n')
				if err != nil || line == "\r\n" {
					break
				}
			}
			_, _ = fmt.Fprint(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 54\r\nX-Proxy-Used: yes\r\n\r\n{\"ip\":\"203.0.113.7\",\"city\":\"Testville\",\"country\":\"ZZ\"}")
			return
		}
		w.Header().Set("X-Proxy-Used", "yes")
		w.Header().Set("Content-Length", "2")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
}

func TestPoolAddPersistMaskAndFresh(t *testing.T) {
	path := t.TempDir() + "/proxies.json"
	p, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	proxyURL := "http://user:pass@127.0.0.1:8080"
	secondURL := "http://127.0.0.1:8081"
	added, invalid, err := p.Add([]string{proxyURL, secondURL, proxyURL, "not-a-url"})
	if err != nil || added != 2 || len(invalid) != 1 {
		t.Fatalf("added=%d invalid=%v err=%v", added, invalid, err)
	}
	if masked := Mask(proxyURL); strings.Contains(masked, "user") || strings.Contains(masked, "pass") {
		t.Fatalf("mask leaks credentials: %s", masked)
	}
	if _, err := p.Fresh("", ""); err == nil || !strings.Contains(err.Error(), "no tested proxies") {
		t.Fatalf("untested proxy became eligible: %v", err)
	}

	server := okProxy(t)
	defer server.Close()
	entries := p.Entries()
	for _, e := range entries {
		// Route the persisted URL through the local test proxy by using its URL
		// directly as the candidate; this proxy accepts everything.
		p.entries[0].URL = server.URL
		p.entries[1].URL = server.URL
		p.testOne(context.Background(), e.ID, "http://target.invalid/")
	}
	first, err := p.Fresh("", "")
	if err != nil {
		t.Fatal(err)
	}
	second, _ := p.Fresh("", "")
	third, _ := p.Fresh("", "")
	if first == second || first != third {
		t.Fatalf("round robin=%q %q %q", first, second, third)
	}
	loaded, err := Load(path)
	if err != nil || len(loaded.Entries()) != 2 || !loaded.Entries()[0].Healthy {
		t.Fatalf("persisted pool=%+v err=%v", loaded.Entries(), err)
	}
}

func TestPoolHealthFailureAndRecovery(t *testing.T) {
	status := http.StatusForbidden
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Logf("proxy request: %s %s proto=%s status=%d", r.Method, r.RequestURI, r.Proto, status)
		if status == http.StatusOK && r.Method == http.MethodConnect {
			w.WriteHeader(http.StatusOK)
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			reader := bufio.NewReader(conn)
			for {
				line, err := reader.ReadString('\n')
				if err != nil || line == "\r\n" {
					break
				}
			}
			_, _ = fmt.Fprint(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
			return
		}
		w.Header().Set("Content-Length", "2")
		w.WriteHeader(status)
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()
	p, _ := Load(t.TempDir() + "/proxies.json")
	if _, _, err := p.Add([]string{server.URL}); err != nil {
		t.Fatal(err)
	}
	id := p.Entries()[0].ID
	p.testOne(context.Background(), id, "http://target.invalid/")
	t.Logf("after failed test: %+v", p.Entries()[0])
	if p.Entries()[0].Healthy {
		t.Fatal("403 was marked healthy")
	}
	status = http.StatusOK
	p.testOne(context.Background(), id, "http://target.invalid/")
	t.Logf("after recovery test: %+v", p.Entries()[0])
	if !p.Entries()[0].Healthy {
		t.Fatal("successful retest did not revive the proxy")
	}
	if _, err := p.Fresh("", ""); err != nil {
		t.Fatal(err)
	}
}

func TestPoolFreshSkipsBlockedAndRetires(t *testing.T) {
	server := okProxy(t)
	defer server.Close()
	p, _ := Load(t.TempDir() + "/proxies.json")
	p.entries = []Entry{{ID: "p1", URL: server.URL}, {ID: "p2", URL: server.URL}}
	p.testOne(context.Background(), "p1", "http://target.invalid/")
	p.testOne(context.Background(), "p2", "http://target.invalid/")

	id, err := p.Fresh("p1", "blocked by target")
	if err != nil || id != "p2" {
		t.Fatalf("blocked p1 => %q err=%v", id, err)
	}
	for i := 0; i < 2; i++ {
		if _, err := p.Fresh("p1", "blocked again"); err != nil {
			t.Fatal(err)
		}
	}
	if p.Entries()[0].Healthy {
		t.Fatal("three blocks did not retire p1")
	}
	if _, err := p.Fresh("p2", "blocked again"); err == nil || !strings.Contains(err.Error(), "no alternative") {
		t.Fatalf("exhausted pool should fail honestly: %v", err)
	}
}

func TestPoolFreshRetestCooldownAndRevival(t *testing.T) {
	server := okProxy(t)
	defer server.Close()
	p, _ := Load(t.TempDir() + "/proxies.json")
	p.entries = []Entry{{ID: "p1", URL: server.URL}}
	if err := p.TestAll(context.Background(), "http://target.invalid/"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		_, _ = p.Fresh("p1", "blocked")
	}
	if p.Entries()[0].Healthy {
		t.Fatal("three blocks did not retire p1")
	}
	if _, err := p.Fresh("", ""); err == nil {
		t.Fatal("retired proxy was re-tested before the cooldown elapsed")
	}
	p.mu.Lock()
	p.entries[0].LastChecked = time.Now().UTC().Add(-retestCooldown - time.Minute)
	p.mu.Unlock()
	if _, err := p.Fresh("", ""); err != nil {
		t.Fatalf("cooldown elapsed but automatic re-test did not revive the proxy: %v", err)
	}
	if !p.Entries()[0].Healthy {
		t.Fatal("automatic re-test did not mark the proxy healthy")
	}
}

func TestPoolTestURLPersistedForRetests(t *testing.T) {
	server := okProxy(t)
	defer server.Close()
	path := t.TempDir() + "/proxies.json"
	p, _ := Load(path)
	p.entries = []Entry{{ID: "p1", URL: server.URL}, {ID: "p2", URL: server.URL}}
	if err := p.TestAll(context.Background(), "http://target.invalid/"); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.testURL != "http://target.invalid/" {
		t.Fatalf("test URL not persisted for automatic re-tests: %q", loaded.testURL)
	}
	// A retired entry in the reloaded pool revives through Fresh once the
	// cooldown has passed, proving the remembered URL is actually used.
	loaded.mu.Lock()
	loaded.entries[0].Healthy = false
	loaded.entries[0].Tested = true
	loaded.entries[0].LastChecked = time.Now().UTC().Add(-retestCooldown - time.Minute)
	loaded.mu.Unlock()
	if _, err := loaded.Fresh("", ""); err != nil {
		t.Fatalf("reloaded pool did not re-test its retired entry: %v", err)
	}
	if !loaded.Entries()[0].Healthy {
		t.Fatal("reloaded pool re-test did not revive the entry")
	}
}

func TestPoolAgentNotice(t *testing.T) {
	p, _ := Load(t.TempDir() + "/proxies.json")
	if got := p.AgentNotice(); !strings.Contains(got, "empty") {
		t.Fatalf("empty pool notice: %q", got)
	}
	p.entries = []Entry{{ID: "p1", URL: "http://127.0.0.1:1"}}
	if got := p.AgentNotice(); !strings.Contains(got, "none tested healthy") {
		t.Fatalf("untested pool notice: %q", got)
	}
	server := okProxy(t)
	defer server.Close()
	p.entries = []Entry{{ID: "p1", URL: server.URL, Healthy: true}, {ID: "p2", URL: server.URL}}
	if got := p.AgentNotice(); !strings.Contains(got, "2 proxies, 1 tested healthy") || !strings.Contains(got, "get_fresh_proxy") {
		t.Fatalf("healthy pool notice: %q", got)
	}
}

func TestPoolClientUsesSelectedProxy(t *testing.T) {
	server := okProxy(t)
	defer server.Close()
	p, _ := Load(t.TempDir() + "/proxies.json")
	p.entries = []Entry{{ID: "p1", URL: server.URL}}
	p.testOne(context.Background(), "p1", "http://target.invalid/")
	client, err := p.Client("p1")
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Get("http://target.invalid/path")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.Header.Get("X-Proxy-Used") != "yes" {
		t.Fatal("request did not pass through the selected proxy")
	}
	if _, err := p.Client("missing"); err == nil || !strings.Contains(err.Error(), "unknown proxy") {
		t.Fatalf("unknown client id: %v", err)
	}
}

func ExampleMask() {
	fmt.Println(Mask("http://user:pass@example.com:8080"))
	// Output: http://***@example.com:8080
}

func TestPoolSingleStickyFailoverAndRoundRobin(t *testing.T) {
	server := okProxy(t)
	defer server.Close()
	p, _ := Load(t.TempDir() + "/proxies.json")
	p.entries = []Entry{{ID: "p1", URL: server.URL}, {ID: "p2", URL: server.URL}}
	p.testOne(context.Background(), "p1", "http://target.invalid/")
	p.testOne(context.Background(), "p2", "http://target.invalid/")

	if err := p.SetMode("single"); err != nil {
		t.Fatal(err)
	}
	first, _ := p.Fresh("", "")
	second, _ := p.Fresh("", "")
	if first != second {
		t.Fatalf("single mode rotated early: %q then %q", first, second)
	}
	blocked, err := p.Fresh(first, "blocked")
	if err != nil || blocked == first {
		t.Fatalf("single failover did not move to the next proxy: %q err=%v", blocked, err)
	}
	sticky, _ := p.Fresh("", "")
	if sticky != blocked {
		t.Fatalf("single failover did not stick: %q then %q", blocked, sticky)
	}
	if err := p.SetMode("pool"); err != nil {
		t.Fatal(err)
	}
	a, _ := p.Fresh("", "")
	b, _ := p.Fresh("", "")
	if a == b {
		t.Fatalf("pool mode did not rotate: %q then %q", a, b)
	}
}

func TestPoolTestResultIncludesLatencyExitIPAndGeo(t *testing.T) {
	server := okProxy(t)
	defer server.Close()
	geoServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			w.WriteHeader(http.StatusOK)
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			body := `{"ip":"203.0.113.7","city":"Testville","country":"ZZ"}`
			_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ip":"203.0.113.7","city":"Testville","country":"ZZ"}`))
	}))
	defer geoServer.Close()
	oldURL := exitInfoURL
	exitInfoURL = geoServer.URL
	defer func() { exitInfoURL = oldURL }()

	p, _ := Load(t.TempDir() + "/proxies.json")
	p.entries = []Entry{{ID: "p1", URL: server.URL}}
	p.testOne(context.Background(), "p1", "http://target.invalid/")
	e := p.Entries()[0]
	if !e.Healthy || e.LatencyMS < 0 || e.ExitIP != "203.0.113.7" || e.Geo != "Testville, ZZ" {
		t.Fatalf("test result missing evidence: %+v", e)
	}
}
