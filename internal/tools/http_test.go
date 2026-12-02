package tools

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"parrier/internal/policy"
)

func TestHTTPRequestSuccessAndBans(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redir" {
			http.Redirect(w, r, "https://agency.gov/", http.StatusFound)
			return
		}
		w.Header().Set("X-Test", "yes")
		_, _ = w.Write([]byte("hello-http"))
	}))
	defer server.Close()
	ws, _ := NewWorkspace(t.TempDir())
	checker := policy.NewChecker(policy.Rules{BannedDomains: []string{"gov"}}) // the default is permissive; this test configures a ban
	tl, err := newHTTPTool(ws, checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	out, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{"url": server.URL + "/ok"}))
	if err != nil || !strings.Contains(out, "hello-http") || !strings.Contains(out, "X-Test: yes") {
		t.Fatalf("http: %q %v", out, err)
	}
	if _, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{"url": "https://agency.gov/"})); err == nil {
		t.Fatal("banned URL accepted")
	}
	if _, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{"url": server.URL + "/redir"})); err == nil || !strings.Contains(err.Error(), "restricted") {
		t.Fatalf("banned redirect: %v", err)
	}
}

func TestHTTPRequestHonorsProxy(t *testing.T) {
	var saw []string
	// The surf client tunnels EVERYTHING through CONNECT (it owns the TLS
	// handshake end to end), so a bare httptest handler that just writes a
	// body gets an EOF. This proxy answers CONNECT with a hijacked tunnel and
	// serves the request inside it, like a real MITM proxy (Caido) does.
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		saw = append(saw, r.URL.Host+r.Host+r.RequestURI)
		if r.Method == http.MethodConnect {
			hj, ok := w.(http.Hijacker)
			if !ok {
				return
			}
			conn, _, err := hj.Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
			req, err := http.ReadRequest(bufio.NewReader(conn))
			if err == nil {
				saw = append(saw, req.URL.Host+req.Host)
			}
			if err != nil {
				return
			}
			body := "proxied"
			fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
			return
		}
		_, _ = w.Write([]byte("proxied"))
	}))
	defer proxy.Close()
	ws, _ := NewWorkspace(t.TempDir())
	tl, err := newHTTPTool(ws, policy.NewChecker(policy.DefaultRules()), HTTPConfig{ProxyURL: proxy.URL})
	if err != nil {
		t.Fatal(err)
	}
	out, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{"url": "http://example.invalid/x"}))
	if err != nil || !strings.Contains(out, "proxied") {
		t.Fatalf("proxy: %q %v", out, err)
	}
	// The target must have reached the proxy (surf materializes the default
	// port; stray empty-host keepalive probes are ignored).
	for _, h := range saw {
		if strings.Contains(h, "example.invalid") {
			return
		}
	}
	t.Fatalf("proxy never saw the target: %v", saw)
}
