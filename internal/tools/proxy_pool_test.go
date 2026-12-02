package tools

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"parrier/internal/proxy"
)

func proxyPoolTestServer(t *testing.T) *httptest.Server {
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
			_, _ = fmt.Fprint(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Proxy-Used: yes\r\n\r\nok")
			return
		}
		w.Header().Set("X-Proxy-Used", "yes")
		w.Header().Set("Content-Length", "2")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
}

func TestProxyPoolFreshToolAndHTTP(t *testing.T) {
	first := proxyPoolTestServer(t)
	defer first.Close()
	second := proxyPoolTestServer(t)
	defer second.Close()
	pool, _ := proxy.Load(t.TempDir() + "/proxies.json")
	if _, _, err := pool.Add([]string{first.URL, second.URL}); err != nil {
		t.Fatal(err)
	}
	if err := pool.TestAll(context.Background(), "http://target.invalid/"); err != nil {
		t.Fatal(err)
	}
	entries := pool.Entries()
	blocked := entries[0].ID
	want := entries[1].ID

	fresh, err := newFreshProxyTool(HTTPConfig{Pool: pool})
	if err != nil {
		t.Fatal(err)
	}
	out, err := fresh.InvokableRun(context.Background(), fmt.Sprintf(`{"blocked_proxy_id":%q,"reason":"HTTP 429"}`, blocked))
	if err != nil {
		t.Fatal(err)
	}
	var result map[string]any
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatal(err)
	}
	if result["proxy_id"] != want {
		t.Fatalf("fresh proxy result=%s", out)
	}
	if strings.Contains(out, first.URL) || strings.Contains(out, second.URL) || strings.Contains(out, "http://") {
		t.Fatalf("proxy URL leaked to the agent: %s", out)
	}

	ws := &Workspace{Root: t.TempDir()}
	body, err := runHTTP(context.Background(), ws, nil, http.DefaultClient, pool, &HTTPRequestInput{
		URL: "http://target.invalid/path", ProxyID: want,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body, "X-Proxy-Used: yes") {
		t.Fatalf("http_request did not use the selected proxy:\n%s", body)
	}
	if strings.Contains(body, first.URL) || strings.Contains(body, second.URL) {
		t.Fatalf("proxy URL leaked into HTTP output: %s", body)
	}
	if _, err := runHTTP(context.Background(), ws, nil, http.DefaultClient, pool, &HTTPRequestInput{URL: "http://target.invalid/", ProxyID: "missing"}); err == nil || !strings.Contains(err.Error(), "unknown proxy") {
		t.Fatalf("unknown proxy id should fail honestly: %v", err)
	}
}

func TestProxyPoolFreshToolEmptyPoolIsActionable(t *testing.T) {
	pool, _ := proxy.Load(t.TempDir() + "/proxies.json")
	fresh, _ := newFreshProxyTool(HTTPConfig{Pool: pool})
	out, err := fresh.InvokableRun(context.Background(), `{}`)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "no tested proxies") || !strings.Contains(out, "/proxy") {
		t.Fatalf("empty pool guidance=%s", out)
	}
}
