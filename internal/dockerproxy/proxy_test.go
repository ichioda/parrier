package dockerproxy

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeDaemon stands in for dockerd. It records every request it receives and
// answers only the endpoints the tests exercise.
type fakeDaemon struct {
	mu         sync.Mutex
	hits       []string        // "METHOD path" in arrival order
	containers map[string]bool // existing containers; true means it carries parrier.sandbox
	createBody []byte
}

func (d *fakeDaemon) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	d.hits = append(d.hits, r.Method+" "+r.URL.Path)
	d.mu.Unlock()
	path := r.URL.Path
	switch {
	case strings.HasSuffix(path, "/attach") && strings.EqualFold(r.Header.Get("Upgrade"), "tcp"):
		d.echo(w)
	case r.Method == http.MethodPost && path == "/containers/create":
		body, _ := io.ReadAll(r.Body)
		d.mu.Lock()
		d.createBody = body
		d.mu.Unlock()
		writeJSON(w, http.StatusCreated, `{"Id":"fake"}`)
	case strings.HasPrefix(path, "/containers/") && strings.HasSuffix(path, "/json"):
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/containers/"), "/json")
		d.mu.Lock()
		owned, ok := d.containers[id]
		d.mu.Unlock()
		if !ok {
			writeJSON(w, http.StatusNotFound, `{"message":"No such container"}`)
			return
		}
		labels := "{}"
		if owned {
			labels = `{"parrier.sandbox":"1"}`
		}
		writeJSON(w, http.StatusOK, `{"Id":"`+id+`","Config":{"Labels":`+labels+`}}`)
	case strings.HasPrefix(path, "/containers/"):
		w.WriteHeader(http.StatusNoContent)
	default:
		writeJSON(w, http.StatusOK, `{}`)
	}
}

// echo answers an attach with 101 and then echoes five bytes, standing in for
// the daemon's raw stdin/stdout stream.
func (d *fakeDaemon) echo(w http.ResponseWriter) {
	conn, rw, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	fmt.Fprint(rw, "HTTP/1.1 101 UPGRADED\r\nUpgrade: tcp\r\nConnection: Upgrade\r\n\r\n")
	rw.Flush()
	buf := make([]byte, 5)
	if _, err := io.ReadFull(rw, buf); err != nil {
		return
	}
	rw.Write(buf)
	rw.Flush()
}

func (d *fakeDaemon) seen() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.hits...)
}

func (d *fakeDaemon) create() []byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.createBody
}

func writeJSON(w http.ResponseWriter, code int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	io.WriteString(w, body)
}

// syncBuf is an audit sink that tolerates concurrent handler writes.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func stackConfig(upstream string, audit io.Writer) Config {
	return Config{
		Upstream:       upstream,
		SandboxImages:  []string{testImage},
		SandboxNetwork: testNetwork,
		CapAdd:         []string{"NET_RAW"},
		RunsRoot:       testRuns,
		TargetsRoot:    testTargets,
		Audit:          audit,
	}
}

// newStack runs the fake daemon and the proxy in front of it and returns the
// proxy's base URL and its audit log.
func newStack(t *testing.T, d *fakeDaemon) (string, *syncBuf) {
	t.Helper()
	daemon := httptest.NewServer(d)
	t.Cleanup(daemon.Close)
	audit := &syncBuf{}
	h, err := NewHandler(stackConfig("tcp://"+daemon.Listener.Addr().String(), audit))
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(h)
	t.Cleanup(proxy.Close)
	return proxy.URL, audit
}

func call(t *testing.T, method, url string, body []byte) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(out)
}

func TestRoutesOutsideTheTableAreDenied(t *testing.T) {
	d := &fakeDaemon{}
	base, _ := newStack(t, d)
	cases := []struct{ method, path string }{
		{http.MethodGet, "/containers/json"},
		{http.MethodGet, "/info"},
		{http.MethodPost, "/build?t=x"},
		{http.MethodPost, "/containers/" + testName + "/exec"},
		{http.MethodGet, "/networks"},
		{http.MethodGet, "/images/json"},
		{http.MethodGet, "/events"},
		{http.MethodPost, "/containers/prune"},
		{http.MethodGet, "/volumes"},
		{http.MethodGet, "/v1.44"},
		{http.MethodGet, "/containers/../info"},
		{http.MethodPost, "//containers/create?name=" + testName},
		{http.MethodGet, "/v1.44/../info"},
		{http.MethodGet, "/_ping/.."},
	}
	for _, c := range cases {
		code, body := call(t, c.method, base+c.path, nil)
		if code != http.StatusForbidden || !strings.Contains(body, "parrier-dockerproxy: denied") {
			t.Errorf("%s %s: status %d body %q, want 403 denial", c.method, c.path, code, body)
		}
	}
	if hits := d.seen(); len(hits) != 0 {
		t.Fatalf("denied requests reached the daemon: %v", hits)
	}
}

func TestVersionPrefixIsStrippedForMatching(t *testing.T) {
	d := &fakeDaemon{}
	base, _ := newStack(t, d)
	if code, _ := call(t, http.MethodGet, base+"/v1.44/_ping", nil); code != http.StatusOK {
		t.Fatalf("versioned ping: status %d", code)
	}
	if got := d.seen(); len(got) != 1 || got[0] != "GET /v1.44/_ping" {
		t.Fatalf("daemon saw %v", got)
	}
}

func TestSandboxCreateIsForwardedUnchanged(t *testing.T) {
	d := &fakeDaemon{}
	base, _ := newStack(t, d)
	body := marshal(t, sandboxTop())
	code, out := call(t, http.MethodPost, base+"/containers/create?name="+testName, body)
	if code != http.StatusCreated {
		t.Fatalf("create: status %d body %s", code, out)
	}
	if got := d.create(); !bytes.Equal(got, body) {
		t.Fatalf("create body changed in transit:\n got %s\nwant %s", got, body)
	}
}

func TestRefusedCreateNeverReachesDaemon(t *testing.T) {
	d := &fakeDaemon{}
	base, audit := newStack(t, d)
	top := sandboxTop()
	hostConfig(top)["Privileged"] = true
	code, body := call(t, http.MethodPost, base+"/containers/create?name="+testName, marshal(t, top))
	if code != http.StatusForbidden || !strings.Contains(body, "Privileged") {
		t.Fatalf("privileged create: status %d body %s", code, body)
	}
	if hits := d.seen(); len(hits) != 0 {
		t.Fatalf("refused create reached the daemon: %v", hits)
	}
	if !strings.Contains(audit.String(), "dockerproxy: deny POST /containers/create") {
		t.Fatalf("audit missing denial line:\n%s", audit.String())
	}
}

func TestOversizedCreateIsRefused(t *testing.T) {
	d := &fakeDaemon{}
	base, _ := newStack(t, d)
	code, _ := call(t, http.MethodPost, base+"/containers/create?name="+testName, bytes.Repeat([]byte(" "), maxCreateBody+1))
	if code != http.StatusForbidden {
		t.Fatalf("oversized create: status %d", code)
	}
	if hits := d.seen(); len(hits) != 0 {
		t.Fatalf("oversized create reached the daemon: %v", hits)
	}
}

func TestImagePullAndInspectFollowTheAllowlist(t *testing.T) {
	d := &fakeDaemon{}
	base, _ := newStack(t, d)
	cases := []struct {
		method, path string
		want         int
	}{
		{http.MethodPost, "/images/create?fromImage=ichioda/parrier-sandbox&tag=0.1.6", http.StatusOK},
		{http.MethodPost, "/images/create?fromImage=alpine&tag=latest", http.StatusForbidden},
		{http.MethodPost, "/images/create?fromImage=ichioda/parrier-sandbox&tag=0.1.6&fromSrc=https://example.invalid/x.tar", http.StatusForbidden},
		{http.MethodPost, "/images/create?fromSrc=-&repo=ichioda/parrier-sandbox&tag=0.1.6", http.StatusForbidden},
		{http.MethodGet, "/images/ichioda/parrier-sandbox:0.1.6/json", http.StatusOK},
		{http.MethodGet, "/images/alpine/json", http.StatusForbidden},
		{http.MethodGet, "/images/json", http.StatusForbidden},
	}
	for _, c := range cases {
		if code, body := call(t, c.method, base+c.path, nil); code != c.want {
			t.Errorf("%s %s: status %d body %s, want %d", c.method, c.path, code, body, c.want)
		}
	}
}

func TestForeignContainerIsRefusedWithoutForwardingTheAction(t *testing.T) {
	d := &fakeDaemon{containers: map[string]bool{"foreign-abc": false}}
	base, _ := newStack(t, d)
	if code, _ := call(t, http.MethodPost, base+"/containers/foreign-abc/start", nil); code != http.StatusForbidden {
		t.Fatalf("foreign start: status %d, want 403", code)
	}
	for _, hit := range d.seen() {
		if strings.HasSuffix(hit, "/start") {
			t.Fatalf("foreign container action reached the daemon: %v", d.seen())
		}
	}
}

func TestOwnedContainerActionIsForwarded(t *testing.T) {
	d := &fakeDaemon{containers: map[string]bool{testName: true}}
	base, _ := newStack(t, d)
	if code, _ := call(t, http.MethodPost, base+"/containers/"+testName+"/start", nil); code != http.StatusNoContent {
		t.Fatalf("owned start: status %d, want 204", code)
	}
	found := false
	for _, hit := range d.seen() {
		found = found || hit == "POST /containers/"+testName+"/start"
	}
	if !found {
		t.Fatalf("owned start not forwarded: %v", d.seen())
	}
}

func TestUnknownContainerAnswersNoSuchContainer(t *testing.T) {
	d := &fakeDaemon{containers: map[string]bool{}}
	base, _ := newStack(t, d)
	code, body := call(t, http.MethodPost, base+"/containers/missing/start", nil)
	if code != http.StatusNotFound || strings.TrimSpace(body) != `{"message":"No such container"}` {
		t.Fatalf("missing container: status %d body %q", code, body)
	}
}

func TestAttachHijackRoundTripsRawBytes(t *testing.T) {
	d := &fakeDaemon{containers: map[string]bool{testName: true}}
	base, _ := newStack(t, d)
	conn, err := net.Dial("tcp", strings.TrimPrefix(base, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(conn, "POST /containers/%s/attach?stream=1&stdin=1 HTTP/1.1\r\nHost: docker\r\n"+
		"Connection: Upgrade\r\nUpgrade: tcp\r\nContent-Length: 0\r\n\r\n", testName)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("attach: status %d, want 101", resp.StatusCode)
	}
	fmt.Fprint(conn, "ping\n")
	got := make([]byte, 5)
	if _, err := io.ReadFull(br, got); err != nil {
		t.Fatalf("stream read: %v", err)
	}
	if string(got) != "ping\n" {
		t.Fatalf("stream echoed %q, want %q", got, "ping\n")
	}
}

func TestUpstreamDownAnswers502(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	h, err := NewHandler(stackConfig("tcp://"+addr, io.Discard))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	code, body := call(t, http.MethodGet, srv.URL+"/_ping", nil)
	if code != http.StatusBadGateway || !strings.Contains(body, "upstream unavailable") {
		t.Fatalf("dead upstream: status %d body %s", code, body)
	}
}

func TestNewHandlerRejectsUnsafeConfig(t *testing.T) {
	if _, err := NewHandler(stackConfig("tcp://127.0.0.1:2375", io.Discard)); err != nil {
		t.Fatalf("valid config refused: %v", err)
	}
	cases := map[string]func(*Config){
		"no images":        func(c *Config) { c.SandboxImages = nil },
		"no network":       func(c *Config) { c.SandboxNetwork = "" },
		"bridge network":   func(c *Config) { c.SandboxNetwork = "bridge" },
		"host network":     func(c *Config) { c.SandboxNetwork = "host" },
		"no runs root":     func(c *Config) { c.RunsRoot = "" },
		"filesystem root":  func(c *Config) { c.RunsRoot = "/" },
		"relative runs":    func(c *Config) { c.RunsRoot = "parrier_runs" },
		"no upstream":      func(c *Config) { c.Upstream = "" },
		"http upstream":    func(c *Config) { c.Upstream = "http://docker" },
		"tcp without port": func(c *Config) { c.Upstream = "tcp://docker" },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			c := stackConfig("tcp://127.0.0.1:2375", io.Discard)
			edit(&c)
			if _, err := NewHandler(c); err == nil {
				t.Fatal("unsafe config accepted")
			}
		})
	}
}
