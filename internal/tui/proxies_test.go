package tui

import (
	"bufio"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"charm.land/bubbles/v2/spinner"
	tea "charm.land/bubbletea/v2"

	"parrier/internal/proxy"
)

func panelProxyServer(t *testing.T) *httptest.Server {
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
			_, _ = fmt.Fprint(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
}

func driveProxyPanel(p *proxyPanel, cmd tea.Cmd) {
	if cmd == nil {
		return
	}
	switch msg := cmd().(type) {
	case nil:
		return
	case tea.BatchMsg:
		for _, sub := range msg {
			driveProxyPanel(p, sub)
		}
	case spinner.TickMsg:
		return
	default:
		driveProxyPanel(p, p.update(msg))
	}
}

func TestProxyPanelAddTestAndDelete(t *testing.T) {
	first := panelProxyServer(t)
	defer first.Close()
	second := panelProxyServer(t)
	defer second.Close()
	pool, _ := proxy.Load(t.TempDir() + "/proxies.json")
	p := newProxyPanel(pool, newTheme(true))
	if !p.input.Focused() {
		t.Fatal("the input must be focused on open: adding the first proxy is job zero")
	}
	p.input.SetValue("http://user:pass@example.com:8080\n" + first.URL + "\n" + second.URL)
	p.target.SetValue("http://target.invalid/")
	driveProxyPanel(p, p.addAndTest())
	entries := pool.Entries()
	if len(entries) != 3 {
		t.Fatalf("entries=%d, want three valid proxy URLs", len(entries))
	}
	rendered, _ := p.draw()
	text := stripANSI(rendered)
	if !strings.Contains(text, "✓") || !strings.Contains(text, "✗") || strings.Contains(text, "user:pass@example.com") {
		t.Fatalf("panel health/credential rendering is wrong:\n%s", text)
	}
	if !strings.Contains(text, "2 of 3 healthy") {
		t.Fatalf("the test result is not summarised:\n%s", text)
	}

	// The input is empty, so d is a command: it asks, on the row it removes.
	p.handleKey(teaKey("d"))
	if p.confirm == "" {
		t.Fatal("delete did not ask for confirmation")
	}
	if c, _ := p.draw(); !strings.Contains(stripANSI(c), "? y / n") {
		t.Fatalf("the confirmation must sit on the row it removes:\n%s", stripANSI(c))
	}
	p.handleKey(teaKey("n"))
	if len(pool.Entries()) != 3 || p.confirm != "" {
		t.Fatal("cancel deleted a proxy or left the confirm armed")
	}
	p.handleKey(teaKey("d"))
	p.handleKey(teaKey("y"))
	if len(pool.Entries()) != 2 {
		t.Fatalf("confirmed delete left %d entries", len(pool.Entries()))
	}
}

func TestProxyPanelHomeEntry(t *testing.T) {
	path := t.TempDir() + "/proxies.json"
	t.Setenv("PARRIER_PROXY_POOL", path)
	m := newModel(t.TempDir())
	m.runSlash(slashCmd{name: "proxy"})
	if m.proxyPanel == nil {
		t.Fatal("/proxy did not open the panel")
	}
	if dump := stripANSI(m.render()); !strings.Contains(dump, "proxies") || !strings.Contains(dump, "paste proxy URLs") {
		t.Fatalf("proxy home entry is not discoverable:\n%s", dump)
	}
	m.proxyPanel.handleKey(teaKey("esc"))
	m.closeProxyPanel()
	if m.proxyPanel != nil {
		t.Fatal("proxy panel did not close")
	}
	m.profiles, m.selID = roleTestProfiles(), "lead"
	cfg, err := m.runConfig(TargetResult{Target: "https://example.com"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ProxyPoolPath != path {
		t.Fatalf("pool path=%q want %q", cfg.ProxyPoolPath, path)
	}
	found := false
	for _, entry := range NewSupervisor(cfg).env() {
		if entry == "PARRIER_PROXY_POOL="+path {
			found = true
		}
	}
	if !found {
		t.Fatal("supervisor did not forward the proxy pool")
	}
}

func TestPanelMouseWithOnlyProxyPanelDoesNotPanic(t *testing.T) {
	pool, _ := proxy.Load(t.TempDir() + "/proxies.json")
	m := &model{proxyPanel: newProxyPanel(pool, newTheme(true))}
	if cmd := m.panelMouse(tea.KeyPressMsg{Code: 'a'}); cmd != nil {
		t.Fatal("proxy key path unexpectedly produced a command")
	}
	m.proxyPanel = nil
	if cmd := m.panelMouse(tea.KeyPressMsg{Code: 'a'}); cmd != nil {
		t.Fatal("empty panel path unexpectedly produced a command")
	}
}

// Letters are text once something is typed, commands while the input is
// empty — one input, no focus zones to get lost in.
func TestProxyPanelTypingReachesInput(t *testing.T) {
	pool, _ := proxy.Load(t.TempDir() + "/proxies.json")
	pool.Add([]string{"http://one.example:8080"})
	p := newProxyPanel(pool, newTheme(true))
	for _, r := range "socks5://dm-host:1080" {
		p.update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	if got := p.input.Value(); got != "socks5://dm-host:1080" {
		t.Fatalf("typed input=%q: d/m/t must be text once typing started", got)
	}
	if p.confirm != "" || pool.Mode() != "pool" || p.editingTarget {
		t.Fatal("a letter inside a typed address ran a command")
	}
	p.handleKey(teaKey("esc"))
	if p.input.Value() != "" || p.closed {
		t.Fatal("esc with text must clear the input, not close the panel")
	}
	p.handleKey(teaKey("m"))
	if pool.Mode() != "single" || p.input.Value() != "" {
		t.Fatalf("m on an empty input must toggle the mode: mode=%q input=%q", pool.Mode(), p.input.Value())
	}
	p.handleKey(teaKey("esc"))
	if !p.closed {
		t.Fatal("esc on an empty input must close")
	}
}

func TestProxyPanelModeToggle(t *testing.T) {
	pool, _ := proxy.Load(t.TempDir() + "/proxies.json")
	if err := pool.SetMode("single"); err != nil {
		t.Fatal(err)
	}
	p := newProxyPanel(pool, newTheme(true))
	if text, _ := p.draw(); !strings.Contains(stripANSI(text), "sticky") {
		t.Fatalf("the title row must show the mode:\n%s", stripANSI(text))
	}
	p.handleKey(teaKey("m"))
	if pool.Mode() != "pool" || !strings.Contains(p.note, "rotate") {
		t.Fatalf("mode toggle=%q note=%q", pool.Mode(), p.note)
	}
	if text, _ := p.draw(); !strings.Contains(stripANSI(text), "rotate") {
		t.Fatalf("the title row must follow the toggle:\n%s", stripANSI(text))
	}
}

func TestProxyPanelArrowsNavigateList(t *testing.T) {
	pool, _ := proxy.Load(t.TempDir() + "/proxies.json")
	pool.Add([]string{"http://one.example:8080", "http://two.example:8080"})
	p := newProxyPanel(pool, newTheme(true))
	p.handleKey(tea.KeyPressMsg{Code: tea.KeyDown})
	if p.cursor != 1 {
		t.Fatalf("down arrow cursor=%d, want 1", p.cursor)
	}
	p.handleKey(tea.KeyPressMsg{Code: tea.KeyUp})
	if p.cursor != 0 {
		t.Fatalf("up arrow cursor=%d, want 0", p.cursor)
	}
}

// A pool longer than the window scrolls, says how much is hidden, and the
// window follows the cursor.
func TestProxyPanelWindowScrolls(t *testing.T) {
	pool, _ := proxy.Load(t.TempDir() + "/proxies.json")
	urls := make([]string, 12)
	for i := range urls {
		urls[i] = fmt.Sprintf("http://host%02d.example:8080", i)
	}
	pool.Add(urls)
	p := newProxyPanel(pool, newTheme(true))
	for i := 0; i < 9; i++ {
		p.handleKey(tea.KeyPressMsg{Code: tea.KeyDown})
	}
	if p.cursor != 9 || p.windowTop != 2 {
		t.Fatalf("cursor=%d windowTop=%d, want 9 and 2", p.cursor, p.windowTop)
	}
	rendered, _ := p.draw()
	text := stripANSI(rendered)
	if !strings.Contains(text, "↓ 2 more") {
		t.Fatalf("overflow line missing:\n%s", text)
	}
	if strings.Contains(text, "host00") || strings.Contains(text, "host01") {
		t.Fatalf("scrolled-out row still rendered:\n%s", text)
	}
}

// Every fact once: no summary line restating the rows, no buttons restating
// the footer, no labels restating the placeholder.
func TestProxyPanelSaysEachThingOnce(t *testing.T) {
	pool, _ := proxy.Load(t.TempDir() + "/proxies.json")
	empty := newProxyPanel(pool, newTheme(true))
	rendered, _ := empty.draw()
	text := stripANSI(rendered)
	if !strings.Contains(text, "no proxies yet") || !strings.Contains(text, "paste proxy URLs") {
		t.Fatalf("empty state must say what is missing and what to do:\n%s", text)
	}
	pool.Add([]string{"http://one.example:8080"})
	p := newProxyPanel(pool, newTheme(true))
	rendered, _ = p.draw()
	text = stripANSI(rendered)
	for _, gone := range []string{"[add & test]", "[test all]", "proxy address", "pool ·", "entries", "[m]", "[t]"} {
		if strings.Contains(text, gone) {
			t.Fatalf("redundant chrome %q is back:\n%s", gone, text)
		}
	}
	for _, once := range []string{"delete", "rotate", "test all"} {
		if got := strings.Count(text, once); got != 1 {
			t.Fatalf("%q appears %d times:\n%s", once, got, text)
		}
	}
}

func TestProxyPanelRowEvidence(t *testing.T) {
	pool, _ := proxy.Load(t.TempDir() + "/proxies.json")
	p := newProxyPanel(pool, newTheme(true))
	entry := proxy.Entry{ID: "p1", URL: "http://user:pass@example.com:8080", Healthy: true, Tested: true, LatencyMS: 42, ExitIP: "203.0.113.7", Geo: "Testville, ZZ"}
	row := stripANSI(p.entryRow(0, entry, 72))
	for _, want := range []string{"42ms", "Testville, ZZ", "✓"} {
		if !strings.Contains(row, want) {
			t.Fatalf("proxy evidence missing %q: %s", want, row)
		}
	}
	if strings.Contains(row, "user:pass") {
		t.Fatalf("proxy credentials leaked: %s", row)
	}
	failed := proxy.Entry{ID: "p2", URL: "http://two.example:1080", Tested: true, LastError: "blocked: 403"}
	if row := stripANSI(p.entryRow(0, failed, 72)); !strings.Contains(row, "✗") || !strings.Contains(row, "blocked: 403") {
		t.Fatalf("failed row hides its reason: %s", row)
	}
	for _, w := range []int{30, 72} {
		if got := len([]rune(stripANSI(p.entryRow(0, entry, w)))); got > w {
			t.Fatalf("row at width %d is %d cells", w, got)
		}
	}
}

// t edits the test URL in place of the input; esc restores the old value,
// enter keeps the new one and reruns the check.
func TestProxyPanelTargetEditFlow(t *testing.T) {
	pool, _ := proxy.Load(t.TempDir() + "/proxies.json")
	p := newProxyPanel(pool, newTheme(true))
	p.handleKey(teaKey("t"))
	if !p.editingTarget || !p.target.Focused() || p.input.Focused() {
		t.Fatal("t must swap the input for the test-URL editor")
	}
	p.target.SetValue("")
	p.handleKey(teaKey("enter"))
	if !strings.Contains(p.note, "test URL is empty") {
		t.Fatalf("empty target note=%q", p.note)
	}
	p.target.SetValue("http://check.example/")
	p.handleKey(teaKey("esc"))
	if p.editingTarget || p.target.Value() != proxy.DefaultTestURL {
		t.Fatalf("esc must cancel the edit: editing=%v value=%q", p.editingTarget, p.target.Value())
	}
	p.handleKey(teaKey("t"))
	p.target.SetValue("http://check.example/")
	p.handleKey(teaKey("enter"))
	rendered, _ := p.draw()
	if p.editingTarget || !strings.Contains(stripANSI(rendered), "check.example") {
		t.Fatalf("enter must keep the new test URL:\n%s", stripANSI(rendered))
	}
}

// The footer words are the mouse surface: each one is a click target.
func TestProxyPanelFooterIsClickable(t *testing.T) {
	pool, _ := proxy.Load(t.TempDir() + "/proxies.json")
	pool.Add([]string{"http://one.example:8080"})
	p := newProxyPanel(pool, newTheme(true))
	_, hits := p.draw()
	got := map[string]bool{}
	for _, h := range hits {
		got[h.id] = true
	}
	for _, id := range []string{hitProxyTest, hitProxyDelete, hitProxyMode, hitProxyTarget, hitProxyRow + "0"} {
		if !got[id] {
			t.Fatalf("no click target for %q", id)
		}
	}
	p.click(hitProxyDelete)
	if p.confirm == "" {
		t.Fatal("clicking delete did not ask for confirmation")
	}
}
