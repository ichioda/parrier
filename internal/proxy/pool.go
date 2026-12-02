// Package proxy manages a small, tested pool of outbound HTTP proxies.
// Full URLs stay inside this package; agents receive opaque IDs only.
package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/enetx/g"
	"github.com/enetx/surf"
)

const (
	// testTimeout bounds one health check; testAll runs four at a time.
	testTimeout = 8 * time.Second
	maxFailures = 3 // consecutive reported blocks before a proxy is retired
	// retestCooldown is how long a retired proxy stays out before Fresh
	// re-tests it automatically; blocks are often per-target and temporary.
	retestCooldown = 10 * time.Minute
)

// DefaultTestURL is the panel's default health target and the fallback for
// automatic re-tests. It is an ipinfo-style JSON endpoint: one request both
// proves the proxy carries traffic and reports the exit identity.
const DefaultTestURL = "https://ipinfo.io/json"

// Entry is one proxy's public state. URL is sensitive and is never returned by
// the agent-facing Fresh method or included in its result.
type Entry struct {
	ID          string    `json:"id"`
	URL         string    `json:"url"`
	Healthy     bool      `json:"healthy"`
	Tested      bool      `json:"tested"`
	LastError   string    `json:"last_error,omitempty"`
	LastChecked time.Time `json:"last_checked,omitempty"`
	LatencyMS   int64     `json:"latency_ms,omitempty"`
	ExitIP      string    `json:"exit_ip,omitempty"`
	Geo         string    `json:"geo,omitempty"`
	Failures    int       `json:"failures,omitempty"`
	Uses        int       `json:"uses,omitempty"`
}

type storeFile struct {
	Mode    string  `json:"mode,omitempty"` // "single" (sticky failover) or "pool" (round-robin)
	TestURL string  `json:"test_url,omitempty"`
	Proxies []Entry `json:"proxies"`
}

// Pool is a concurrency-safe proxy collection backed by one 0600 JSON file.
type Pool struct {
	mu      sync.Mutex
	path    string
	loadErr error
	mode    string
	current string
	testURL string
	entries []Entry
	next    int
	clients map[string]*http.Client
}

// Load opens a pool. A missing file is an empty pool, not an error.
func Load(path string) (*Pool, error) {
	p := &Pool{path: path, mode: "pool", clients: map[string]*http.Client{}}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return p, nil
	}
	if err != nil {
		p.loadErr = err
		return p, err
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return p, nil
	}
	var f storeFile
	if err := json.Unmarshal(data, &f); err != nil {
		p.loadErr = fmt.Errorf("proxy pool %s: %w", path, err)
		return p, p.loadErr
	}
	for _, e := range f.Proxies {
		if strings.TrimSpace(e.ID) == "" {
			p.loadErr = fmt.Errorf("proxy pool %s: entry with empty id", path)
			return p, p.loadErr
		}
		if _, err := Parse(e.URL); err != nil {
			p.loadErr = fmt.Errorf("proxy pool %s: %s: %w", path, e.ID, err)
			return p, p.loadErr
		}
		p.entries = append(p.entries, e)
	}
	if f.Mode == "pool" || f.Mode == "single" {
		p.mode = f.Mode
	}
	p.testURL = f.TestURL
	return p, nil
}

// Parse validates one proxy URL. Credentials are allowed but never printed.
func Parse(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("invalid proxy URL")
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, fmt.Errorf("proxy scheme must be http, https, socks5 or socks5h")
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("proxy host is required")
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("proxy port must be 1..65535")
	}
	return u, nil
}

// Mask renders a proxy without either credential component.
func Mask(raw string) string {
	u, err := Parse(raw)
	if err != nil {
		return "***"
	}
	hasUser := u.User != nil
	u.User = nil
	masked := u.String()
	if hasUser {
		masked = strings.Replace(masked, "://", "://***@", 1)
	}
	return masked
}

func redact(raw, secretURL string) string {
	if u, err := Parse(secretURL); err == nil && u.User != nil {
		if pass, ok := u.User.Password(); ok && pass != "" {
			raw = strings.ReplaceAll(raw, pass, "***")
		}
		if name := u.User.Username(); name != "" {
			raw = strings.ReplaceAll(raw, name, "***")
		}
	}
	return strings.ReplaceAll(raw, secretURL, "***")
}

// Entries returns a snapshot safe for rendering.
func (p *Pool) Entries() []Entry {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]Entry(nil), p.entries...)
}

// Add validates and deduplicates URLs, returning the number added and masked
// invalid inputs. Nothing is persisted when every input is invalid.
func (p *Pool) Add(raw []string) (int, []string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.loadErr != nil {
		return 0, nil, p.loadErr
	}
	added := 0
	var invalid []string
	for _, line := range raw {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		u, err := Parse(line)
		if err != nil {
			invalid = append(invalid, Mask(line))
			continue
		}
		normalized := u.String()
		duplicate := false
		for _, e := range p.entries {
			if e.URL == normalized {
				duplicate = true
				break
			}
		}
		if duplicate {
			continue
		}
		nextID := 1
		for _, e := range p.entries {
			if n, err := strconv.Atoi(strings.TrimPrefix(e.ID, "p")); err == nil && n >= nextID {
				nextID = n + 1
			}
		}
		p.entries = append(p.entries, Entry{ID: fmt.Sprintf("p%d", nextID), URL: normalized})
		added++
	}
	if added == 0 {
		return 0, invalid, nil
	}
	return added, invalid, p.saveLocked()
}

// Delete removes one proxy and its cached client.
func (p *Pool) Delete(id string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i, e := range p.entries {
		if e.ID == id {
			p.entries = append(p.entries[:i], p.entries[i+1:]...)
			delete(p.clients, id)
			if len(p.entries) > 0 {
				p.next %= len(p.entries)
			} else {
				p.next = 0
			}
			return p.saveLocked()
		}
	}
	return fmt.Errorf("unknown proxy id %q", id)
}

func (p *Pool) saveLocked() error {
	if p.loadErr != nil {
		return p.loadErr
	}
	if p.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(p.path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(storeFile{Mode: p.mode, TestURL: p.testURL, Proxies: p.entries}, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(p.path), ".proxies-*.json")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, p.path)
}

// TestAll checks every entry concurrently (four at once) and persists the
// resulting health states. Only a 2xx/3xx response makes a proxy eligible.
// The test URL is remembered so Fresh can re-test retired proxies later.
func (p *Pool) TestAll(ctx context.Context, testURL string) error {
	if p.loadErr != nil {
		return p.loadErr
	}
	p.mu.Lock()
	p.testURL = testURL
	p.mu.Unlock()
	u, err := url.Parse(testURL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("test URL must be absolute http(s)")
	}
	entries := p.Entries()
	sem := make(chan struct{}, 4)
	errs := make(chan error, len(entries))
	var wg sync.WaitGroup
	for _, e := range entries {
		e := e
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if err := p.testOne(ctx, e.ID, testURL); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

func (p *Pool) testOne(ctx context.Context, id, testURL string) error {
	p.mu.Lock()
	var raw string
	for _, e := range p.entries {
		if e.ID == id {
			raw = e.URL
			break
		}
	}
	p.mu.Unlock()
	result := check(ctx, raw, testURL)
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := range p.entries {
		if p.entries[i].ID == id {
			p.entries[i].Healthy = result.Healthy
			p.entries[i].Tested = true
			p.entries[i].LastChecked = time.Now().UTC()
			p.entries[i].LastError = result.Detail
			p.entries[i].LatencyMS = result.LatencyMS
			p.entries[i].ExitIP = result.ExitIP
			p.entries[i].Geo = result.Geo
			if result.Healthy {
				p.entries[i].Failures = 0
			}
			break
		}
	}
	return p.saveLocked()
}

type testResult struct {
	Healthy   bool
	Detail    string
	LatencyMS int64
	ExitIP    string
	Geo       string
}

// check performs one real request through the candidate proxy.
func check(ctx context.Context, proxyURL, testURL string) testResult {
	start := time.Now()
	client, err := newClient(proxyURL)
	if err != nil {
		return testResult{Detail: redact(err.Error(), proxyURL), LatencyMS: time.Since(start).Milliseconds()}
	}
	client.Timeout = testTimeout
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, testURL, nil)
	if err != nil {
		return testResult{Detail: err.Error(), LatencyMS: time.Since(start).Milliseconds()}
	}
	resp, err := client.Do(req)
	if err != nil {
		return testResult{Detail: redact(err.Error(), proxyURL), LatencyMS: time.Since(start).Milliseconds()}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<10))
	if resp.StatusCode == http.StatusProxyAuthRequired {
		return testResult{Detail: "proxy authentication required (407)", LatencyMS: time.Since(start).Milliseconds()}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return testResult{Detail: "target returned " + resp.Status, LatencyMS: time.Since(start).Milliseconds()}
	}
	result := testResult{Healthy: true, LatencyMS: time.Since(start).Milliseconds()}
	// An ipinfo-style JSON body carries the exit identity, so the default
	// test target answers liveness and geo in one request. Anything else
	// falls back to a separate exit lookup through the same proxy.
	var doc struct {
		IP      string `json:"ip"`
		City    string `json:"city"`
		Country string `json:"country"`
	}
	if err := json.Unmarshal(body, &doc); err == nil && doc.IP != "" {
		result.ExitIP = doc.IP
		result.Geo = strings.TrimSpace(strings.Join([]string{doc.City, doc.Country}, ", "))
		return result
	}
	result.ExitIP, result.Geo = lookupExitInfo(ctx, client)
	return result
}

// exitInfoURL is a variable seam for tests; production uses ipinfo.io.
var exitInfoURL = "https://ipinfo.io/json"

func lookupExitInfo(ctx context.Context, client *http.Client) (string, string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, exitInfoURL, nil)
	if err != nil {
		return "", ""
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", ""
	}
	defer resp.Body.Close()
	var doc struct {
		IP      string `json:"ip"`
		City    string `json:"city"`
		Country string `json:"country"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return "", ""
	}
	geo := strings.TrimSpace(strings.Join([]string{doc.City, doc.Country}, ", "))
	return doc.IP, geo
}

func newClient(proxyURL string) (*http.Client, error) {
	b := surf.NewClient().Builder().Impersonate().Chrome().Proxy(g.NewString(proxyURL)).Build()
	if b.Err() != nil {
		return nil, b.Err()
	}
	return b.Unwrap().Std(), nil
}

// Client returns the healthy proxy's real client for an HTTP tool. The URL is
// never exposed to the caller's result or logs.
func (p *Pool) Client(id string) (*http.Client, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.loadErr != nil {
		return nil, p.loadErr
	}
	for _, e := range p.entries {
		if e.ID != id {
			continue
		}
		if !e.Healthy {
			return nil, fmt.Errorf("proxy %s is not tested healthy", id)
		}
		if c := p.clients[id]; c != nil {
			return c, nil
		}
		c, err := newClient(e.URL)
		if err != nil {
			return nil, fmt.Errorf("%s", redact(err.Error(), e.URL))
		}
		c.Timeout = 30 * time.Second
		p.clients[id] = c
		return c, nil
	}
	return nil, fmt.Errorf("unknown proxy id %q", id)
}

// Mode reports the selection strategy: single = sticky failover, pool = round-robin.
func (p *Pool) Mode() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.mode
}

// SetMode switches between sticky failover and round-robin selection.
func (p *Pool) SetMode(mode string) error {
	if mode != "single" && mode != "pool" {
		return fmt.Errorf("proxy mode must be single or pool")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.mode = mode
	return p.saveLocked()
}

// Fresh returns the next healthy opaque ID. blockedID is retired after three
// reported blocks and is excluded from this selection. Retired proxies are
// re-tested automatically once their last check is older than
// retestCooldown, so a block-retired proxy heals itself; untested entries
// keep requiring an explicit TestAll. No URL is returned.
func (p *Pool) Fresh(blockedID, reason string) (string, error) {
	p.mu.Lock()
	if p.loadErr != nil {
		p.mu.Unlock()
		return "", p.loadErr
	}
	if blockedID != "" {
		found := false
		for i := range p.entries {
			if p.entries[i].ID == blockedID {
				found = true
				p.entries[i].Failures++
				p.entries[i].LastError = reason
				if p.entries[i].Failures >= maxFailures {
					p.entries[i].Healthy = false
					// Stamp retirement so the re-test cooldown counts from
					// now, not from the last health check.
					p.entries[i].LastChecked = time.Now().UTC()
				}
			}
		}
		if !found {
			p.mu.Unlock()
			return "", fmt.Errorf("unknown proxy id %q", blockedID)
		}
	}
	p.mu.Unlock()
	p.retestDue()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.mode == "single" && p.current != "" && p.current != blockedID {
		for i := range p.entries {
			if p.entries[i].ID == p.current && p.entries[i].Healthy {
				p.entries[i].Uses++
				return p.current, p.saveLocked()
			}
		}
	}
	for i := 0; i < len(p.entries); i++ {
		idx := (p.next + i) % len(p.entries)
		e := &p.entries[idx]
		if !e.Healthy || e.ID == blockedID {
			continue
		}
		p.next = (idx + 1) % len(p.entries)
		e.Uses++
		p.current = e.ID
		id := e.ID
		return id, p.saveLocked()
	}
	if blockedID != "" {
		return "", fmt.Errorf("no alternative tested proxy available")
	}
	return "", fmt.Errorf("no tested proxies available — add and test proxies on home (/proxy)")
}

// retestDue re-checks retired proxies whose last test is older than
// retestCooldown. Four checks run at once, like TestAll; each is bounded by
// testTimeout. Untested entries are never auto-tested: testing stays an
// explicit opt-in on the panel.
func (p *Pool) retestDue() {
	p.mu.Lock()
	if p.loadErr != nil {
		p.mu.Unlock()
		return
	}
	testURL := p.testURL
	if testURL == "" {
		testURL = DefaultTestURL // pools saved before the URL was persisted
	}
	var due []string
	for _, e := range p.entries {
		if e.Tested && !e.Healthy && time.Since(e.LastChecked) >= retestCooldown {
			due = append(due, e.ID)
		}
	}
	p.mu.Unlock()
	if len(due) == 0 {
		return
	}
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for _, id := range due {
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			_ = p.testOne(context.Background(), id, testURL)
		}(id)
	}
	wg.Wait()
}

// DefaultPath keeps the pool beside the executable, like providers.json.
func DefaultPath() string {
	if path := strings.TrimSpace(os.Getenv("PARRIER_PROXY_POOL")); path != "" {
		return path
	}
	if exe, err := os.Executable(); err == nil && strings.TrimSpace(exe) != "" {
		return filepath.Join(filepath.Dir(exe), "proxies.json")
	}
	return "proxies.json"
}

// RedactError removes proxy credentials from a client error.
func (p *Pool) RedactError(id string, err error) string {
	if err == nil {
		return ""
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, e := range p.entries {
		if e.ID == id {
			return redact(err.Error(), e.URL)
		}
	}
	return err.Error()
}

// SortedEntries is used by the panel to keep a stable, readable order.
func SortedEntries(entries []Entry) []Entry {
	out := append([]Entry(nil), entries...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// AgentNotice is the run-start status line that tells agents the pool state
// before the first block, so an empty-pool error does not teach them to stop
// calling get_fresh_proxy.
func (p *Pool) AgentNotice() string {
	entries := p.Entries()
	if len(entries) == 0 {
		return "proxy pool: empty — the operator adds and tests proxies on home (/proxy); get_fresh_proxy fails until then, direct requests still work"
	}
	healthy := 0
	for _, e := range entries {
		if e.Healthy {
			healthy++
		}
	}
	if healthy == 0 {
		return fmt.Sprintf("proxy pool: %d proxies, none tested healthy — get_fresh_proxy fails until the operator tests them on home (/proxy)", len(entries))
	}
	return fmt.Sprintf("proxy pool: %d proxies, %d tested healthy — on a target block (403/429/timeout) call get_fresh_proxy and pass the returned proxy_id to http_request", len(entries), healthy)
}
