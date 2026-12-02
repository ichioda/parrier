// Package dockerproxy is an allowlisting reverse proxy for the Docker Engine
// API. Parrier's container talks to it over TCP instead of mounting the daemon
// socket, so only this process can reach the host daemon. Requests outside the
// route table are refused. Sandboxes may be created only in the fixed hardened
// shape checked by policy.go, and afterwards they are addressable only while
// they carry the parrier.sandbox label.
package dockerproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// Config is the proxy's whole policy. The launcher sets it; a request can only
// pick from what it grants.
type Config struct {
	Upstream       string    // unix:///path/to.sock or tcp://host:port
	SandboxImages  []string  // exact image references that creates and pulls may use
	SandboxNetwork string    // the one network sandboxes may join, besides "none"
	CapAdd         []string  // the only capabilities a sandbox may add
	RunsRoot       string    // host path of the runs directory; /workspace binds come from here
	TargetsRoot    string    // host path of the read-only targets directory; optional
	TargetsMount   string    // this process's view of TargetsRoot, for the symlink check; optional
	RunsMount      string    // optional: where this process sees RunsRoot; refuses symlinked run dirs
	Audit          io.Writer // one line per decision; nil means os.Stderr
}

const (
	maxCreateBody = 4 << 20 // create documents larger than this are refused
	maxInspect    = 4 << 20 // ownership answers larger than this are refused
	ownerTimeout  = 30 * time.Second
)

var (
	versionPrefix = regexp.MustCompile(`^/v[0-9]+\.[0-9]+/`)
	containerID   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)
	lineEscaper   = strings.NewReplacer("\n", `\n`, "\r", `\r`)
)

// NewHandler validates cfg and returns the policy-enforcing handler.
func NewHandler(cfg Config) (http.Handler, error) {
	pol, err := newPolicy(cfg)
	if err != nil {
		return nil, err
	}
	transport, err := upstreamTransport(cfg.Upstream)
	if err != nil {
		return nil, err
	}
	audit := cfg.Audit
	if audit == nil {
		audit = os.Stderr
	}
	h := &handler{pol: pol, client: &http.Client{Transport: transport}, audit: &auditLog{w: audit}}
	h.proxy = &httputil.ReverseProxy{
		// The transport ignores the request host and always dials the daemon,
		// so the placeholder host never resolves to anything.
		Director: func(r *http.Request) {
			r.URL.Scheme = "http"
			r.URL.Host = "docker"
			r.Host = "docker"
		},
		Transport:     transport,
		FlushInterval: -1, // log and attach streams must not wait for a buffer to fill
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			writeMessage(w, http.StatusBadGateway, "parrier-dockerproxy: upstream unavailable: "+err.Error())
		},
	}
	return h, nil
}

type handler struct {
	pol    *policy
	client *http.Client
	proxy  *httputil.ReverseProxy
	audit  *auditLog
}

type routeKind int

const (
	routeDenied routeKind = iota
	routePass             // _ping and version: no body, no state
	routeCreate           // sandbox create: body checked
	routePull             // image pull: reference checked
	routeImage            // image inspect: reference checked
	routeOwned            // container action: parrier label checked
)

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// The daemon receives the raw path. Refuse encoded paths so it routes exactly
	// the path this table checked.
	if r.URL.RawPath != "" {
		h.deny(w, r, "encoded path")
		return
	}
	p, ok := normalizePath(r.URL.Path)
	if !ok {
		h.deny(w, r, "malformed path")
		return
	}
	kind, arg := route(r.Method, p)
	switch kind {
	case routePass:
		h.forward(w, r)
	case routeCreate:
		body, err := io.ReadAll(io.LimitReader(r.Body, maxCreateBody+1))
		if err != nil {
			h.deny(w, r, "unreadable body")
			return
		}
		if len(body) > maxCreateBody {
			h.deny(w, r, "create body exceeds 4 MiB")
			return
		}
		if err := h.pol.checkCreate(r.URL.Query()["name"], body); err != nil {
			h.deny(w, r, err.Error())
			return
		}
		// Validation consumed the body; hand the identical bytes to the daemon.
		r.Header.Del("Expect")
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		h.forward(w, r)
	case routePull:
		if err := h.pol.checkPull(r.URL.Query()); err != nil {
			h.deny(w, r, err.Error())
			return
		}
		h.forward(w, r)
	case routeImage:
		if !h.pol.images[arg] {
			h.deny(w, r, fmt.Sprintf("image %q is not allowed", arg))
			return
		}
		h.forward(w, r)
	case routeOwned:
		h.ownedForward(w, r, arg)
	default:
		h.deny(w, r, "route not allowed")
	}
}

// normalizePath strips an API version prefix and refuses paths that could route
// around the table: relative paths, doubled slashes, and dot-dot segments.
func normalizePath(p string) (string, bool) {
	if m := versionPrefix.FindString(p); m != "" {
		p = p[len(m)-1:]
	}
	if !strings.HasPrefix(p, "/") || strings.Contains(p, "//") || slices.Contains(strings.Split(p, "/"), "..") {
		return "", false
	}
	return p, true
}

// route maps a normalized request to its rule. For image inspect and container
// actions the returned string is the image reference or container id.
func route(method, p string) (routeKind, string) {
	const imagesPrefix, jsonSuffix = "/images/", "/json"
	switch {
	case method == http.MethodGet && p == "/version",
		(method == http.MethodGet || method == http.MethodHead) && p == "/_ping":
		return routePass, ""
	case method == http.MethodPost && p == "/containers/create":
		return routeCreate, ""
	case method == http.MethodPost && p == "/images/create":
		return routePull, ""
	case method == http.MethodGet && strings.HasPrefix(p, imagesPrefix) && strings.HasSuffix(p, jsonSuffix) &&
		len(p) > len(imagesPrefix)+len(jsonSuffix):
		return routeImage, p[len(imagesPrefix) : len(p)-len(jsonSuffix)]
	}
	seg := strings.Split(strings.TrimPrefix(p, "/"), "/")
	if len(seg) < 2 || seg[0] != "containers" || !containerID.MatchString(seg[1]) {
		return routeDenied, ""
	}
	switch {
	case len(seg) == 2 && method == http.MethodDelete:
		return routeOwned, seg[1]
	case len(seg) == 3 && containerAction(method, seg[2]):
		return routeOwned, seg[1]
	}
	return routeDenied, ""
}

func containerAction(method, action string) bool {
	switch method {
	case http.MethodGet:
		return action == "json" || action == "logs"
	case http.MethodPost:
		return slices.Contains([]string{"start", "wait", "attach", "kill", "stop", "resize"}, action)
	}
	return false
}

func (h *handler) ownedForward(w http.ResponseWriter, r *http.Request, id string) {
	status, reason := h.owner(r.Context(), id)
	switch status {
	case 0:
		h.forward(w, r)
	case http.StatusNotFound:
		h.audit.line("deny", r, "no such container")
		writeMessage(w, status, "No such container")
	case http.StatusForbidden:
		h.deny(w, r, reason)
	default:
		h.audit.line("deny", r, reason)
		writeMessage(w, status, "parrier-dockerproxy: "+reason)
	}
}

// owner asks the daemon for the container's labels. The parrier.sandbox label is
// set only by a create this proxy accepted, so the label is the source of truth
// and no state is kept. Status 0 means the container is owned.
func (h *handler) owner(ctx context.Context, id string) (int, string) {
	ctx, cancel := context.WithTimeout(ctx, ownerTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/containers/"+id+"/json", nil)
	if err != nil {
		return http.StatusBadGateway, err.Error()
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return http.StatusBadGateway, "ownership check failed: " + err.Error()
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return http.StatusNotFound, ""
	default:
		return http.StatusBadGateway, fmt.Sprintf("ownership check returned HTTP %d", resp.StatusCode)
	}
	var info struct {
		Config struct {
			Labels map[string]string
		}
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxInspect)).Decode(&info); err != nil {
		return http.StatusBadGateway, "ownership check: " + err.Error()
	}
	if info.Config.Labels["parrier.sandbox"] != "1" {
		return http.StatusForbidden, "container was not created by parrier"
	}
	return 0, ""
}

func (h *handler) forward(w http.ResponseWriter, r *http.Request) {
	h.audit.line("allow", r, "ok")
	h.proxy.ServeHTTP(w, r)
}

func (h *handler) deny(w http.ResponseWriter, r *http.Request, reason string) {
	h.audit.line("deny", r, reason)
	writeMessage(w, http.StatusForbidden, "parrier-dockerproxy: denied: "+reason)
}

// upstreamTransport dials the daemon at a fixed address for every request.
func upstreamTransport(upstream string) (*http.Transport, error) {
	network, addr, err := parseUpstream(upstream)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	return &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		},
	}, nil
}

func parseUpstream(s string) (string, string, error) {
	switch {
	case strings.HasPrefix(s, "unix://") && len(s) > len("unix://"):
		return "unix", strings.TrimPrefix(s, "unix://"), nil
	case strings.HasPrefix(s, "tcp://"):
		addr := strings.TrimPrefix(s, "tcp://")
		if _, _, err := net.SplitHostPort(addr); err == nil {
			return "tcp", addr, nil
		}
	}
	return "", "", fmt.Errorf("upstream %q must be unix:///path or tcp://host:port", s)
}

// auditLog writes one line per decision. The mutex keeps concurrent requests
// from interleaving lines on a shared writer.
type auditLog struct {
	mu sync.Mutex
	w  io.Writer
}

func (a *auditLog) line(verdict string, r *http.Request, reason string) {
	reason = lineEscaper.Replace(reason)
	a.mu.Lock()
	defer a.mu.Unlock()
	fmt.Fprintf(a.w, "dockerproxy: %s %s %s %s\n", verdict, r.Method, r.URL.EscapedPath(), reason)
}

func writeMessage(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"message": msg})
}
