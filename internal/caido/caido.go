// Package caido is a small GraphQL client for a Caido proxy. It intentionally
// implements only the operations Parrier exposes to the agent: health/login,
// request history, and one captured request/response. Replay is left to the
// ordinary http_request tool through Caido's listener, so a failed proxy is
// never reported as a fabricated replay.
package caido

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	DefaultURL = "http://127.0.0.1:48080"
	maxBody    = 8 << 20
)

// Config is one Caido endpoint.
type Config struct {
	URL        string
	Token      string
	Timeout    time.Duration
	HTTPClient *http.Client
	// ReplayTimeout bounds one replay dispatch; ReplayPoll is the poll interval
	// used while waiting for the replay task to settle.
	ReplayTimeout time.Duration
	ReplayPoll    time.Duration
}

// Client is a serialized Caido GraphQL client (Caido's transport is not safe
// for concurrent use, under one process-wide lock).
type Client struct {
	baseURL string
	token   string
	http    *http.Client
	poll    time.Duration
	replay  time.Duration
	// projectReady records that this client's session has a current project
	// (see ensureProject). Guarded by mu.
	projectReady bool
	mu           sync.Mutex
	queryMu      sync.Mutex
}

// New validates the endpoint and creates a client. The token is discovered
// lazily with loginAsGuest unless Config.Token is set.
func New(cfg Config) (*Client, error) {
	raw := strings.TrimRight(strings.TrimSpace(cfg.URL), "/")
	if raw == "" {
		raw = DefaultURL
	}
	parsed, err := url.Parse(raw)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, fmt.Errorf("invalid Caido URL %q", raw)
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: timeout}
	}
	return &Client{
		baseURL: raw, token: strings.TrimSpace(cfg.Token), http: httpClient,
		poll: cfg.ReplayPoll, replay: cfg.ReplayTimeout,
	}, nil
}

// Request is the compact request summary returned by ListRequests.
type Request struct {
	Cursor    string         `json:"cursor,omitempty"`
	ID        string         `json:"id"`
	Host      string         `json:"host,omitempty"`
	Port      int            `json:"port,omitempty"`
	Method    string         `json:"method,omitempty"`
	Path      string         `json:"path,omitempty"`
	Query     string         `json:"query,omitempty"`
	IsTLS     bool           `json:"is_tls,omitempty"`
	CreatedAt string         `json:"created_at,omitempty"`
	Response  *ResponseBrief `json:"response,omitempty"`
}

// ResponseBrief is the small response metadata Caido exposes on a request.
type ResponseBrief struct {
	ID            string  `json:"id,omitempty"`
	StatusCode    int     `json:"status_code,omitempty"`
	Length        int     `json:"length,omitempty"`
	RoundtripTime float64 `json:"roundtrip_ms,omitempty"`
}

// Page is one cursor page of request history.
type Page struct {
	Entries     []Request `json:"entries"`
	HasNext     bool      `json:"has_next"`
	EndCursor   string    `json:"end_cursor,omitempty"`
	StartCursor string    `json:"start_cursor,omitempty"`
}

type requestWire struct {
	ID        string        `json:"id"`
	Host      string        `json:"host"`
	Port      int           `json:"port"`
	Method    string        `json:"method"`
	Path      string        `json:"path"`
	Query     string        `json:"query"`
	IsTLS     bool          `json:"isTls"`
	CreatedAt timestampWire `json:"createdAt"`
	Response  *responseWire `json:"response"`
}

// timestampWire accepts Caido's Timestamp scalar, which serializes as epoch
// milliseconds on the wire, while older/test servers send RFC3339 strings.
type timestampWire string

func (t *timestampWire) UnmarshalJSON(b []byte) error {
	if n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); err == nil {
		*t = timestampWire(time.UnixMilli(n).UTC().Format(time.RFC3339))
		return nil
	}
	return json.Unmarshal(b, (*string)(t))
}

type responseWire struct {
	ID            string  `json:"id"`
	StatusCode    int     `json:"statusCode"`
	Length        int     `json:"length"`
	RoundtripTime float64 `json:"roundtripTime"`
}

type graphQLResponse struct {
	Data   json.RawMessage `json:"data"`
	Errors []struct {
		Message string `json:"message"`
	} `json:"errors"`
}

// EnsureToken obtains a guest token when one was not configured, then makes
// sure the session has a current project (a bare guest login has none and
// every project-scoped query then fails with "Operation error").
func (c *Client) EnsureToken(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token == "" {
		var data struct {
			LoginAsGuest struct {
				Token struct {
					AccessToken string `json:"accessToken"`
				} `json:"token"`
			} `json:"loginAsGuest"`
		}
		if err := c.query(ctx, `mutation { loginAsGuest { token { accessToken } } }`, nil, &data); err != nil {
			return err
		}
		if data.LoginAsGuest.Token.AccessToken == "" {
			return fmt.Errorf("Caido loginAsGuest returned no access token")
		}
		c.token = data.LoginAsGuest.Token.AccessToken
	}
	return c.ensureProject(ctx)
}

// ensureProject gives the session a current project. Proved live against
// Caido 0.5x: loginAsGuest selects no project,
// and a projectless session answers requests/request/replay with the generic
// "Operation error" whose extension says "Could not acquire a connection to
// the database". Guests may only create temporary projects (a persistent one
// is PermissionDeniedUserError), so: keep the instance's selection, else reuse
// any existing project, else create one temporary project named "parrier".
// The selection is instance-wide and survives the session, so one bootstrap
// per client is enough. Best-effort: when a step fails (server without these
// fields, transient error) the operation itself surfaces the server's error,
// and the bootstrap retries on the next operation.
func (c *Client) ensureProject(ctx context.Context) error {
	if c.projectReady {
		return nil
	}
	var current struct {
		CurrentProject *struct {
			Project *struct {
				ID string `json:"id"`
			} `json:"project"`
		} `json:"currentProject"`
	}
	if err := c.query(ctx, `query { currentProject { project { id } } }`, nil, &current); err == nil && current.CurrentProject != nil && current.CurrentProject.Project != nil {
		c.projectReady = true
		return nil
	}
	id := ""
	var list struct {
		Projects []struct {
			ID string `json:"id"`
		} `json:"projects"`
	}
	if err := c.query(ctx, `query { projects { id } }`, nil, &list); err != nil {
		// A server that cannot even list projects (older schema, test double)
		// keeps the old behavior: skip the bootstrap and let the operation
		// itself surface the server's error. Live Caido always answers this.
		return nil
	}
	for _, p := range list.Projects {
		if p.ID != "" {
			id = p.ID
			break
		}
	}
	if id == "" {
		var created struct {
			CreateProject struct {
				Project *struct {
					ID string `json:"id"`
				} `json:"project"`
				Error *struct {
					TypeName string `json:"__typename"`
				} `json:"error"`
			} `json:"createProject"`
		}
		if err := c.query(ctx, `mutation($input:CreateProjectInput!){ createProject(input:$input){ project{ id } error{__typename} } }`,
			map[string]any{"input": map[string]any{"name": "parrier", "temporary": true}}, &created); err != nil {
			return nil
		}
		if p := created.CreateProject.Project; p != nil {
			id = p.ID
		}
	}
	if id == "" {
		return nil
	}
	var selected struct {
		SelectProject struct {
			Error *struct {
				TypeName string `json:"__typename"`
			} `json:"error"`
		} `json:"selectProject"`
	}
	if err := c.query(ctx, `mutation($id:ID!){ selectProject(id:$id){ error{__typename} } }`, map[string]any{"id": id}, &selected); err != nil {
		return nil
	}
	if selected.SelectProject.Error != nil {
		return nil
	}
	c.projectReady = true
	return nil
}

// Bootstrap readies a fresh Caido to proxy: a guest token, then a current
// project. Without a current project Caido's proxy answers 500 ("could not
// acquire a connection to the database") for every request. The image's own
// entrypoint normally does this step; a run that starts caido-cli directly must
// do it itself. Unlike ensureProject, failure here is returned, so the caller
// can fail the sidecar start instead of wiring a device to a dead proxy.
func (c *Client) Bootstrap(ctx context.Context) error {
	if err := c.EnsureToken(ctx); err != nil {
		return fmt.Errorf("guest token: %w", err)
	}
	if err := c.ensureProject(ctx); err != nil {
		return fmt.Errorf("project: %w", err)
	}
	if !c.projectReady {
		return fmt.Errorf("no current project after bootstrap")
	}
	return nil
}

// Status checks that Caido answers GraphQL and authentication works.
func (c *Client) Status(ctx context.Context) (map[string]any, error) {
	if err := c.EnsureToken(ctx); err != nil {
		return nil, err
	}
	return map[string]any{"success": true, "url": c.baseURL, "authenticated": true}, nil
}

// ListRequests lists history with a bounded first-page size.
func (c *Client) ListRequests(ctx context.Context, filter string, first int, after, sortBy, sortOrder, scopeID string) (*Page, error) {
	if err := c.EnsureToken(ctx); err != nil {
		return nil, err
	}
	if first <= 0 {
		first = 50
	}
	if first > 100 {
		first = 100
	}
	if strings.EqualFold(sortOrder, "asc") {
		sortOrder = "ASC"
	} else {
		sortOrder = "DESC"
	}
	by := map[string]string{
		"timestamp": "CREATED_AT", "host": "HOST", "method": "METHOD", "path": "PATH",
		"status_code": "RESP_STATUS_CODE", "response_time": "RESP_ROUNDTRIP_TIME",
		"response_size": "RESP_LENGTH", "source": "SOURCE",
	}[strings.ToLower(strings.TrimSpace(sortBy))]
	if by == "" {
		by = "CREATED_AT"
	}
	vars := map[string]any{
		"first": first, "order": map[string]any{"by": by, "ordering": sortOrder},
	}
	// An empty after must stay ABSENT, not empty-string: Caido's GraphQL tries
	// to decode "" as a cursor and dies with "Failed to parse cursor" — the
	// exact failure a first page (no cursor) hit in production.
	if strings.TrimSpace(after) != "" {
		vars["after"] = after
	}
	if strings.TrimSpace(filter) != "" {
		vars["filter"] = map[string]any{"code": filter}
	}
	if strings.TrimSpace(scopeID) != "" {
		vars["scopeId"] = scopeID
	}
	const query = `query Requests($first:Int,$after:String,$filter:HTTPQLInput,$order:RequestResponseOrderInput,$scopeId:ID){
  requests(first:$first,after:$after,filter:$filter,order:$order,scopeId:$scopeId){
    edges{cursor node{id host port method path query isTls createdAt response{id statusCode roundtripTime length}}}
    pageInfo{hasNextPage hasPreviousPage startCursor endCursor}
  }
}`
	var data struct {
		Requests struct {
			Edges []struct {
				Cursor string      `json:"cursor"`
				Node   requestWire `json:"node"`
			} `json:"edges"`
			PageInfo struct {
				HasNextPage     bool   `json:"hasNextPage"`
				HasPreviousPage bool   `json:"hasPreviousPage"`
				StartCursor     string `json:"startCursor"`
				EndCursor       string `json:"endCursor"`
			} `json:"pageInfo"`
		} `json:"requests"`
	}
	if err := c.query(ctx, query, vars, &data); err != nil {
		return nil, err
	}
	page := &Page{HasNext: data.Requests.PageInfo.HasNextPage, EndCursor: data.Requests.PageInfo.EndCursor, StartCursor: data.Requests.PageInfo.StartCursor}
	for _, edge := range data.Requests.Edges {
		wire := edge.Node
		req := Request{
			Cursor: edge.Cursor, ID: wire.ID, Host: wire.Host, Port: wire.Port,
			Method: wire.Method, Path: wire.Path, Query: wire.Query,
			IsTLS: wire.IsTLS, CreatedAt: string(wire.CreatedAt),
		}
		if wire.Response != nil {
			req.Response = &ResponseBrief{
				ID: wire.Response.ID, StatusCode: wire.Response.StatusCode,
				Length: wire.Response.Length, RoundtripTime: wire.Response.RoundtripTime,
			}
		}
		page.Entries = append(page.Entries, req)
	}
	return page, nil
}

// ViewRequest returns the raw request or response. Caido's GraphQL schema
// marks raw fields conditional; requesting both avoids validation failures.
func (c *Client) ViewRequest(ctx context.Context, id, part string) (string, error) {
	if err := c.EnsureToken(ctx); err != nil {
		return "", err
	}
	part = strings.ToLower(strings.TrimSpace(part))
	if part == "" {
		part = "request"
	}
	if part != "request" && part != "response" {
		return "", fmt.Errorf("part must be request or response")
	}
	const query = `query Request($id:ID!){ request(id:$id){ id raw response{ id raw } } }`
	var data struct {
		Request *struct {
			ID       string `json:"id"`
			Raw      string `json:"raw"`
			Response *struct {
				ID  string `json:"id"`
				Raw string `json:"raw"`
			} `json:"response"`
		} `json:"request"`
	}
	if err := c.query(ctx, query, map[string]any{"id": id}, &data); err != nil {
		return "", err
	}
	if data.Request == nil {
		return "", fmt.Errorf("Caido request %s not found", id)
	}
	if part == "response" {
		if data.Request.Response == nil {
			return "", fmt.Errorf("Caido request %s has no response", id)
		}
		return decodeBlob(data.Request.Response.Raw), nil
	}
	return decodeBlob(data.Request.Raw), nil
}

// SearchHits returns compact regex matches with surrounding context.
func SearchHits(content, pattern string, limit int) ([]map[string]any, error) {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}
	if limit <= 0 || limit > 20 {
		limit = 20
	}
	var out []map[string]any
	for _, match := range re.FindAllStringIndex(content, limit) {
		start, end := match[0], match[1]
		before := content[maxInt(0, start-40):start]
		after := content[end:minInt(len(content), end+40)]
		out = append(out, map[string]any{"position": start, "match": content[start:end], "before": before, "after": after})
	}
	return out, nil
}

// PageText returns a line page of a raw request/response.
func PageText(content string, page, pageSize int) map[string]any {
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 50
	}
	if pageSize > 200 {
		pageSize = 200
	}
	lines := strings.Split(content, "\n")
	start := (page - 1) * pageSize
	if start > len(lines) {
		start = len(lines)
	}
	end := minInt(len(lines), start+pageSize)
	return map[string]any{"page": page, "page_size": pageSize, "total_lines": len(lines), "has_more": end < len(lines), "content": strings.Join(lines[start:end], "\n")}
}

func (c *Client) query(ctx context.Context, query string, variables map[string]any, out any) error {
	c.queryMu.Lock()
	defer c.queryMu.Unlock()
	body, err := json.Marshal(map[string]any{"query": query, "variables": variables})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/graphql", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("Caido unreachable at %s: %w", c.baseURL, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return err
	}
	if len(data) > maxBody {
		return fmt.Errorf("Caido response exceeds %d bytes", maxBody)
	}
	if resp.StatusCode == http.StatusForbidden {
		// The body is Caido's HTML error page: useless to the agent, so name the fix.
		if hint := HostAllowlistHint(c.baseURL); hint != "" {
			return fmt.Errorf("Caido returned HTTP %s at %s%s", resp.Status, c.baseURL, hint)
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("Caido returned HTTP %s: %s", resp.Status, strings.TrimSpace(string(data)))
	}
	var envelope graphQLResponse
	if err := json.Unmarshal(data, &envelope); err != nil {
		return fmt.Errorf("Caido returned malformed JSON: %w", err)
	}
	if len(envelope.Errors) > 0 {
		msgs := make([]string, 0, len(envelope.Errors))
		for _, e := range envelope.Errors {
			msgs = append(msgs, e.Message)
		}
		sort.Strings(msgs)
		return fmt.Errorf("Caido GraphQL error: %s", strings.Join(msgs, "; "))
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(envelope.Data, out); err != nil {
		return fmt.Errorf("decode Caido response: %w", err)
	}
	return nil
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func encodeBlob(data []byte) string {
	return base64.StdEncoding.EncodeToString(data)
}

// decodeBlob renders Caido's Blob scalar, which serializes as base64. Plain
// text (test doubles, or servers that do not use the scalar) passes through:
// real HTTP raw always contains bytes (spaces, punctuation) that are not a
// canonical base64 encoding, and the decoded form must look like HTTP.
func decodeBlob(s string) string {
	if raw, err := base64.StdEncoding.DecodeString(s); err == nil {
		head := raw
		if len(head) > 64 {
			head = head[:64]
		}
		if bytes.Contains(head, []byte("HTTP/")) {
			return string(raw)
		}
	}
	return s
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// HostAllowlistHint explains a 403 from a Caido reached by hostname (from the
// container runtime: host.docker.internal). Caido's DNS-rebinding protection
// rejects Host headers it does not know until the name is allowed with
// --ui-domain. Empty for IP literals and localhost, which Caido accepts.
func HostAllowlistHint(baseURL string) string {
	u, err := url.Parse(baseURL)
	if err != nil {
		return ""
	}
	host := u.Hostname()
	if host == "" || host == "localhost" || net.ParseIP(host) != nil {
		return ""
	}
	return fmt.Sprintf("; Caido's Host allowlist likely rejects %q: start Caido with --ui-domain %s", host, host)
}
