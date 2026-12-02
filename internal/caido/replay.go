package caido

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Modifications is the patch dict `proxy_repeat_request` applies to a captured
// request before replaying it. Absent fields are inherited; an explicit empty
// body is expressed with an empty (non-nil) Body pointer.
type Modifications struct {
	URL     string            `json:"url,omitempty"`
	Params  map[string]string `json:"params,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    *string           `json:"body,omitempty"`
	Cookies map[string]string `json:"cookies,omitempty"`
}

// RawRequest is the parse of a captured HTTP/1.1 request.
type RawRequest struct {
	Method  string
	Path    string
	Headers map[string]string
	Body    string
}

// ReplayConnection is Caido's ConnectionInfoInput.
type ReplayConnection struct {
	Host  string `json:"host"`
	Port  int    `json:"port"`
	IsTLS bool   `json:"isTLS"`
	SNI   string `json:"SNI,omitempty"`
}

// ReplayResponse is the parsed response of a dispatched replay.
type ReplayResponse struct {
	StatusCode    int               `json:"status_code"`
	Length        int               `json:"length"`
	Headers       map[string]string `json:"headers"`
	Body          string            `json:"body"`
	BodyTruncated bool              `json:"body_truncated"`
}

// ReplayResult is one replay dispatch (the repeat_request result shape).
type ReplayResult struct {
	SessionID string          `json:"session_id"`
	Status    string          `json:"status"` // DONE | ERROR
	Error     string          `json:"error,omitempty"`
	ElapsedMS int64           `json:"elapsed_ms"`
	Response  *ReplayResponse `json:"response,omitempty"`
}

// ParseRawRequest splits a captured raw request into method/path/headers/body.
// It accepts CRLF and bare LF line endings.
func ParseRawRequest(raw string) (RawRequest, error) {
	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	head, body, _ := strings.Cut(normalized, "\n\n")
	lines := strings.Split(head, "\n")
	if len(lines) == 0 {
		return RawRequest{}, fmt.Errorf("invalid raw request: empty")
	}
	requestLine := strings.Fields(strings.TrimSpace(lines[0]))
	if len(requestLine) < 2 {
		return RawRequest{}, fmt.Errorf("invalid request line %q", lines[0])
	}
	out := RawRequest{Method: strings.ToUpper(requestLine[0]), Path: requestLine[1], Headers: map[string]string{}}
	for _, line := range lines[1:] {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		out.Headers[strings.TrimSpace(key)] = strings.TrimSpace(value)
	}
	out.Body = strings.TrimSpace(body)
	return out, nil
}

// Framing headers describe the original body; replay recomputes them.
var framingHeaders = map[string]bool{"content-length": true, "transfer-encoding": true}

// BuildRawRequest renders the replay wire bytes and connection info. Framing
// headers are dropped and Content-Length is recomputed so a modified body never
// desyncs the target (RFC 7230 3.3.3).
func BuildRawRequest(method, rawURL string, headers map[string]string, body string) (ReplayConnection, []byte, error) {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return ReplayConnection{}, nil, fmt.Errorf("invalid replay URL %q", rawURL)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return ReplayConnection{}, nil, fmt.Errorf("replay URL scheme must be http or https")
	}
	isTLS := parsed.Scheme == "https"
	port := 443
	if isTLS {
		port = 443
	} else {
		port = 80
	}
	if p := parsed.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n <= 0 || n > 65535 {
			return ReplayConnection{}, nil, fmt.Errorf("invalid replay port %q", p)
		}
		port = n
	}
	path := parsed.EscapedPath()
	if path == "" {
		path = "/"
	}
	if parsed.RawQuery != "" {
		path += "?" + parsed.RawQuery
	}
	final := map[string]string{}
	for k, v := range headers {
		if framingHeaders[strings.ToLower(strings.TrimSpace(k))] {
			continue
		}
		final[k] = v
	}
	if !hasHeader(final, "host") {
		final["Host"] = parsed.Host
	}
	if !hasHeader(final, "user-agent") {
		final["User-Agent"] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	}
	if body != "" {
		final["Content-Length"] = strconv.Itoa(len(body))
	}
	keys := make([]string, 0, len(final))
	for k := range final {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return strings.ToLower(keys[i]) < strings.ToLower(keys[j]) })
	var b strings.Builder
	b.WriteString(strings.ToUpper(method) + " " + path + " HTTP/1.1\r\n")
	for _, k := range keys {
		b.WriteString(k + ": " + final[k] + "\r\n")
	}
	b.WriteString("\r\n")
	b.WriteString(body)
	return ReplayConnection{Host: parsed.Hostname(), Port: port, IsTLS: isTLS}, []byte(b.String()), nil
}

func hasHeader(headers map[string]string, name string) bool {
	for k := range headers {
		if strings.EqualFold(k, name) {
			return true
		}
	}
	return false
}

// ApplyModifications overlays a patch dict on parsed request components.
func ApplyModifications(req RawRequest, source ReplayConnection, mods Modifications) (RawRequest, string, error) {
	headers := map[string]string{}
	for k, v := range req.Headers {
		headers[k] = v
	}
	body := req.Body
	fullURL := mods.URL
	if fullURL == "" {
		scheme := "http"
		if source.IsTLS {
			scheme = "https"
		}
		host := headers["Host"]
		if host == "" {
			host = source.Host
			if source.Port > 0 && source.Port != 80 && source.Port != 443 {
				host = fmt.Sprintf("%s:%d", source.Host, source.Port)
			}
		}
		fullURL = scheme + "://" + host + req.Path
	}
	parsed, err := url.Parse(fullURL)
	if err != nil || parsed.Host == "" {
		return RawRequest{}, "", fmt.Errorf("invalid replay URL %q", fullURL)
	}
	if len(mods.Params) > 0 {
		values := parsed.Query()
		keys := make([]string, 0, len(mods.Params))
		for k := range mods.Params {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			values.Set(k, mods.Params[k])
		}
		parsed.RawQuery = values.Encode()
	}
	for k, v := range mods.Headers {
		for existing := range headers {
			if strings.EqualFold(existing, k) {
				delete(headers, existing)
			}
		}
		headers[k] = v
	}
	if mods.Body != nil {
		body = *mods.Body
	}
	if len(mods.Cookies) > 0 {
		cookies := map[string]string{}
		for _, cookie := range strings.Split(headers["Cookie"], ";") {
			k, v, ok := strings.Cut(cookie, "=")
			if ok {
				cookies[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
		for k, v := range mods.Cookies {
			cookies[k] = v
		}
		keys := make([]string, 0, len(cookies))
		for k := range cookies {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, k+"="+cookies[k])
		}
		for existing := range headers {
			if strings.EqualFold(existing, "cookie") {
				delete(headers, existing)
			}
		}
		headers["Cookie"] = strings.Join(parts, "; ")
	}
	return RawRequest{Method: req.Method, Path: parsed.RequestURI(), Headers: headers, Body: body}, parsed.String(), nil
}

// ParseRawResponse extracts the status line, headers, and a bounded body.
func ParseRawResponse(raw []byte) *ReplayResponse {
	if len(raw) == 0 {
		return nil
	}
	text := string(raw)
	separator := "\r\n\r\n"
	if !strings.Contains(text, separator) {
		separator = "\n\n"
	}
	head, body, _ := strings.Cut(text, separator)
	lines := strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n")
	if len(lines) == 0 {
		return nil
	}
	statusParts := strings.SplitN(strings.TrimSpace(lines[0]), " ", 3)
	if len(statusParts) < 2 {
		return nil
	}
	code, err := strconv.Atoi(statusParts[1])
	if err != nil {
		return nil
	}
	headers := map[string]string{}
	for _, line := range lines[1:] {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		headers[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	const maxBody = 8192
	out := &ReplayResponse{StatusCode: code, Length: len(body), Headers: headers}
	if len(body) > maxBody {
		out.Body = body[:maxBody]
		out.BodyTruncated = true
	} else {
		out.Body = body
	}
	return out
}

// RepeatRequest replays one captured request with optional modifications.
// check, when set, must approve the final destination URL before dispatch; a
// restricted destination is refused without contacting Caido.
func (c *Client) RepeatRequest(ctx context.Context, id string, mods Modifications, check func(string) error, timeout time.Duration) (*ReplayResult, error) {
	if err := c.EnsureToken(ctx); err != nil {
		return nil, err
	}
	if strings.TrimSpace(id) == "" {
		return nil, fmt.Errorf("request id is required")
	}
	const source = `query ReplaySource($id:ID!,$includeRequestRaw:Boolean!){
  request(id:$id){ id host port isTls path raw @include(if:$includeRequestRaw) response{ id } }
}`
	var data struct {
		Request *struct {
			ID       string `json:"id"`
			Host     string `json:"host"`
			Port     int    `json:"port"`
			IsTLS    bool   `json:"isTls"`
			Path     string `json:"path"`
			Raw      string `json:"raw"`
			Response *struct {
				ID string `json:"id"`
			} `json:"response"`
		} `json:"request"`
	}
	if err := c.query(ctx, source, map[string]any{"id": id, "includeRequestRaw": true}, &data); err != nil {
		return nil, err
	}
	if data.Request == nil {
		return nil, fmt.Errorf("Caido request %s not found", id)
	}
	parsed, err := ParseRawRequest(decodeBlob(data.Request.Raw))
	if err != nil {
		return nil, fmt.Errorf("Caido request %s has an unparseable raw request: %w", id, err)
	}
	modified, rawURL, err := ApplyModifications(parsed, ReplayConnection{Host: data.Request.Host, Port: data.Request.Port, IsTLS: data.Request.IsTLS}, mods)
	if err != nil {
		return nil, err
	}
	if check != nil {
		if err := check(rawURL); err != nil {
			return nil, fmt.Errorf("replay destination refused: %w", err)
		}
	}
	connection, wire, err := BuildRawRequest(modified.Method, rawURL, modified.Headers, modified.Body)
	if err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = c.replay
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return c.dispatchReplay(ctx, wire, connection, timeout)
}

func (c *Client) dispatchReplay(ctx context.Context, raw []byte, connection ReplayConnection, timeout time.Duration) (*ReplayResult, error) {
	started := time.Now()
	var session struct {
		CreateReplaySession struct {
			Session *struct {
				ID string `json:"id"`
			} `json:"session"`
		} `json:"createReplaySession"`
	}
	if err := c.query(ctx, `mutation { createReplaySession(input:{}) { session { id } } }`, nil, &session); err != nil {
		return nil, err
	}
	if session.CreateReplaySession.Session == nil || session.CreateReplaySession.Session.ID == "" {
		return nil, fmt.Errorf("Caido createReplaySession returned no session id")
	}
	sessionID := session.CreateReplaySession.Session.ID

	const startTask = `mutation StartReplayTask($sessionId:ID!,$input:StartReplayTaskInput!){
  startReplayTask(sessionId:$sessionId,input:$input){
    error{__typename}
    task{ id replayEntry{ id } }
  }
}`
	input := map[string]any{
		"connection": map[string]any{
			"host": connection.Host, "port": connection.Port, "isTLS": connection.IsTLS,
		},
		"raw": encodeBlob(raw),
		"settings": map[string]any{
			"connectionClose": false, "updateContentLength": true, "placeholders": []any{},
		},
	}
	var task struct {
		StartReplayTask struct {
			Error *struct {
				TypeName string `json:"__typename"`
				Code     string `json:"code"`
			} `json:"error"`
			Task *struct {
				ID          string `json:"id"`
				ReplayEntry *struct {
					ID string `json:"id"`
				} `json:"replayEntry"`
			} `json:"task"`
		} `json:"startReplayTask"`
	}
	if err := c.query(ctx, startTask, map[string]any{"sessionId": sessionID, "input": input}, &task); err != nil {
		return nil, err
	}
	payload := task.StartReplayTask
	if payload.Error != nil {
		return nil, fmt.Errorf("Caido startReplayTask failed: %s", strings.TrimSpace(payload.Error.TypeName+" "+payload.Error.Code))
	}
	if payload.Task == nil || payload.Task.ReplayEntry == nil || payload.Task.ReplayEntry.ID == "" {
		return nil, fmt.Errorf("Caido startReplayTask returned no replay entry")
	}
	entryID := payload.Task.ReplayEntry.ID

	deadline := started.Add(timeout)
	// The response lives on replayEntry.request.response (ReplayEntry itself has
	// no response field), which is also how the official SDK maps it.
	const entryQuery = `query ReplayEntry($id:ID!,$includeResponseRaw:Boolean!){
  replayEntry(id:$id){ id error request{ id response{ id statusCode roundtripTime length raw @include(if:$includeResponseRaw) } } }
}`
	for {
		var entry struct {
			ReplayEntry *struct {
				ID      string `json:"id"`
				Error   string `json:"error"`
				Request *struct {
					ID       string `json:"id"`
					Response *struct {
						ID            string  `json:"id"`
						StatusCode    int     `json:"statusCode"`
						RoundtripTime float64 `json:"roundtripTime"`
						Length        int     `json:"length"`
						Raw           string  `json:"raw"`
					} `json:"response"`
				} `json:"request"`
			} `json:"replayEntry"`
		}
		if err := c.query(ctx, entryQuery, map[string]any{"id": entryID, "includeResponseRaw": true}, &entry); err != nil {
			return nil, err
		}
		result := &ReplayResult{SessionID: sessionID, ElapsedMS: time.Since(started).Milliseconds()}
		if entry.ReplayEntry == nil {
			return nil, fmt.Errorf("Caido replay entry %s disappeared", entryID)
		}
		if entry.ReplayEntry.Error != "" {
			result.Status = "ERROR"
			result.Error = entry.ReplayEntry.Error
			return result, nil
		}
		if entry.ReplayEntry.Request != nil && entry.ReplayEntry.Request.Response != nil {
			response := entry.ReplayEntry.Request.Response
			result.Status = "DONE"
			if parsed := ParseRawResponse([]byte(decodeBlob(response.Raw))); parsed != nil {
				result.Response = parsed
			} else {
				result.Response = &ReplayResponse{StatusCode: response.StatusCode, Length: response.Length, Headers: map[string]string{}}
			}
			return result, nil
		}
		if time.Now().After(deadline) {
			result.Status = "ERROR"
			result.Error = fmt.Sprintf("Caido replay dispatch did not complete within %s; the target may be unroutable from Caido, or its outbound HTTP client is stalled — check the target host/port and retry", timeout)
			return result, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(c.pollInterval()):
		}
	}
}

func (c *Client) pollInterval() time.Duration {
	if c.poll > 0 {
		return c.poll
	}
	return 250 * time.Millisecond
}
