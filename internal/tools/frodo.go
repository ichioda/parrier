package tools

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"
)

const (
	frodoMaxOutputBytes = 24 * 1024
	frodoHTTPReadLimit  = 4 << 20
	frodoStartTimeout   = 5 * time.Second
	frodoPollInterval   = 50 * time.Millisecond
	frodoDefaultDB      = "/opt/parrier/frodo.db"
	frodoRequestTimeout = 30 * time.Second
	frodoStderrCapBytes = 4096
)

var (
	errFrodoNotInstalled   = errors.New("frodo MCP binary/db not installed")
	defaultFrodoHTTPClient = &http.Client{Timeout: frodoRequestTimeout}
	defaultFrodoManager    = newFrodoManager()
)

// FridaSearchInput is the frida_search schema.
type FridaSearchInput struct {
	Query    string `json:"query" jsonschema_description:"Search query for Frida scripts or bypasses (e.g. 'ssl pinning', 'root detection', 'okhttp')"`
	Category string `json:"category,omitempty" jsonschema_description:"Optional category filter (e.g. ssl, root, crypto, anti-debug)"`
	Platform string `json:"platform,omitempty" jsonschema_description:"Target platform filter (default 'android')"`
	Source   string `json:"source,omitempty" jsonschema_description:"Optional source filter: codeshare, github, or docs"`
	Limit    int    `json:"limit,omitempty" jsonschema_description:"Maximum results to return (default 8, max 20)"`
}

// FridaAPIDocInput is the frida_api_doc schema.
type FridaAPIDocInput struct {
	Name  string `json:"name" jsonschema_description:"Frida 17 API symbol or module (e.g. Interceptor, NativeCallback, Backtracer, Java.use, Memory.scan)"`
	Limit int    `json:"limit,omitempty" jsonschema_description:"Maximum doc entries to return (default 5, max 10)"`
}

// FridaGetScriptInput is the frida_get_script schema.
type FridaGetScriptInput struct {
	ID string `json:"id" jsonschema_description:"Script ID from frida_search results"`
}

type frodoHTTPError struct {
	StatusCode int
	Body       string
}

func (e *frodoHTTPError) Error() string {
	if e.Body == "" {
		return fmt.Sprintf("frodo MCP HTTP %d", e.StatusCode)
	}
	return fmt.Sprintf("frodo MCP HTTP %d: %s", e.StatusCode, e.Body)
}

type frodoRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  *frodoCallRes   `json:"result,omitempty"`
	Error   *frodoRPCError  `json:"error,omitempty"`
}

type frodoRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type frodoCallRes struct {
	Content []frodoContent `json:"content"`
	IsError bool           `json:"isError,omitempty"`
}

type frodoContent struct {
	Type string `json:"type"`
	Text string `json:"text,omitempty"`
}

// cappedWriter keeps up to limit bytes under a mutex so runaway subprocess
// stderr cannot grow unbounded in memory.
type cappedWriter struct {
	mu    sync.Mutex
	limit int
	buf   bytes.Buffer
}

func (w *cappedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if rem := w.limit - w.buf.Len(); rem > 0 {
		if len(p) > rem {
			w.buf.Write(p[:rem])
		} else {
			w.buf.Write(p)
		}
	}
	return len(p), nil
}

func (w *cappedWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

// frodoManager owns the lazy process-lifetime local `frodo serve` MCP child.
// When PARRIER_FRODO_URL is set, calls go straight to that URL without
// spawning anything.
type frodoManager struct {
	mu         sync.Mutex
	cmd        *exec.Cmd
	done       chan struct{}
	mcpURL     string
	baseAddr   string
	httpClient *http.Client
	getenv     func(string) string
	lookPath   func(string) (string, error)
	cmdFactory func(bin, db, addr string) *exec.Cmd
}

func newFrodoManager() *frodoManager {
	return &frodoManager{
		httpClient: defaultFrodoHTTPClient,
		getenv:     os.Getenv,
		lookPath:   exec.LookPath,
	}
}

func (m *frodoManager) getEnv(key string) string {
	if m.getenv != nil {
		return m.getenv(key)
	}
	return os.Getenv(key)
}

func (m *frodoManager) findBin(name string) (string, error) {
	if m.lookPath != nil {
		return m.lookPath(name)
	}
	return exec.LookPath(name)
}

func (m *frodoManager) client() *http.Client {
	if m.httpClient != nil {
		return m.httpClient
	}
	return defaultFrodoHTTPClient
}

func (m *frodoManager) call(ctx context.Context, toolName string, args map[string]any) (string, error) {
	rawURL := strings.TrimSpace(m.getEnv("PARRIER_FRODO_URL"))
	switch strings.ToLower(rawURL) {
	case "off", "0", "false":
		return "", fmt.Errorf("frodo MCP is disabled (PARRIER_FRODO_URL=%s)", rawURL)
	}
	if rawURL != "" {
		return callFrodoToolWithClient(ctx, m.client(), rawURL, toolName, args)
	}

	mcpURL, baseAddr, err := m.ensureLocalURL(ctx)
	if err != nil {
		return "", err
	}
	out, err := callFrodoToolWithClient(ctx, m.client(), mcpURL, toolName, args)
	if err != nil {
		var httpErr *frodoHTTPError
		if errors.As(err, &httpErr) && httpErr.StatusCode == http.StatusNotFound && baseAddr != "" && mcpURL == "http://"+baseAddr+"/mcp" {
			rootURL := "http://" + baseAddr + "/"
			if fallbackOut, fallbackErr := callFrodoToolWithClient(ctx, m.client(), rootURL, toolName, args); fallbackErr == nil {
				m.mu.Lock()
				if m.baseAddr == baseAddr && m.mcpURL == mcpURL {
					m.mcpURL = rootURL
				}
				m.mu.Unlock()
				return fallbackOut, nil
			}
		}
		return "", err
	}
	return out, nil
}

func (m *frodoManager) ensureLocalURL(ctx context.Context) (string, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.cmd != nil && m.done != nil {
		select {
		case <-m.done:
			m.cmd = nil
			m.done = nil
			m.mcpURL = ""
			m.baseAddr = ""
		default:
			return m.mcpURL, m.baseAddr, nil
		}
	}

	binEnv := strings.TrimSpace(m.getEnv("PARRIER_FRODO_BIN"))
	var bin string
	var err error
	if binEnv != "" {
		bin, err = m.findBin(binEnv)
	} else {
		bin, err = m.findBin("frodo")
	}
	if err != nil || bin == "" {
		return "", "", errFrodoNotInstalled
	}

	db := strings.TrimSpace(m.getEnv("PARRIER_FRODO_DB"))
	if db == "" {
		db = frodoDefaultDB
	}
	db, err = ensureWritableFrodoDB(db)
	if err != nil {
		return "", "", err
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", "", fmt.Errorf("frodo listen probe failed: %w", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	var cmd *exec.Cmd
	if m.cmdFactory != nil {
		cmd = m.cmdFactory(bin, db, addr)
	} else {
		cmd = exec.Command(bin, "serve", "-db", db, "-http", addr)
	}
	cmd.Stdin = nil
	cmd.Stdout = io.Discard
	stderrBuf := &cappedWriter{limit: frodoStderrCapBytes}
	cmd.Stderr = stderrBuf
	if err := cmd.Start(); err != nil {
		return "", "", fmt.Errorf("start frodo MCP server: %w", err)
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()

	healthURL := "http://" + addr + "/health"
	healthClient := &http.Client{Timeout: 500 * time.Millisecond}
	deadline := time.Now().Add(frodoStartTimeout)
	ticker := time.NewTicker(frodoPollInterval)
	defer ticker.Stop()

	for !checkFrodoHealth(ctx, healthClient, healthURL) {
		select {
		case <-done:
			if msg := strings.TrimSpace(stderrBuf.String()); msg != "" {
				return "", "", fmt.Errorf("frodo MCP server exited during startup: %s", msg)
			}
			return "", "", fmt.Errorf("frodo MCP server exited during startup")
		case <-ctx.Done():
			stopFrodoProcess(cmd, done)
			return "", "", ctx.Err()
		case <-ticker.C:
			if time.Now().After(deadline) {
				stopFrodoProcess(cmd, done)
				if msg := strings.TrimSpace(stderrBuf.String()); msg != "" {
					return "", "", fmt.Errorf("frodo MCP server did not become healthy within %s: %s", frodoStartTimeout, msg)
				}
				return "", "", fmt.Errorf("frodo MCP server did not become healthy within %s", frodoStartTimeout)
			}
		}
	}

	m.cmd = cmd
	m.done = done
	m.baseAddr = addr
	m.mcpURL = "http://" + addr + "/mcp"
	return m.mcpURL, m.baseAddr, nil
}

func (m *frodoManager) stop() {
	m.mu.Lock()
	cmd := m.cmd
	done := m.done
	m.cmd = nil
	m.done = nil
	m.mcpURL = ""
	m.baseAddr = ""
	m.mu.Unlock()
	if cmd != nil && done != nil {
		stopFrodoProcess(cmd, done)
	}
}

func ensureWritableFrodoDB(src string) (string, error) {
	info, err := os.Stat(src)
	if err != nil || info.IsDir() {
		return "", errFrodoNotInstalled
	}
	if frodoDBDirWritable(src) {
		return src, nil
	}
	cacheDir := filepath.Join(os.TempDir(), "parrier-frodo-cache")
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return "", fmt.Errorf("create frodo db cache dir: %w", err)
	}
	dst := filepath.Join(cacheDir, filepath.Base(src))
	if dstInfo, err := os.Stat(dst); err == nil && !dstInfo.IsDir() &&
		dstInfo.Size() == info.Size() && dstInfo.ModTime().Equal(info.ModTime()) {
		return dst, nil
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		_ = os.Remove(dst + suffix)
	}
	in, err := os.Open(src)
	if err != nil {
		return "", fmt.Errorf("open frodo db %s: %w", src, err)
	}
	defer in.Close()

	tmp, err := os.CreateTemp(cacheDir, ".frodo-db-*")
	if err != nil {
		return "", fmt.Errorf("create cached frodo db: %w", err)
	}
	tmpPath := tmp.Name()
	cleanupTmp := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if _, err := io.Copy(tmp, in); err != nil {
		cleanupTmp()
		return "", fmt.Errorf("copy frodo db to cache: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanupTmp()
		return "", fmt.Errorf("chmod cached frodo db: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("close cached frodo db: %w", err)
	}
	_ = os.Chtimes(tmpPath, info.ModTime(), info.ModTime())
	if err := os.Rename(tmpPath, dst); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("install cached frodo db: %w", err)
	}
	return dst, nil
}

func frodoDBDirWritable(db string) bool {
	f, err := os.OpenFile(db, os.O_RDWR, 0)
	if err != nil {
		return false
	}
	_ = f.Close()
	probe, err := os.CreateTemp(filepath.Dir(db), ".parrier-wal-*")
	if err != nil {
		return false
	}
	name := probe.Name()
	_ = probe.Close()
	_ = os.Remove(name)
	return true
}

func stopFrodoProcess(cmd *exec.Cmd, done <-chan struct{}) {
	if cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
	select {
	case <-done:
	case <-time.After(time.Second):
	}
}

func checkFrodoHealth(ctx context.Context, client *http.Client, healthURL string) bool {
	reqCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, healthURL, nil)
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// callFrodoTool performs one stateless Streamable HTTP MCP tools/call request.
func callFrodoTool(ctx context.Context, mcpURL, toolName string, args map[string]any) (string, error) {
	return callFrodoToolWithClient(ctx, defaultFrodoHTTPClient, mcpURL, toolName, args)
}

func callFrodoToolWithClient(ctx context.Context, client *http.Client, mcpURL, toolName string, args map[string]any) (string, error) {
	if args == nil {
		args = map[string]any{}
	}
	reqPayload := struct {
		JSONRPC string `json:"jsonrpc"`
		ID      int    `json:"id"`
		Method  string `json:"method"`
		Params  struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		} `json:"params"`
	}{
		JSONRPC: "2.0",
		ID:      1,
		Method:  "tools/call",
	}
	reqPayload.Params.Name = toolName
	reqPayload.Params.Arguments = args

	bodyBytes, err := json.Marshal(reqPayload)
	if err != nil {
		return "", fmt.Errorf("marshal frodo request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, mcpURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return "", fmt.Errorf("build frodo request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("frodo %s request failed: %w", toolName, err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, frodoHTTPReadLimit))
	if err != nil {
		return "", fmt.Errorf("read frodo %s response: %w", toolName, err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if rpc, parseErr := parseFrodoResponse(resp.Header.Get("Content-Type"), respBody); parseErr == nil && rpc.Error != nil && rpc.Error.Message != "" {
			return "", fmt.Errorf("frodo %s: %s", toolName, rpc.Error.Message)
		}
		return "", &frodoHTTPError{
			StatusCode: resp.StatusCode,
			Body:       strings.TrimSpace(truncateUTF8Bytes(string(respBody), 512)),
		}
	}

	rpc, err := parseFrodoResponse(resp.Header.Get("Content-Type"), respBody)
	if err != nil {
		return "", fmt.Errorf("frodo %s: %w", toolName, err)
	}
	if rpc.Error != nil {
		msg := strings.TrimSpace(rpc.Error.Message)
		if msg == "" {
			msg = fmt.Sprintf("JSON-RPC error %d", rpc.Error.Code)
		}
		return "", fmt.Errorf("frodo %s: %s", toolName, msg)
	}
	if rpc.Result == nil {
		return "", fmt.Errorf("frodo %s: empty MCP result", toolName)
	}

	var texts []string
	for _, item := range rpc.Result.Content {
		if item.Text != "" {
			texts = append(texts, item.Text)
		}
	}
	out := strings.Join(texts, "\n")
	if rpc.Result.IsError {
		errMsg := strings.TrimSpace(out)
		if errMsg == "" {
			errMsg = "tool reported an error"
		}
		return "", fmt.Errorf("frodo %s: %s", toolName, boundFrodoText(errMsg))
	}
	return boundFrodoText(out), nil
}

func parseFrodoResponse(contentType string, body []byte) (*frodoRPCResponse, error) {
	mediaType, _, _ := mime.ParseMediaType(contentType)
	if mediaType == "text/event-stream" || (mediaType == "" && looksLikeSSE(body)) {
		return parseFrodoSSE(body)
	}
	var rpc frodoRPCResponse
	if err := json.Unmarshal(body, &rpc); err != nil {
		return nil, fmt.Errorf("invalid MCP JSON response: %w", err)
	}
	return &rpc, nil
}

func looksLikeSSE(body []byte) bool {
	trimmed := bytes.TrimSpace(body)
	return bytes.HasPrefix(trimmed, []byte("event:")) || bytes.HasPrefix(trimmed, []byte("data:"))
}

func parseFrodoSSE(data []byte) (*frodoRPCResponse, error) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 64*1024), frodoHTTPReadLimit)

	var dataLines []string
	var lastResp *frodoRPCResponse
	flush := func() (*frodoRPCResponse, bool) {
		if len(dataLines) == 0 {
			return nil, false
		}
		joined := strings.Join(dataLines, "\n")
		dataLines = dataLines[:0]
		var rpc frodoRPCResponse
		if err := json.Unmarshal([]byte(joined), &rpc); err != nil {
			return nil, false
		}
		if rpc.Result == nil && rpc.Error == nil {
			return nil, false
		}
		return &rpc, true
	}

	for scanner.Scan() {
		line := strings.TrimSuffix(scanner.Text(), "\r")
		if line == "" {
			if rpc, ok := flush(); ok {
				lastResp = rpc
				id := strings.TrimSpace(string(rpc.ID))
				if id == "" || id == "1" || id == `"1"` {
					return rpc, nil
				}
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		if rest, ok := strings.CutPrefix(line, "data:"); ok {
			rest = strings.TrimPrefix(rest, " ")
			dataLines = append(dataLines, rest)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read SSE response: %w", err)
	}
	if rpc, ok := flush(); ok {
		return rpc, nil
	}
	if lastResp != nil {
		return lastResp, nil
	}
	return nil, fmt.Errorf("SSE stream contained no JSON-RPC response")
}

func boundFrodoText(s string) string {
	if len(s) <= frodoMaxOutputBytes {
		return s
	}
	const suffix = "\n... [truncated to 24 KiB]"
	return truncateUTF8Bytes(s, frodoMaxOutputBytes-len(suffix)) + suffix
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	for maxBytes > 0 && !utf8.RuneStart(s[maxBytes]) {
		maxBytes--
	}
	return s[:maxBytes]
}

// fridaLookupGate makes the frodo lookup tools mandatory for custom Frida JS,
// per worker (tools.Build runs once per worker, and so does newFridaTools):
// a custom script is refused until the worker has made one lookup, and again
// after a custom script failed, until the next lookup. A lookup counts when it
// is sent, whatever it returns, so a down frodo can never lock a worker out.
type fridaLookupGate struct {
	mu     sync.Mutex
	looked bool
	failed bool
}

func (g *fridaLookupGate) lookedUp() {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.looked, g.failed = true, false
	g.mu.Unlock()
}

// scriptFailed records that a custom script threw, failed lint, or never fired.
func (g *fridaLookupGate) scriptFailed() {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.failed = true
	g.mu.Unlock()
}

// check refuses a custom script while a lookup is owed.
func (g *fridaLookupGate) check() error {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	switch {
	case !g.looked:
		return errors.New("custom Frida JS is refused until you look up a proven pattern: call frida_search (e.g. query=\"<class or technique>\", source=\"codeshare\") and frida_get_script for a reusable hook, or frida_api_doc to check a Frida 17 API, then retry this call")
	case g.failed:
		return errors.New("your last custom Frida script failed (exception, lint error, or no messages); call frida_search or frida_api_doc for a working pattern before sending another custom script")
	}
	return nil
}

func newFrodoTools(mgr *frodoManager, gate *fridaLookupGate) ([]tool.InvokableTool, error) {
	if mgr == nil {
		mgr = defaultFrodoManager
	}
	searchTool, err := utils.InferTool("frida_search",
		"Search the local offline frodo knowledge base (Frida CodeShare, GitHub, and docs) for reusable Android/Frida hooking scripts and bypass patterns. Sub-millisecond and completely offline; use this before writing complex custom hooks from scratch.",
		func(ctx context.Context, in *FridaSearchInput) (string, error) {
			query := strings.TrimSpace(in.Query)
			if query == "" {
				return "", fmt.Errorf("query is required")
			}
			platform := strings.TrimSpace(in.Platform)
			if platform == "" {
				platform = "android"
			}
			limit := in.Limit
			if limit <= 0 {
				limit = 8
			}
			if limit > 20 {
				limit = 20
			}
			args := map[string]any{
				"query":    query,
				"platform": platform,
				"limit":    limit,
			}
			if cat := strings.TrimSpace(in.Category); cat != "" {
				args["category"] = cat
			}
			if src := strings.ToLower(strings.TrimSpace(in.Source)); src != "" {
				switch src {
				case "codeshare", "github", "docs":
					args["source"] = src
				default:
					return "", fmt.Errorf("source must be codeshare, github, or docs")
				}
			}
			gate.lookedUp()
			out, err := mgr.call(ctx, "search_scripts", args)
			if err != nil {
				return fridaJSON(map[string]any{"success": false, "error": err.Error()}), nil
			}
			return out, nil
		})
	if err != nil {
		return nil, err
	}

	apiDocTool, err := utils.InferTool("frida_api_doc",
		"Look up Frida 17 JavaScript API signatures, class members, and usage notes from the local offline frodo database (e.g. Interceptor, NativeCallback, Backtracer, Java.use, Memory.scan). Always verify unfamiliar Frida 17 APIs here instead of guessing.",
		func(ctx context.Context, in *FridaAPIDocInput) (string, error) {
			name := strings.TrimSpace(in.Name)
			if name == "" {
				return "", fmt.Errorf("name is required")
			}
			limit := in.Limit
			if limit <= 0 {
				limit = 5
			}
			if limit > 10 {
				limit = 10
			}
			args := map[string]any{
				"name":  name,
				"limit": limit,
			}
			gate.lookedUp()
			out, err := mgr.call(ctx, "get_api_doc", args)
			if err != nil {
				return fridaJSON(map[string]any{"success": false, "error": err.Error()}), nil
			}
			return out, nil
		})
	if err != nil {
		return nil, err
	}

	getScriptTool, err := utils.InferTool("frida_get_script",
		"Fetch the full source and metadata of a Frida script by ID from frida_search results (via local offline frodo MCP; output bounded to 24 KiB).",
		func(ctx context.Context, in *FridaGetScriptInput) (string, error) {
			id := strings.TrimSpace(in.ID)
			if id == "" {
				return "", fmt.Errorf("id is required")
			}
			gate.lookedUp()
			out, err := mgr.call(ctx, "get_script", map[string]any{"id": id})
			if err != nil {
				return fridaJSON(map[string]any{"success": false, "error": err.Error()}), nil
			}
			return out, nil
		})
	if err != nil {
		return nil, err
	}

	return []tool.InvokableTool{searchTool, apiDocTool, getScriptTool}, nil
}
