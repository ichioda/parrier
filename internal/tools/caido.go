package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"

	"parrier/internal/caido"
	"parrier/internal/sandbox"
)

// emptyArgsDefault tolerates model calls that omit the arguments string: the
// tool framework unmarshals "" and dies with EOF before the handler runs,
// which is exactly how proxy_status failed on a bare no-argument call.
type emptyArgsTool struct{ tool.InvokableTool }

func (t emptyArgsTool) InvokableRun(ctx context.Context, argumentsInJSON string, opts ...tool.Option) (string, error) {
	if strings.TrimSpace(argumentsInJSON) == "" {
		argumentsInJSON = "{}"
	}
	return t.InvokableTool.InvokableRun(ctx, argumentsInJSON, opts...)
}

func emptyArgsDefault(t tool.InvokableTool) tool.InvokableTool {
	return emptyArgsTool{InvokableTool: t}
}

// CaidoConfig enables the Caido proxy tools. An empty URL disables them; a
// configured but unreachable Caido produces an honest tool error.
type CaidoConfig struct {
	URL      string
	Token    string
	Client   *caido.Client
	BoundDir string
	// Check approves a replay destination before dispatch. Nil disables the
	// check; the engine always wires the target-ban policy.
	Check func(target string) error
	// ReplayTimeout bounds one replay dispatch (default 30s).
	ReplayTimeout time.Duration
}

type proxyListInput struct {
	Filter    string `json:"filter,omitempty" jsonschema:"description=Caido HTTPQL filter, e.g. resp.code.gte:400"`
	First     int    `json:"first,omitempty" jsonschema:"description=Entries to return (default 50, max 100)"`
	After     string `json:"after,omitempty" jsonschema:"description=Cursor from page_info.end_cursor"`
	SortBy    string `json:"sort_by,omitempty" jsonschema:"description=timestamp|host|method|path|status_code|response_time|response_size|source"`
	SortOrder string `json:"sort_order,omitempty" jsonschema:"description=asc or desc"`
	ScopeID   string `json:"scope_id,omitempty" jsonschema:"description=Optional Caido scope id"`
}

type proxyViewInput struct {
	ID            string `json:"id" jsonschema:"description=Request id from proxy_list_requests"`
	Part          string `json:"part,omitempty" jsonschema:"description=request or response (default request)"`
	SearchPattern string `json:"search_pattern,omitempty" jsonschema:"description=Optional regex; returns compact matches"`
	Page          int    `json:"page,omitempty" jsonschema:"description=1-indexed line page when not searching"`
	PageSize      int    `json:"page_size,omitempty" jsonschema:"description=Lines per page (default 50, max 200)"`
}

type proxyRepeatInput struct {
	RequestID     string              `json:"request_id" jsonschema:"description=Request id from proxy_list_requests"`
	Modifications caido.Modifications `json:"modifications,omitempty" jsonschema:"description=Optional patch: url, params, headers, body, cookies"`
}

type proxyScopeInput struct {
	Action    string   `json:"action" jsonschema:"description=One of: list, get, create, update, delete"`
	Allowlist []string `json:"allowlist,omitempty" jsonschema:"description=Domain glob patterns to include (empty allowlist means allow all)"`
	Denylist  []string `json:"denylist,omitempty" jsonschema:"description=Domain glob patterns to exclude (always overrides allowlist)"`
	ScopeID   string   `json:"scope_id,omitempty" jsonschema:"description=Scope id for get, update, delete"`
	ScopeName string   `json:"scope_name,omitempty" jsonschema:"description=Scope name for create, update"`
}

type proxySitemapInput struct {
	ScopeID  string `json:"scope_id,omitempty" jsonschema:"description=Optional Caido scope id (roots only)"`
	ParentID string `json:"parent_id,omitempty" jsonschema:"description=Entry id to expand; omit for root domains"`
	Depth    string `json:"depth,omitempty" jsonschema:"description=DIRECT (immediate children) or ALL (whole subtree)"`
	Page     int    `json:"page,omitempty" jsonschema:"description=1-indexed page (30 entries per page)"`
}

type proxySitemapEntryInput struct {
	EntryID string `json:"entry_id" jsonschema:"description=Entry id from proxy_list_sitemap"`
}

func newCaidoTools(cfg CaidoConfig) ([]tool.InvokableTool, error) {
	if strings.TrimSpace(cfg.URL) == "" {
		return nil, nil
	}
	if cfg.ReplayTimeout <= 0 {
		cfg.ReplayTimeout = 30 * time.Second
	}
	client := cfg.Client
	if client == nil {
		var err error
		client, err = caido.New(caido.Config{URL: cfg.URL, Token: cfg.Token, ReplayTimeout: cfg.ReplayTimeout})
		if err != nil {
			return nil, err
		}
	}
	bound := func(text string) string {
		if cfg.BoundDir == "" {
			return text
		}
		return sandbox.BoundOutput(cfg.BoundDir, text)
	}
	status, err := utils.InferTool("proxy_status", "Check whether the configured Caido proxy is reachable and authenticated. Never fabricates a proxy or replay result.", func(ctx context.Context, _ *struct{}) (string, error) {
		data, err := client.Status(ctx)
		if err != nil {
			return "", err
		}
		out, _ := json.Marshal(data)
		return string(out), nil
	})
	if err != nil {
		return nil, err
	}
	status = emptyArgsDefault(status)
	list, err := utils.InferTool("proxy_list_requests", "List captured HTTP requests from the configured Caido proxy with HTTPQL filtering and cursor pagination. Returns a bounded JSON page; errors are real Caido/network errors.", func(ctx context.Context, in *proxyListInput) (string, error) {
		page, err := client.ListRequests(ctx, in.Filter, in.First, in.After, in.SortBy, in.SortOrder, in.ScopeID)
		if err != nil {
			return "", err
		}
		out, _ := json.Marshal(page)
		return bound(string(out)), nil
	})
	if err != nil {
		return nil, err
	}
	view, err := utils.InferTool("proxy_view_request", "View one captured Caido request or response, optionally regex-searched, with bounded pagination.", func(ctx context.Context, in *proxyViewInput) (string, error) {
		content, err := client.ViewRequest(ctx, in.ID, in.Part)
		if err != nil {
			return "", err
		}
		if strings.TrimSpace(in.SearchPattern) != "" {
			hits, err := caido.SearchHits(content, in.SearchPattern, 20)
			if err != nil {
				return "", fmt.Errorf("invalid search_pattern: %w", err)
			}
			out, _ := json.Marshal(map[string]any{"success": true, "hits": hits})
			return bound(string(out)), nil
		}
		out, _ := json.Marshal(caido.PageText(content, in.Page, in.PageSize))
		return bound(string(out)), nil
	})
	if err != nil {
		return nil, err
	}
	repeat, err := utils.InferTool("proxy_repeat_request", "Replay one captured Caido request with optional field patches (url, params, headers, body, cookies) and return the bounded response. Target bans are enforced on the replay destination; errors are real Caido/network errors, never a fabricated response.", func(ctx context.Context, in *proxyRepeatInput) (string, error) {
		result, err := client.RepeatRequest(ctx, in.RequestID, in.Modifications, cfg.Check, cfg.ReplayTimeout)
		if err != nil {
			return "", err
		}
		out, _ := json.Marshal(map[string]any{
			"success": result.Status == "DONE",
			"status":  result.Status, "session_id": result.SessionID,
			"elapsed_ms": result.ElapsedMS, "error": result.Error, "response": result.Response,
		})
		return bound(string(out)), nil
	})
	if err != nil {
		return nil, err
	}
	scope, err := utils.InferTool("proxy_scope_rules", "Create, list, read, update, or delete Caido scope rules (allow/deny glob patterns). Empty allowlist means allow all; denylist always wins.", func(ctx context.Context, in *proxyScopeInput) (string, error) {
		payload, err := client.ScopeRules(ctx, in.Action, in.Allowlist, in.Denylist, in.ScopeID, in.ScopeName)
		if err != nil {
			return "", err
		}
		out, _ := json.Marshal(withSuccess(payload))
		return bound(string(out)), nil
	})
	if err != nil {
		return nil, err
	}
	sitemap, err := utils.InferTool("proxy_list_sitemap", "Browse Caido's hierarchical sitemap of proxied traffic (domain/directory/request). Omit parent_id for root domains; pass an entry id to drill in. Pages hold 30 entries.", func(ctx context.Context, in *proxySitemapInput) (string, error) {
		page, err := client.ListSitemap(ctx, in.ScopeID, in.ParentID, in.Depth, in.Page, 0)
		if err != nil {
			return "", err
		}
		out, _ := json.Marshal(map[string]any{
			"success": true, "entries": page.Entries, "page": page.Page, "page_size": page.PageSize,
			"total_pages": page.TotalPages, "total_count": page.TotalCount, "has_more": page.HasMore,
		})
		return bound(string(out)), nil
	})
	if err != nil {
		return nil, err
	}
	sitemapEntry, err := utils.InferTool("proxy_view_sitemap_entry", "Get one Caido sitemap entry with its metadata, primary request shape, and most recent related requests.", func(ctx context.Context, in *proxySitemapEntryInput) (string, error) {
		entry, err := client.ViewSitemapEntry(ctx, in.EntryID)
		if err != nil {
			return "", err
		}
		out, _ := json.Marshal(map[string]any{"success": true, "entry": entry})
		return bound(string(out)), nil
	})
	if err != nil {
		return nil, err
	}
	return []tool.InvokableTool{status, list, view, repeat, scope, sitemap, sitemapEntry}, nil
}

func withSuccess(payload map[string]any) map[string]any {
	out := make(map[string]any, len(payload)+1)
	for k, v := range payload {
		out[k] = v
	}
	out["success"] = true
	return out
}
