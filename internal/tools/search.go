package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"

	"parrier/internal/policy"
	"parrier/internal/sandbox"
)

// SearchConfig is one web-search provider connection. The tool stays
// registered when unconfigured so the model gets an honest error instead of
// inventing results.
type SearchConfig struct {
	Provider   string
	APIKey     string
	BaseURL    string
	Timeout    time.Duration
	MaxResults int
	// Checker filters result hosts that the target-ban policy forbids.
	Checker *policy.Checker
	Client  *http.Client
	// BoundDir spills oversized output under the workspace.
	BoundDir string
}

const (
	maxSearchResults   = 10
	maxSearchQueryLen  = 400
	maxSearchDescChars = 400
	maxSearchBody      = 2 << 20

	defaultBraveSearchURL      = "https://api.search.brave.com/res/v1/web/search"
	defaultDuckDuckGoSearchURL = "https://html.duckduckgo.com/html/"
	// browserUserAgent is sent on every outbound lookup so third-party services
	// see a common desktop browser, not the tool name. Keep in sync with
	// internal/caido/replay.go.
	browserUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

var (
	searchTagRe  = regexp.MustCompile(`(?s)<[^>]*>`)
	ddgAnchorRe  = regexp.MustCompile(`(?is)<a\b[^>]*\bclass="[^"]*\bresult__a\b[^"]*"[^>]*>(.*?)</a>`)
	ddgHrefRe    = regexp.MustCompile(`(?is)\bhref\s*=\s*"([^"]*)"`)
	ddgSnippetRe = regexp.MustCompile(`(?is)\bclass="[^"]*\bresult__snippet\b[^"]*"[^>]*>(.*?)</(?:a|div)>`)
)

type webSearchInput struct {
	Query string `json:"query" jsonschema:"description=Search query text"`
	Count int    `json:"count,omitempty" jsonschema:"description=Results to return (default 5, max 10)"`
}

type searchResult struct {
	Title       string `json:"title"`
	URL         string `json:"url"`
	Description string `json:"description,omitempty"`
}

func newWebSearchTool(cfg SearchConfig) (tool.InvokableTool, error) {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 20 * time.Second
	}
	if cfg.MaxResults <= 0 {
		cfg.MaxResults = 5
	}
	if cfg.MaxResults > maxSearchResults {
		cfg.MaxResults = maxSearchResults
	}
	if cfg.Client == nil {
		cfg.Client = &http.Client{Timeout: cfg.Timeout}
	}
	bound := func(text string) string {
		if cfg.BoundDir == "" {
			return text
		}
		return sandbox.BoundOutput(cfg.BoundDir, text)
	}
	return utils.InferTool("web_search",
		"Search the web through the configured provider (keyless DuckDuckGo by default, or the Brave Search API when a key is set) and return bounded titles/URLs/snippets. Results are links only: the tool never fetches them, and hosts blocked by the target-ban policy are omitted. An unconfigured provider returns an honest error.",
		func(ctx context.Context, in *webSearchInput) (string, error) {
			payload, err := runWebSearch(ctx, cfg, in)
			if err != nil {
				return "", err
			}
			out, _ := json.Marshal(payload)
			return bound(string(out)), nil
		})
}

func runWebSearch(ctx context.Context, cfg SearchConfig, in *webSearchInput) (map[string]any, error) {
	query := strings.TrimSpace(in.Query)
	if query == "" {
		return nil, fmt.Errorf("query is required")
	}
	if len(query) > maxSearchQueryLen {
		return nil, fmt.Errorf("query is longer than %d characters", maxSearchQueryLen)
	}
	provider := strings.ToLower(strings.TrimSpace(cfg.Provider))
	if provider == "" {
		provider = "duckduckgo"
	}
	switch provider {
	case "brave":
		if strings.TrimSpace(cfg.APIKey) == "" {
			return nil, fmt.Errorf("web search is not configured: set PARRIER_SEARCH_API_KEY for the Brave Search API, or PARRIER_SEARCH_PROVIDER=duckduckgo for the keyless provider")
		}
	case "duckduckgo":
	default:
		return nil, fmt.Errorf("unsupported web search provider %q (supported: duckduckgo, brave)", cfg.Provider)
	}
	base := strings.TrimSpace(cfg.BaseURL)
	if base == "" {
		base = defaultDuckDuckGoSearchURL
		if provider == "brave" {
			base = defaultBraveSearchURL
		}
	}
	parsed, err := url.Parse(base)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, fmt.Errorf("invalid web search endpoint %q", base)
	}
	count := in.Count
	if count <= 0 {
		count = cfg.MaxResults
	}
	if count > maxSearchResults {
		count = maxSearchResults
	}
	values := parsed.Query()
	values.Set("q", query)
	if provider == "brave" {
		values.Set("count", fmt.Sprintf("%d", count))
	}
	parsed.RawQuery = values.Encode()

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nil, err
	}
	if provider == "brave" {
		req.Header.Set("Accept", "application/json")
		req.Header.Set("X-Subscription-Token", cfg.APIKey)
	} else {
		req.Header.Set("Accept", "text/html")
		req.Header.Set("User-Agent", browserUserAgent)
	}

	resp, err := cfg.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("web search request failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSearchBody+1))
	if err != nil {
		return nil, fmt.Errorf("read web search response: %w", err)
	}
	if len(body) > maxSearchBody {
		return nil, fmt.Errorf("web search response exceeds %d bytes", maxSearchBody)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		preview := strings.TrimSpace(string(body))
		if len(preview) > 500 {
			preview = preview[:500]
		}
		if provider == "duckduckgo" && (resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusForbidden) {
			return nil, fmt.Errorf("duckduckgo rate limited or blocked the search (HTTP %s): %s", resp.Status, preview)
		}
		return nil, fmt.Errorf("web search provider returned HTTP %s: %s", resp.Status, preview)
	}

	var items []searchResult
	switch provider {
	case "brave":
		items, err = parseBraveSearch(body)
	default:
		items, err = parseDuckDuckGoSearch(body)
	}
	if err != nil {
		return nil, err
	}

	results := make([]searchResult, 0, len(items))
	excluded := 0
	seen := map[string]bool{}
	for _, item := range items {
		if len(results) >= count {
			break
		}
		link := strings.TrimSpace(item.URL)
		if link == "" || seen[link] {
			continue
		}
		parsedLink, err := url.Parse(link)
		if err != nil || (parsedLink.Scheme != "http" && parsedLink.Scheme != "https") || parsedLink.Host == "" {
			continue
		}
		if cfg.Checker != nil {
			if verdict := cfg.Checker.CheckURL(link); verdict.Banned && !verdict.Exempt {
				excluded++
				continue
			}
		}
		seen[link] = true
		results = append(results, searchResult{
			Title:       clipSearchText(item.Title, 200),
			URL:         link,
			Description: clipSearchText(item.Description, maxSearchDescChars),
		})
	}
	return map[string]any{
		"success": true, "provider": provider, "query": query,
		"results": results, "count": len(results), "excluded_banned": excluded,
		"note": "results are links; nothing was fetched",
	}, nil
}

func parseBraveSearch(body []byte) ([]searchResult, error) {
	var decoded struct {
		Web struct {
			Results []struct {
				Title       string `json:"title"`
				URL         string `json:"url"`
				Description string `json:"description"`
			} `json:"results"`
		} `json:"web"`
	}
	if err := json.Unmarshal(body, &decoded); err != nil {
		return nil, fmt.Errorf("web search provider returned malformed JSON: %w", err)
	}
	items := make([]searchResult, 0, len(decoded.Web.Results))
	for _, item := range decoded.Web.Results {
		items = append(items, searchResult{Title: item.Title, URL: item.URL, Description: item.Description})
	}
	return items, nil
}

// parseDuckDuckGoSearch reads the known result markup with a bounded parser
// instead of pulling in an HTML tree: anchors carrying class="result__a" are
// results, and the result__snippet element that follows each one is its
// description. A page with neither results nor a recognizable empty-result
// marker is reported as malformed rather than silently returning nothing.
func parseDuckDuckGoSearch(body []byte) ([]searchResult, error) {
	text := string(body)
	anchors := ddgAnchorRe.FindAllStringSubmatchIndex(text, -1)
	items := make([]searchResult, 0, len(anchors))
	for i, m := range anchors {
		tag := text[m[0]:m[1]]
		if end := strings.Index(tag, ">"); end >= 0 {
			tag = tag[:end+1]
		}
		href := ""
		if attr := ddgHrefRe.FindStringSubmatch(tag); attr != nil {
			href = attr[1]
		}
		link := duckDuckGoTargetURL(href)
		if link == "" {
			continue
		}
		snippet := ""
		windowEnd := len(text)
		if i+1 < len(anchors) {
			windowEnd = anchors[i+1][0]
		}
		if windowEnd > m[1] {
			if match := ddgSnippetRe.FindStringSubmatch(text[m[1]:windowEnd]); match != nil {
				snippet = stripSearchMarkup(match[1])
			}
		}
		items = append(items, searchResult{
			Title:       stripSearchMarkup(text[m[2]:m[3]]),
			URL:         link,
			Description: snippet,
		})
	}
	if len(items) > 0 {
		return items, nil
	}
	lower := strings.ToLower(text)
	for _, marker := range []string{"anomaly-modal", "unusual traffic", "bots use duckduckgo", "captcha"} {
		if strings.Contains(lower, marker) {
			return nil, fmt.Errorf("duckduckgo blocked the search (rate limit or CAPTCHA); retry later or set PARRIER_SEARCH_API_KEY for the Brave Search API")
		}
	}
	if strings.Contains(lower, "no-results") || strings.Contains(lower, "no results.") {
		return nil, nil
	}
	return nil, fmt.Errorf("duckduckgo returned malformed HTML: no result anchors found")
}

// duckDuckGoTargetURL unwraps the /l/?uddg= redirect DuckDuckGo wraps results
// in and drops anything that is not an absolute link once unwrapped.
func duckDuckGoTargetURL(href string) string {
	href = strings.TrimSpace(html.UnescapeString(href))
	if href == "" {
		return ""
	}
	if strings.HasPrefix(href, "//") {
		href = "https:" + href
	}
	parsed, err := url.Parse(href)
	if err != nil {
		return ""
	}
	if target := parsed.Query().Get("uddg"); target != "" {
		unwrapped, err := url.Parse(target)
		if err != nil || !unwrapped.IsAbs() {
			return ""
		}
		return unwrapped.String()
	}
	if !parsed.IsAbs() {
		return ""
	}
	return parsed.String()
}

func stripSearchMarkup(text string) string {
	text = searchTagRe.ReplaceAllString(text, " ")
	return strings.Join(strings.Fields(html.UnescapeString(text)), " ")
}

func clipSearchText(text string, limit int) string {
	text = strings.Join(strings.Fields(text), " ")
	if len(text) <= limit {
		return text
	}
	return text[:limit] + "…"
}
