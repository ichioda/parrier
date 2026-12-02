package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

// listModelsTimeout bounds one listing round trip: this feeds a UI picker, so a
// hung endpoint must fail fast instead of blocking the configurator.
const listModelsTimeout = 20 * time.Second

// anthropicVersion is the API version header Anthropic's /v1/models requires.
const anthropicVersion = "2023-06-01"

// listModelsBodyLimit caps how much of a provider response is read.
const listModelsBodyLimit = 1 << 20

// ListModels asks a provider which model ids it serves. It exists for the
// provider configurator's model picker and is not on the scan path.
//
//	openai:    GET {base}/models   with Authorization: Bearer {key}
//	anthropic: GET {base}/v1/models with x-api-key + anthropic-version
//
// The anthropic base is normalized the same way Resolve normalizes it (no
// trailing /v1), so a caller can hand over whatever the profile stored.
// Many anthropic-compatible gateways (Kimi for Coding, coding-plan proxies)
// only implement /v1/messages and 404 the models route; on that miss the
// same key is tried against the provider's OpenAI endpoint before failing.
//
// Ids come back sorted and de-duplicated. Errors are returned verbatim: some
// coding-plan endpoints reject /models everywhere, and the UI answers that
// with its curated fallback rather than this function pretending it has a list.
func ListModels(ctx context.Context, baseURL, apiKey string, protocol Protocol) ([]string, error) {
	return ListModelsWithSession(ctx, baseURL, apiKey, protocol, "")
}

// ListModelsWithSession is ListModels with the OpenCode routing session: the
// Go/Zen plan refuses listing requests without x-opencode-session just like
// completion requests, so model discovery would otherwise fail on a plan that
// completes fine.
func ListModelsWithSession(ctx context.Context, baseURL, apiKey string, protocol Protocol, sessionID string) ([]string, error) {
	base := strings.TrimSpace(baseURL)
	if base == "" {
		return nil, errors.New("model listing needs a base URL")
	}
	client := &http.Client{Timeout: listModelsTimeout}
	// openCodeAuth adds the routing session id (and client UA) only on the
	// OpenCode host; every other provider gets the plain auth headers.
	openCodeAuth := func(h http.Header) {
		for k, v := range openCodeHeaders(base, strings.TrimSpace(sessionID), "") {
			h.Set(k, v)
		}
	}
	if protocol != ProtocolAnthropic {
		return listModelsOnce(ctx, client, strings.TrimRight(base, "/")+"/models", func(h http.Header) {
			h.Set("Authorization", "Bearer "+apiKey)
			openCodeAuth(h)
		})
	}
	ids, err := listModelsOnce(ctx, client, anthropicBase(base)+"/v1/models", func(h http.Header) {
		h.Set("x-api-key", apiKey)
		h.Set("anthropic-version", anthropicVersion)
		openCodeAuth(h)
	})
	if err == nil || !shouldTryOpenAIEndpoint(err) {
		return ids, err
	}
	// The gateway does not serve the anthropic models route, or refuses the
	// anthropic auth style (Kimi for Coding's /coding/v1/models wants Bearer):
	// retry the provider's OpenAI endpoint with Bearer auth
	// (api.kimi.ai/coding/ → api.kimi.ai/coding/v1/models).
	return listModelsOnce(ctx, client, openAIModelsEndpoint(base), func(h http.Header) {
		h.Set("Authorization", "Bearer "+apiKey)
		openCodeAuth(h)
	})
}

// listModelsOnce GETs one endpoint with the caller's auth headers and decodes
// the {"data":[{"id"}]} shape both protocols share.
func listModelsOnce(ctx context.Context, client *http.Client, endpoint string, auth func(http.Header)) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("model listing request: %w", err)
	}
	auth(req.Header)
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("model listing failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, listModelsBodyLimit))
	if err != nil {
		return nil, fmt.Errorf("model listing read: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("model listing %s: %s: %s", endpoint, resp.Status, snippet(body))
	}
	var payload struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, fmt.Errorf("model listing %s: undecodable response: %w", endpoint, err)
	}
	seen := make(map[string]struct{}, len(payload.Data))
	ids := make([]string, 0, len(payload.Data))
	for _, m := range payload.Data {
		id := strings.TrimSpace(m.ID)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids, nil
}

// shouldTryOpenAIEndpoint reports whether an anthropic-protocol listing
// failed in a way the provider's OpenAI endpoint could still fix: the route
// is missing (404/405, including bodies like "url.not_found") or the auth
// style was refused (401/403) — Kimi for Coding serves /coding/v1/models
// only under Bearer.
func shouldTryOpenAIEndpoint(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, ": 404") || strings.Contains(msg, ": 405") ||
		strings.Contains(msg, ": 401") || strings.Contains(msg, ": 403") ||
		strings.Contains(msg, "Not Found") || strings.Contains(msg, "url.not_found")
}

// openAIModelsEndpoint maps an anthropic-protocol base onto the same
// provider's OpenAI models route. A legacy gateway segment ("/anthropic")
// is dropped; otherwise the base is used as the OpenAI root and /v1/models
// appended: api.kimi.ai/coding/ → api.kimi.ai/coding/v1/models,
// api.moonshot.ai/anthropic → api.moonshot.ai/v1/models.
func openAIModelsEndpoint(base string) string {
	b := anthropicBase(base)
	if strings.HasSuffix(b, "/anthropic") {
		b = strings.TrimSuffix(b, "/anthropic")
	}
	return b + "/v1/models"
}

// snippet trims a provider error body to something a picker can show.
func snippet(body []byte) string {
	s := strings.Join(strings.Fields(string(body)), " ")
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return s
}
