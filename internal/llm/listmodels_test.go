package llm

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/anthropics/anthropic-sdk-go"
	"github.com/cloudwego/eino/schema"
)

func TestListModelsOpenAI(t *testing.T) {
	var gotPath, gotAuth string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotAuth = r.URL.Path, r.Header.Get("Authorization")
		_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"glm-4.6"},{"id":"glm-4.5"},{"id":"glm-4.6"},{"id":""}]}`))
	}))
	defer server.Close()

	ids, err := ListModels(context.Background(), server.URL+"/v1", "secret", ProtocolOpenAI)
	if err != nil {
		t.Fatalf("ListModels: %v", err)
	}
	if gotPath != "/v1/models" {
		t.Errorf("path = %q, want /v1/models", gotPath)
	}
	if gotAuth != "Bearer secret" {
		t.Errorf("authorization = %q", gotAuth)
	}
	if strings.Join(ids, ",") != "glm-4.5,glm-4.6" {
		t.Errorf("ids = %v, want sorted and de-duplicated [glm-4.5 glm-4.6]", ids)
	}
}

func TestListModelsAnthropic(t *testing.T) {
	var gotPath, gotKey, gotVersion string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotKey, gotVersion = r.URL.Path, r.Header.Get("x-api-key"), r.Header.Get("anthropic-version")
		_, _ = w.Write([]byte(`{"data":[{"id":"kimi-k2-0905-preview","type":"model"}]}`))
	}))
	defer server.Close()

	// A base that still carries /v1 must not double it.
	ids, err := ListModels(context.Background(), server.URL+"/v1/", "secret", ProtocolAnthropic)
	if err != nil {
		t.Fatalf("ListModels: %v", err)
	}
	if gotPath != "/v1/models" {
		t.Errorf("path = %q, want /v1/models", gotPath)
	}
	if gotKey != "secret" || gotVersion != anthropicVersion {
		t.Errorf("headers x-api-key=%q anthropic-version=%q", gotKey, gotVersion)
	}
	if len(ids) != 1 || ids[0] != "kimi-k2-0905-preview" {
		t.Errorf("ids = %v", ids)
	}
}

func TestListModelsErrors(t *testing.T) {
	cases := []struct {
		name     string
		protocol Protocol
		status   int
		body     string
		want     string
	}{
		{name: "openai 401", protocol: ProtocolOpenAI, status: 401, body: `{"error":{"message":"bad key"}}`, want: "401"},
		{name: "openai garbage", protocol: ProtocolOpenAI, status: 200, body: `<html>nope`, want: "undecodable"},
		{name: "anthropic 401", protocol: ProtocolAnthropic, status: 401, body: `{"type":"error"}`, want: "401"},
		{name: "anthropic garbage", protocol: ProtocolAnthropic, status: 200, body: `not json`, want: "undecodable"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()

			ids, err := ListModels(context.Background(), server.URL, "secret", tc.protocol)
			if err == nil {
				t.Fatalf("want error, got ids %v", ids)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not mention %q", err, tc.want)
			}
		})
	}
	if _, err := ListModels(context.Background(), " ", "k", ProtocolOpenAI); err == nil {
		t.Error("empty base URL should fail")
	}
}

// TestAnthropicChatModelWire covers the OpenAI-vs-Anthropic switch end to end
// against a fake provider: path, auth header, and the fact that the returned
// model is the retry wrapper.
func TestAnthropicChatModelWire(t *testing.T) {
	var gotPath, gotKey, gotVersion string
	var gotBody map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotKey, gotVersion = r.URL.Path, r.Header.Get("x-api-key"), r.Header.Get("anthropic-version")
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"msg_1","type":"message","role":"assistant","model":"kimi-k2",
			"content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn",
			"usage":{"input_tokens":10,"output_tokens":2}}`))
	}))
	defer server.Close()

	m, resolved, err := NewChatModel(context.Background(), Config{
		Model:    "kimi-k2-0905-preview",
		APIKey:   "secret",
		APIBase:  server.URL + "/anthropic/",
		Protocol: "anthropic",
	})
	if err != nil {
		t.Fatalf("NewChatModel: %v", err)
	}
	if resolved.Protocol != ProtocolAnthropic || resolved.BaseURL != server.URL+"/anthropic" {
		t.Fatalf("resolved = %+v", resolved)
	}
	if _, ok := m.(*retryModel); !ok {
		t.Fatalf("anthropic model is %T, want the retry wrapper", m)
	}
	out, err := m.Generate(context.Background(), []*schema.Message{schema.UserMessage("hi")})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if out.Content != "ok" {
		t.Errorf("content = %q", out.Content)
	}
	if gotPath != "/anthropic/v1/messages" {
		t.Errorf("path = %q, want /anthropic/v1/messages", gotPath)
	}
	if gotKey != "secret" || gotVersion != anthropicVersion {
		t.Errorf("headers x-api-key=%q anthropic-version=%q", gotKey, gotVersion)
	}
	if gotBody["model"] != "kimi-k2-0905-preview" {
		t.Errorf("model in body = %v", gotBody["model"])
	}
	if maxTokens, _ := gotBody["max_tokens"].(float64); maxTokens < 1 {
		t.Errorf("max_tokens = %v, want a positive cap", gotBody["max_tokens"])
	}
}

// TestAnthropicRetryClassification pins the retry decorator's view of the
// Claude path. anthropic-sdk-go retries transient statuses twice internally
// before the error reaches our wrapper, so the wrapper's own classification is
// unit-tested rather than observed through a fake server.
func TestAnthropicRetryClassification(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		status int
		want   bool
	}{
		{http.StatusTooManyRequests, true},
		{http.StatusRequestTimeout, true},
		{http.StatusInternalServerError, true},
		{http.StatusServiceUnavailable, true},
		{http.StatusBadRequest, false},
		{http.StatusUnauthorized, false},
		{http.StatusNotFound, false},
	}
	for _, tc := range cases {
		err := &anthropic.Error{StatusCode: tc.status}
		if got := retryableModelError(ctx, err); got != tc.want {
			t.Errorf("status %d: retryable = %v, want %v", tc.status, got, tc.want)
		}
	}
	// An untyped SDK failure is not retryable on its own.
	if retryableModelError(ctx, errors.New("boom")) {
		t.Error("plain error should not be retried")
	}
}

// The Kimi-for-Coding shape: the anthropic gateway 404s the models route, the
// same provider's OpenAI endpoint serves it. The fallback must carry Bearer
// auth to the /v1/models of the gateway path stripped ("/anthropic" gone).
func TestListModelsAnthropicFallbackToOpenAI(t *testing.T) {
	var openAIAuth string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/anthropic/v1/models":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"code":5,"error":"url.not_found"}`))
		case "/v1/models":
			openAIAuth = r.Header.Get("Authorization")
			_, _ = w.Write([]byte(`{"data":[{"id":"kimi-k2-turbo-preview"},{"id":"kimi-k2-0905-preview"}]}`))
		default:
			w.WriteHeader(http.StatusTeapot)
		}
	}))
	defer server.Close()

	ids, err := ListModels(context.Background(), server.URL+"/anthropic", "secret", ProtocolAnthropic)
	if err != nil {
		t.Fatalf("ListModels: %v", err)
	}
	if len(ids) != 2 || ids[0] != "kimi-k2-0905-preview" {
		t.Fatalf("ids = %v", ids)
	}
	if openAIAuth != "Bearer secret" {
		t.Fatalf("fallback auth = %q", openAIAuth)
	}
}

// The api.kimi.ai/coding shape: the models route EXISTS and is the same path
// for both protocols, but only Bearer is accepted — x-api-key gets 401 with a
// valid key. The Bearer retry must hit the same path and succeed.
func TestListModelsAnthropicAuthStyleFallback(t *testing.T) {
	var bearer, xKey string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/coding/v1/models" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") != "" {
			bearer = r.Header.Get("Authorization")
			_, _ = w.Write([]byte(`{"data":[{"id":"k3.1-pro"},{"id":"kimi-for-coding"}]}`))
			return
		}
		xKey = r.Header.Get("x-api-key")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"message":"Invalid Authentication","type":"invalid_authentication_error"}}`))
	}))
	defer server.Close()

	ids, err := ListModels(context.Background(), server.URL+"/coding/", "sk-valid", ProtocolAnthropic)
	if err != nil {
		t.Fatalf("ListModels: %v", err)
	}
	if xKey != "sk-valid" {
		t.Fatalf("first attempt did not use x-api-key: %q", xKey)
	}
	if bearer != "Bearer sk-valid" {
		t.Fatalf("fallback auth = %q", bearer)
	}
	if len(ids) != 2 || ids[0] != "k3.1-pro" {
		t.Fatalf("ids = %v", ids)
	}
}
