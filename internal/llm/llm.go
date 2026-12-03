// Package llm resolves a DeepSeek-compatible OpenAI model configuration into
// an Eino ChatModel. Provider specifics stop here; the rest of the engine sees
// the Eino model interface.
package llm

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/anthropics/anthropic-sdk-go"
	"github.com/cloudwego/eino-ext/components/model/claude"
	"github.com/cloudwego/eino-ext/components/model/openai"
	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/schema"
)

// ErrNoModel means no model id was configured. The CLI turns this into an
// honest no-model terminal state instead of pretending to scan.
var ErrNoModel = errors.New("no model configured")

// Protocol is the wire shape a provider speaks.
type Protocol string

const (
	// ProtocolOpenAI is the OpenAI chat-completions shape, which most
	// providers (and every gateway) expose.
	ProtocolOpenAI Protocol = "openai"
	// ProtocolAnthropic is the Anthropic messages shape: api.anthropic.com
	// and the Claude-compatible endpoints Kimi and GLM expose.
	ProtocolAnthropic Protocol = "anthropic"
)

// Config is the resolved provider connection from internal/config.
type Config struct {
	Model        string
	APIKey       string
	APIKeySet    bool
	APIBase      string
	Protocol     string
	Timeout      time.Duration
	ExtraHeaders map[string]string
	// SessionID is the stable per-conversation id sent as x-opencode-session
	// on OpenCode Zen/Go requests. Empty falls back to the run name at the
	// call site; it is ignored for every other provider.
	SessionID string
	// UserAgent identifies this client on OpenCode requests (the plan asks
	// for a first-party name, not a generic SDK one). Empty means the
	// transport default.
	UserAgent string
	// ReasoningEffort is "" (auto), none, low, medium, high or max; see
	// thinkingBudget and openAIEffort for what each protocol receives.
	ReasoningEffort string
}

// Resolved is the effective provider connection after alias/prefix handling.
type Resolved struct {
	Provider string
	Model    string
	BaseURL  string
	Protocol Protocol
	APIKey   string
	Timeout  time.Duration
}

var providerBaseURLs = map[string]string{
	"openai":     "https://api.openai.com/v1",
	"deepseek":   "https://api.deepseek.com/v1",
	"openrouter": "https://openrouter.ai/api/v1",
	"groq":       "https://api.groq.com/openai/v1",
	"together":   "https://api.together.xyz/v1",
	"fireworks":  "https://api.fireworks.ai/inference/v1",
	"ollama":     "http://localhost:11434/v1",
	// Moonshot (Kimi) is OpenAI-compatible on the plain host; the Anthropic
	// endpoint lives under /anthropic and only appears via an explicit base.
	"moonshot": "https://api.moonshot.ai/v1",
	"kimi":     "https://api.moonshot.ai/v1",
	// Zhipu's GLM is OpenAI-compatible on the paas/v4 path; its Anthropic
	// endpoint is /api/anthropic and likewise needs an explicit base.
	"zhipu": "https://open.bigmodel.cn/api/paas/v4",
	"glm":   "https://open.bigmodel.cn/api/paas/v4",
}

// anthropicEndpoints are the hosts that speak the Anthropic protocol, with the
// path prefix their Anthropic endpoint answers on. Host alone is not enough:
// api.moonshot.ai and open.bigmodel.cn serve an OpenAI protocol on the root and
// an Anthropic protocol under a sub-path.
var anthropicEndpoints = []struct{ host, pathPrefix string }{
	{host: "api.anthropic.com", pathPrefix: ""},
	{host: "api.moonshot.ai", pathPrefix: "/anthropic"},
	{host: "open.bigmodel.cn", pathPrefix: "/api/anthropic"},
	{host: "api.kimi.ai", pathPrefix: "/coding"},
	// CommandCode serves Anthropic Messages under /provider/v1/messages.
	{host: "api.commandcode.ai", pathPrefix: "/provider"},
	// OpenCode serves Claude via Messages under /zen[/go]/v1/messages.
	{host: "opencode.ai", pathPrefix: "/zen"},
}

// defaultAnthropicMaxTokens is the output cap sent with every Anthropic
// request. The adapter forwards it verbatim and Anthropic rejects max_tokens
// below 1, so it cannot be left at zero.
//
// ponytail: one fixed cap, no knob — add PARRIER_MAX_OUTPUT_TOKENS when an
// operator needs a model with a smaller ceiling than this.
const defaultAnthropicMaxTokens = 8192

// anthropicThinkingBudget is the reasoning budget requested from
// Claude-compatible gateways. Anthropic requires 1024 <= budget < max_tokens;
// 4096 leaves half the output cap for the answer itself.
const anthropicThinkingBudget = 4096

// Resolve applies the LiteLLM-style `provider/model` convention for known
// providers. An explicit base URL always wins and keeps the model id as given;
// unknown provider prefixes are treated as part of the model id so gateway
// ids (qwen/..., meta-llama/...) are not mangled.
func Resolve(cfg Config) (Resolved, error) {
	modelID := strings.TrimSpace(cfg.Model)
	if modelID == "" {
		return Resolved{}, ErrNoModel
	}
	out := Resolved{Model: modelID, BaseURL: strings.TrimSpace(cfg.APIBase), APIKey: cfg.APIKey, Timeout: cfg.Timeout}
	if i := strings.IndexByte(modelID, '/'); i > 0 {
		if base, ok := providerBaseURLs[modelID[:i]]; ok {
			out.Provider = modelID[:i]
			out.Model = modelID[i+1:]
			if out.BaseURL == "" {
				out.BaseURL = base
			}
		}
	}
	if out.BaseURL == "" {
		if out.Provider == "" {
			out.Provider = "openai"
		}
		out.BaseURL = providerBaseURLs[out.Provider]
	}
	if out.BaseURL == "" {
		return Resolved{}, fmt.Errorf("no base URL for provider %q; set LLM_API_BASE", out.Provider)
	}
	out.Protocol = protocolFor(cfg.Protocol, out.BaseURL)
	if out.Protocol == ProtocolAnthropic {
		out.BaseURL = anthropicBase(out.BaseURL)
	}
	if out.Timeout <= 0 {
		out.Timeout = 300 * time.Second
	}
	if strings.TrimSpace(out.APIKey) == "" && !keyOptional(out.BaseURL) {
		return Resolved{}, fmt.Errorf("model %q needs an API key: set LLM_API_KEY (or OPENAI_API_KEY)", cfg.Model)
	}
	return out, nil
}

// protocolFor picks the wire protocol: an explicit PARRIER_PROTOCOL wins, an
// empty value auto-detects the known Anthropic endpoints from the resolved base
// URL, and everything else stays OpenAI-compatible.
func protocolFor(raw, baseURL string) Protocol {
	switch Protocol(strings.ToLower(strings.TrimSpace(raw))) {
	case ProtocolAnthropic:
		return ProtocolAnthropic
	case ProtocolOpenAI:
		return ProtocolOpenAI
	}
	u, err := url.Parse(baseURL)
	if err != nil {
		return ProtocolOpenAI
	}
	host, path := strings.ToLower(u.Hostname()), strings.TrimSuffix(u.Path, "/")
	for _, ep := range anthropicEndpoints {
		if host == ep.host && strings.HasPrefix(path, ep.pathPrefix) {
			return ProtocolAnthropic
		}
	}
	return ProtocolOpenAI
}

// anthropicBase strips a trailing /v1 from an Anthropic base URL. The eino
// claude adapter hands the base to anthropic-sdk-go's option.WithBaseURL, and
// the SDK appends "v1/messages" itself — so a base that already carries /v1
// (an OpenAI-protocol base, or a Claude Code style ANTHROPIC_BASE_URL) would
// request /v1/v1/messages. Verified against anthropic-sdk-go v1.56.0, whose
// default base is "https://api.anthropic.com/" with path "v1/messages".
func anthropicBase(base string) string {
	return strings.TrimSuffix(strings.TrimRight(strings.TrimSpace(base), "/"), "/v1")
}

// keyOptional admits keyless local providers such as Ollama on loopback or a
// private lab host.
func keyOptional(baseURL string) bool {
	u, err := url.Parse(baseURL)
	if err != nil {
		return false
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	if ip != nil {
		return ip.IsLoopback() || ip.IsPrivate()
	}
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// NewChatModel resolves cfg and constructs the Eino chat model for the resolved
// protocol, wrapped so transient provider failures are retried instead of
// ending the run. Both protocol paths go through newRetryModel. Construction
// performs no network I/O.
func NewChatModel(ctx context.Context, cfg Config) (model.BaseModel[*schema.Message], Resolved, error) {
	resolved, err := Resolve(cfg)
	if err != nil {
		return nil, Resolved{}, err
	}
	// One process-wide throttle, keyed by the resolved base URL, so the lead
	// loop and every concurrent worker queue behind the same provider slots.
	throttle := providerThrottle()
	httpClient := &http.Client{
		Timeout:   resolved.Timeout,
		Transport: throttle.transport(http.DefaultTransport, resolved.BaseURL),
	}
	// OpenCode Zen/Go routes by x-opencode-session and refuses requests without
	// it; the headers are host-scoped so no other provider sees them. Operator
	// headers are applied last so an explicit value always wins.
	httpClient.Transport = providerTransport(httpClient.Transport, resolved.BaseURL,
		openCodeSession(cfg.SessionID, resolved.Model), cfg.UserAgent, cfg.ExtraHeaders)
	var cm model.BaseModel[*schema.Message]
	if resolved.Protocol == ProtocolAnthropic {
		cm, err = newAnthropicModel(ctx, resolved, httpClient, cfg.ReasoningEffort)
	} else {
		cm, err = openaiModelForTest(resolved, httpClient, cfg.ReasoningEffort)
	}
	if err != nil {
		return nil, Resolved{}, fmt.Errorf("construct chat model: %w", err)
	}
	return newRetryModel(cm, resolved.BaseURL, throttle), resolved, nil
}

// openaiModelForTest builds the OpenAI-compatible adapter for one resolved
// connection and HTTP client. It is split out of NewChatModel so the transport
// layer (headers, throttle) can be composed and exercised independently of the
// resolver and the retry wrapper.
func openaiModelForTest(r Resolved, client *http.Client, effort ...string) (*openai.ChatModel, error) {
	var reasoning string
	if len(effort) > 0 {
		reasoning = effort[0]
	}
	config := &openai.ChatModelConfig{
		APIKey:     r.APIKey,
		BaseURL:    r.BaseURL,
		Model:      r.Model,
		Timeout:    r.Timeout,
		HTTPClient: client,
	}
	if fields := dashscopeThinkingFields(r.BaseURL); fields != nil {
		if reasoning == "none" {
			fields = map[string]any{"enable_thinking": false}
		}
		config.ExtraFields = fields
	} else if e := openAIEffort(reasoning); e != "" {
		config.ReasoningEffort = openai.ReasoningEffortLevel(e)
	}
	return openai.NewChatModel(context.Background(), config)
}

// newAnthropicModel builds the eino-ext Claude adapter for the Anthropic
// protocol: api.anthropic.com plus the Claude-compatible endpoints
// api.moonshot.ai/anthropic and open.bigmodel.cn/api/anthropic.
//
// BaseURL is the host root WITHOUT /v1: the adapter passes it to
// anthropic-sdk-go's option.WithBaseURL and the SDK appends "v1/messages", so
// /v1 here would produce /v1/v1/messages. Resolve's anthropicBase strips it.
//
// MaxTokens is mandatory; RequestTimeout mirrors the OpenAI path's Timeout so
// both protocols give up on a hung provider at the same point.
//
// Note: anthropic-sdk-go retries 408/409/429/5xx twice on its own before the
// error surfaces, so this path is patient inside the adapter and again inside
// newRetryModel. The adapter exposes no knob for that, and the extra patience
// is harmless.
func newAnthropicModel(ctx context.Context, resolved Resolved, httpClient *http.Client, effort string) (model.BaseModel[*schema.Message], error) {
	base := resolved.BaseURL
	cfg := &claude.Config{
		APIKey:         resolved.APIKey,
		BaseURL:        &base,
		Model:          resolved.Model,
		MaxTokens:      defaultAnthropicMaxTokens,
		HTTPClient:     httpClient,
		RequestTimeout: resolved.Timeout,
		// Anthropic only reads/writes prompt cache at explicit breakpoints.
		// Auto places one on system, the tool list and the latest message:
		// three of the four allowed, with the SDK's default 5-minute TTL.
		// A message marked with CacheBreakpoint replaces the latest-message
		// one. Without this, cache_read_input_tokens is always zero.
		AutoCacheControl: &claude.CacheControl{},
	}
	// Ask for the reasoning trace: without the thinking param the Anthropic
	// protocol returns no thinking blocks, and the TUI's agent_thought items
	// (the model's visible ReasoningContent) stay empty. Enabled on the
	// Claude-compatible gateways only — kimi.ai, bigmodel.cn serve
	// thinking-first models — because api.anthropic.com 400s the param on
	// non-thinking model families.
	//
	// An explicit effort overrides that default everywhere: the operator chose
	// it, so api.anthropic.com gets thinking too, and "none" turns it off on
	// the gateways. max_tokens must exceed the budget, so it grows with it.
	//
	// Claude 4.6+ models are different: budget_tokens 400s there, and thinking
	// text defaults to display "omitted" (empty blocks, so no agent_thought).
	// They get adaptive thinking with a readable summary instead.
	if adaptiveThinkingModel(resolved.Model) {
		if effort != "none" {
			// ponytail: effort beyond none is not sent (the adapter has no
			// output_config.effort); inject it when per-level depth matters.
			adaptive := &anthropic.ThinkingConfigAdaptiveParam{Display: anthropic.ThinkingConfigAdaptiveDisplaySummarized}
			// Thinking blocks are bound to the exact prefix (tools + earlier
			// messages) they were made in. The engine trims history and varies
			// tools, so a replayed block can go stale and 400 the whole request;
			// drop_block lets the server drop just that block instead.
			// ponytail: SDK v1.56 has no BlockBinding field; use it on upgrade.
			adaptive.SetExtraFields(map[string]any{"block_binding": map[string]any{"prefix_mismatch_behavior": "drop_block"}})
			cfg.ThinkingConfig = &anthropic.ThinkingConfigParamUnion{OfAdaptive: adaptive}
			cfg.MaxTokens = 2 * defaultAnthropicMaxTokens // thinking shares max_tokens with the answer
			httpClient.Transport = betaTransport{base: httpClient.Transport, beta: thinkingBindingBeta}
		}
		return claude.NewChatModel(ctx, cfg)
	}
	budget := 0
	switch {
	case effort != "":
		budget = thinkingBudget(effort)
	case !strings.Contains(resolved.BaseURL, "api.anthropic.com"):
		budget = anthropicThinkingBudget
	}
	if budget > 0 {
		tc := anthropic.ThinkingConfigParamOfEnabled(int64(budget))
		cfg.ThinkingConfig = &tc
		cfg.MaxTokens = max(defaultAnthropicMaxTokens, budget+defaultAnthropicMaxTokens)
	}
	return claude.NewChatModel(ctx, cfg)
}

// claudeVersion matches a Claude family id: claude-opus-4-6, claude-sonnet-5,
// claude-fable-5-2. A date suffix (claude-sonnet-4-20250514) is not a minor.
var claudeVersion = regexp.MustCompile(`claude-(?:opus|sonnet|haiku|fable|mythos)-(\d+)(?:-(\d{1,2}))?(?:$|[^0-9])`)

// adaptiveThinkingModel reports whether model is Claude 4.6 or later, which
// takes thinking {type: adaptive} and rejects budget_tokens.
func adaptiveThinkingModel(model string) bool {
	m := claudeVersion.FindStringSubmatch(strings.ToLower(model))
	if m == nil {
		return false
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	return major >= 5 || (major == 4 && minor >= 6)
}

// thinkingBudget is the Anthropic thinking budget for an effort level; 0
// means no thinking. Anthropic's floor is 1024 tokens.
func thinkingBudget(effort string) int {
	switch effort {
	case "low":
		return 1024
	case "medium":
		return anthropicThinkingBudget
	case "high":
		return 16000
	case "max":
		return 32000
	}
	return 0 // none (and anything unknown)
}

// openAIEffort is the reasoning_effort value for an effort level, "" to send
// nothing (auto). Only the three words the adapter documents are sent, so no
// gateway sees a value it may reject: none clamps to low, max to high.
func openAIEffort(effort string) string {
	switch effort {
	case "low", "medium", "high":
		return effort
	case "none":
		return "low"
	case "max":
		return "high"
	}
	return ""
}

// CacheBreakpoint returns a copy of msg marked as the Anthropic message cache
// breakpoint, so the cached prefix can end before per-request blocks. Other
// providers ignore the mark.
func CacheBreakpoint(msg *schema.Message) *schema.Message {
	return claude.SetMessageCacheControl(msg, nil)
}

// dashscopeThinkingFields enables Qwen's hybrid thinking mode only on
// Alibaba endpoints. The OpenAI adapter forwards this non-standard field in
// extra_body and maps the returned reasoning_content to schema.Message.
func dashscopeThinkingFields(baseURL string) map[string]any {
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil
	}
	host := strings.ToLower(u.Hostname())
	if host == "dashscope.aliyuncs.com" || host == "dashscope-intl.aliyuncs.com" ||
		strings.HasSuffix(host, ".dashscope.aliyuncs.com") || strings.HasSuffix(host, ".maas.aliyuncs.com") {
		return map[string]any{"enable_thinking": true}
	}
	return nil
}

// headerTransport adds configured headers to every provider request.
type headerTransport struct {
	base    http.RoundTripper
	headers map[string]string
}

// thinkingBindingBeta enables thinking.block_binding on the Messages API.
const thinkingBindingBeta = "thinking-binding-controls-2026-08-01"

// betaTransport appends one anthropic-beta value, keeping any the SDK or an
// operator header already set (a plain Set would erase them).
type betaTransport struct {
	base http.RoundTripper
	beta string
}

func (t betaTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	if cur := clone.Header.Get("anthropic-beta"); cur != "" {
		clone.Header.Set("anthropic-beta", cur+","+t.beta)
	} else {
		clone.Header.Set("anthropic-beta", t.beta)
	}
	return t.base.RoundTrip(clone)
}

func (t headerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	for k, v := range t.headers {
		clone.Header.Set(k, v)
	}
	return t.base.RoundTrip(clone)
}
