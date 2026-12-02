package llm

import (
	"net/http"
	"net/url"
	"strings"
)

// OpenCode's Go/Zen plans (https://opencode.ai/docs/go/#where-can-i-use-it)
// route each conversation by a stable opaque session id sent in the
// x-opencode-session header; a request without it is refused with
// 400 MissingSessionID ("cannot be routed efficiently") and a request that
// changes the id every call loses routing and prompt-cache affinity. The same
// page asks third-party clients to identify themselves with their own
// user agent instead of a generic SDK name.
//
// The header is scoped to the opencode.ai host only: it is meaningless, and
// must not leak, on any other provider.
const (
	openCodeHost          = "opencode.ai"
	openCodeSessionHeader = "x-opencode-session"
	// OpenCodeUserAgent prefixes the client identification the plan asks for.
	// The version is appended by the caller; pi-ai-style "generic" names are
	// exactly what the docs tell clients to avoid.
	OpenCodeUserAgent = "parrier"
)

// isOpenCodeBase reports whether a resolved base URL belongs to OpenCode's
// Zen/Go inference host (/zen/go, /zen, /inference/go all share it).
func isOpenCodeBase(baseURL string) bool {
	u, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Hostname(), openCodeHost)
}

// openCodeSession returns the session id to send for this request: the
// caller's explicit id when set, otherwise fallback. A session id is required
// by the API, so an empty result falls back to the run name at the call site.
func openCodeSession(explicit, fallback string) string {
	if id := strings.TrimSpace(explicit); id != "" {
		return id
	}
	return strings.TrimSpace(fallback)
}

// openCodeHeaders is the header set applied to every OpenCode request: the
// routing session id plus the honest client user agent. It returns nil for
// every other provider so headerTransport stays untouched.
func openCodeHeaders(baseURL, sessionID, userAgent string) map[string]string {
	if !isOpenCodeBase(baseURL) {
		return nil
	}
	headers := map[string]string{}
	if id := strings.TrimSpace(sessionID); id != "" {
		headers[openCodeSessionHeader] = id
	}
	if ua := strings.TrimSpace(userAgent); ua != "" {
		headers["User-Agent"] = ua
	}
	if len(headers) == 0 {
		return nil
	}
	return headers
}

// providerTransport layers the provider-specific headers under the operator's
// explicit ones. Only the base URL decides whether the OpenCode headers exist,
// so a test (or a gateway that mirrors the host) exercises the same path as
// production. The operator layer wraps OUTSIDE the injected one, so setting
// the same header in PARRIER_LLM_HEADERS replaces the injected value instead of
// being overwritten by it.
func providerTransport(base http.RoundTripper, baseURL, sessionID, userAgent string, extra map[string]string) http.RoundTripper {
	out := base
	if len(extra) > 0 {
		out = headerTransport{base: out, headers: extra}
	}
	if h := openCodeHeaders(baseURL, sessionID, userAgent); len(h) > 0 {
		out = headerTransport{base: out, headers: h}
	}
	return out
}
