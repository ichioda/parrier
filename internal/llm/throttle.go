package llm

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The agent graph issues model calls from the lead loop and from concurrently
// running workers/reviewer, each with its own model. Without a shared throttle
// one scan can exceed a small per-plan concurrency allowance on its own and the
// provider answers with 429s that every agent then retries. This limiter is
// process-wide and keyed by the resolved provider base URL, so every agent
// built by NewChatModel queues behind the same slots.
//
// Knobs:
//
//	PARRIER_PROVIDER_CONCURRENCY       in-flight model requests per provider
//	                                   (default 1, 0 = unlimited)
//	PARRIER_MIN_REQUEST_INTERVAL_MS    minimum spacing between request starts
//	                                   to the same provider (default 0 = off)
const (
	envProviderConcurrency = "PARRIER_PROVIDER_CONCURRENCY"
	envMinRequestInterval  = "PARRIER_MIN_REQUEST_INTERVAL_MS"
	// throttleWaitLogAfter is how long a request waits before it admits to the
	// log that it is queued behind the throttle instead of a slow provider.
	throttleWaitLogAfter = 5 * time.Second
)

// providerLimiter serializes model requests per provider.
type providerLimiter struct {
	concurrency int
	minInterval time.Duration
	waitLog     time.Duration
	log         io.Writer

	mu     sync.Mutex
	states map[string]*providerState
}

// providerState is one provider's runtime state: its slot pool, the next
// allowed request start for min-interval spacing, and the signals the last
// failed response carried (Retry-After and request id).
type providerState struct {
	// sem is nil when the limiter is unlimited.
	sem chan struct{}

	mu         sync.Mutex
	nextStart  time.Time
	retryAfter time.Time
	requestID  string
}

func newProviderLimiter(concurrency int, minInterval time.Duration, log io.Writer) *providerLimiter {
	return &providerLimiter{
		concurrency: concurrency,
		minInterval: minInterval,
		waitLog:     throttleWaitLogAfter,
		log:         log,
		states:      make(map[string]*providerState),
	}
}

// providerThrottle is the process-wide limiter, configured once from the
// environment so every model in the process shares it.
var providerThrottle = sync.OnceValue(func() *providerLimiter {
	return newProviderLimiter(
		envInt(envProviderConcurrency, 1),
		time.Duration(envInt(envMinRequestInterval, 0))*time.Millisecond,
		os.Stderr,
	)
})

// serialized reports whether the throttle allows a single in-flight request per
// provider, i.e. whether our own agents can no longer collide.
func (l *providerLimiter) serialized() bool {
	return l != nil && l.concurrency == 1
}

// acquire takes one in-flight slot for the provider, waiting (never failing) for
// it. A cancelled run stops waiting and returns the context error.
func (l *providerLimiter) acquire(ctx context.Context, provider string) (func(), error) {
	if l == nil {
		return func() {}, nil
	}
	st := l.stateFor(provider)
	if st.sem != nil {
		if err := l.waitSlot(ctx, provider, st); err != nil {
			return nil, err
		}
	}
	release := func() {
		if st.sem != nil {
			<-st.sem
		}
	}
	if l.minInterval > 0 {
		if err := st.waitSpacing(ctx, l.minInterval); err != nil {
			release()
			return nil, err
		}
	}
	return release, nil
}

// waitSlot blocks until a slot is free. The unblocked fast path is a single
// try-send; only a real wait arms the timer that logs a long queue.
func (l *providerLimiter) waitSlot(ctx context.Context, provider string, st *providerState) error {
	select {
	case st.sem <- struct{}{}:
		return nil
	default:
	}
	timer := time.NewTimer(l.waitLog)
	defer timer.Stop()
	select {
	case st.sem <- struct{}{}:
		return nil
	case <-timer.C:
		if l.log != nil {
			fmt.Fprintf(l.log, "parrier: provider throttle: waiting for slot (%s)\n", provider)
		}
		select {
		case st.sem <- struct{}{}:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	case <-ctx.Done():
		return ctx.Err()
	}
}

// waitSpacing enforces the minimum gap between request starts for one provider.
// The reservation is taken under the lock so concurrent callers queue in order
// instead of all waking on the same deadline.
func (st *providerState) waitSpacing(ctx context.Context, interval time.Duration) error {
	st.mu.Lock()
	start := st.nextStart
	if now := time.Now(); start.Before(now) {
		start = now
	}
	st.nextStart = start.Add(interval)
	st.mu.Unlock()
	if wait := time.Until(start); wait > 0 {
		return sleepCtx(ctx, wait)
	}
	return nil
}

// stateFor returns (creating on first use) the state for one provider.
func (l *providerLimiter) stateFor(provider string) *providerState {
	key := strings.TrimRight(provider, "/")
	l.mu.Lock()
	defer l.mu.Unlock()
	if st, ok := l.states[key]; ok {
		return st
	}
	st := &providerState{}
	if l.concurrency > 0 {
		st.sem = make(chan struct{}, l.concurrency)
	}
	l.states[key] = st
	return st
}

// noteResponse records what a failed provider response told us: how long to wait
// and which request the provider is complaining about.
func (l *providerLimiter) noteResponse(provider string, retryAfter time.Duration, requestID string) {
	if l == nil {
		return
	}
	st := l.stateFor(provider)
	st.mu.Lock()
	defer st.mu.Unlock()
	if retryAfter > 0 {
		st.retryAfter = time.Now().Add(retryAfter)
	}
	if requestID != "" {
		st.requestID = requestID
	}
}

// retryAfter is the remaining Retry-After the provider asked for, or 0.
func (l *providerLimiter) retryAfter(provider string) time.Duration {
	if l == nil {
		return 0
	}
	st := l.stateFor(provider)
	st.mu.Lock()
	defer st.mu.Unlock()
	return time.Until(st.retryAfter)
}

// lastRequestID is the request id from the provider's last failed response; the
// OpenAI-shaped error type does not carry it, so it is captured on the wire.
func (l *providerLimiter) lastRequestID(provider string) string {
	if l == nil {
		return ""
	}
	st := l.stateFor(provider)
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.requestID
}

// transport wraps a RoundTripper so failed responses leave their Retry-After and
// request id with the limiter for the retry wrapper to read.
func (l *providerLimiter) transport(base http.RoundTripper, provider string) http.RoundTripper {
	if l == nil {
		return base
	}
	return throttleTransport{base: base, limiter: l, provider: provider}
}

type throttleTransport struct {
	base     http.RoundTripper
	limiter  *providerLimiter
	provider string
}

func (t throttleTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if resp == nil || resp.StatusCode < http.StatusBadRequest {
		return resp, err
	}
	hint, _ := parseRetryAfter(resp.Header.Get("Retry-After"))
	t.limiter.noteResponse(t.provider, hint, responseRequestID(resp.Header))
	return resp, err
}

// parseRetryAfter accepts both wire forms: delay-seconds and an HTTP date.
func parseRetryAfter(raw string) (time.Duration, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, false
	}
	if secs, err := strconv.ParseFloat(raw, 64); err == nil {
		if secs <= 0 {
			return 0, false
		}
		return time.Duration(secs * float64(time.Second)), true
	}
	if at, err := http.ParseTime(raw); err == nil {
		if d := time.Until(at); d > 0 {
			return d, true
		}
	}
	return 0, false
}

// responseRequestID is the provider's request id header, as sent by OpenAI,
// Zhipu and Anthropic.
func responseRequestID(h http.Header) string {
	for _, key := range []string{"X-Request-Id", "Request-Id"} {
		if v := strings.TrimSpace(h.Get(key)); v != "" {
			return v
		}
	}
	return ""
}

// envInt reads a non-negative integer setting; anything unparseable keeps the
// default so a typo degrades to the safe value instead of disabling the guard.
func envInt(name string, def int) int {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return def
	}
	return n
}
