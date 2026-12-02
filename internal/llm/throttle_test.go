package llm

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/schema"
)

// TestProviderLimiterOneSlotBlocksSecond pins the default shape: the second
// caller waits for the first instead of erroring.
func TestProviderLimiterOneSlotBlocksSecond(t *testing.T) {
	lim := newProviderLimiter(1, 0, io.Discard)
	first, err := lim.acquire(context.Background(), "https://provider.example/v1")
	if err != nil {
		t.Fatalf("first acquire: %v", err)
	}
	got := make(chan struct{})
	go func() {
		release, err := lim.acquire(context.Background(), "https://provider.example/v1")
		if err != nil {
			t.Errorf("second acquire: %v", err)
		}
		release()
		close(got)
	}()
	select {
	case <-got:
		t.Fatal("second call did not wait for the held slot")
	case <-time.After(50 * time.Millisecond):
	}
	first()
	select {
	case <-got:
	case <-time.After(2 * time.Second):
		t.Fatal("second call never got the freed slot")
	}
}

// TestProviderLimiterKeysByProvider proves two providers do not share a slot.
func TestProviderLimiterKeysByProvider(t *testing.T) {
	lim := newProviderLimiter(1, 0, io.Discard)
	release, err := lim.acquire(context.Background(), "https://a.example/v1")
	if err != nil {
		t.Fatalf("acquire a: %v", err)
	}
	defer release()
	if _, err := lim.acquire(context.Background(), "https://b.example/v1"); err != nil {
		t.Fatalf("acquire b: %v", err)
	}
}

// TestProviderLimiterAcquireRespectsContext: a seized/cancelled run must stop
// queueing, not hang until a slot frees.
func TestProviderLimiterAcquireRespectsContext(t *testing.T) {
	lim := newProviderLimiter(1, 0, io.Discard)
	release, err := lim.acquire(context.Background(), "p")
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	defer release()

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := lim.acquire(ctx, "p"); err == nil {
		t.Fatal("want an error from a cancelled wait")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("waited %s past cancellation", elapsed)
	}
}

// TestProviderLimiterZeroDisables: PARRIER_PROVIDER_CONCURRENCY=0 means no
// throttle at all.
func TestProviderLimiterZeroDisables(t *testing.T) {
	lim := newProviderLimiter(0, 0, io.Discard)
	var held []func()
	for i := 0; i < 3; i++ {
		release, err := lim.acquire(context.Background(), "p")
		if err != nil {
			t.Fatalf("acquire %d: %v", i, err)
		}
		held = append(held, release)
	}
	for _, release := range held {
		release()
	}
	if lim.serialized() {
		t.Fatal("concurrency 0 must not report serialized")
	}
}

// TestProviderLimiterMinIntervalSpacing: starts are spaced by the configured gap.
func TestProviderLimiterMinIntervalSpacing(t *testing.T) {
	const interval = 60 * time.Millisecond
	lim := newProviderLimiter(0, interval, io.Discard)
	start := time.Now()
	var releases []func()
	for i := 0; i < 3; i++ {
		release, err := lim.acquire(context.Background(), "p")
		if err != nil {
			t.Fatalf("acquire %d: %v", i, err)
		}
		releases = append(releases, release)
	}
	elapsed := time.Since(start)
	for _, release := range releases {
		release()
	}
	if elapsed < 2*interval {
		t.Fatalf("three starts took %s, want >= %s", elapsed, 2*interval)
	}
}

// TestProviderLimiterLogsLongWait: a request stuck behind the throttle says so
// once it has waited, so a queued run is not mistaken for a slow provider.
func TestProviderLimiterLogsLongWait(t *testing.T) {
	var logged strings.Builder
	lim := newProviderLimiter(1, 0, &logged)
	lim.waitLog = 20 * time.Millisecond
	release, err := lim.acquire(context.Background(), "https://open.bigmodel.cn/api/paas/v4")
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	done := make(chan struct{})
	go func() {
		second, _ := lim.acquire(context.Background(), "https://open.bigmodel.cn/api/paas/v4")
		second()
		close(done)
	}()
	time.Sleep(100 * time.Millisecond)
	release()
	<-done
	if !strings.Contains(logged.String(), "provider throttle: waiting for slot (https://open.bigmodel.cn/api/paas/v4)") {
		t.Fatalf("log=%q", logged.String())
	}
}

// TestThrottleTransportCapturesSignals: the Retry-After and request id headers
// reach the limiter, which the retry wrapper reads back.
func TestThrottleTransportCapturesSignals(t *testing.T) {
	lim := newProviderLimiter(1, 0, io.Discard)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "7")
		w.Header().Set("X-Request-Id", "req_2026110102133")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":{"type":"rate_limit","code":"1113","message":"concurrency limited"}}`))
	}))
	defer server.Close()

	client := &http.Client{Transport: lim.transport(http.DefaultTransport, server.URL)}
	resp, err := client.Get(server.URL)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	resp.Body.Close()

	if hint := lim.retryAfter(server.URL); hint < 6*time.Second || hint > 7*time.Second {
		t.Fatalf("retryAfter=%s want ~7s", hint)
	}
	if id := lim.lastRequestID(server.URL); id != "req_2026110102133" {
		t.Fatalf("requestID=%q", id)
	}
}

func TestParseRetryAfter(t *testing.T) {
	cases := []struct {
		raw  string
		want time.Duration
		ok   bool
	}{
		{"", 0, false},
		{"3", 3 * time.Second, true},
		{"0.5", 500 * time.Millisecond, true},
		{"0", 0, false},
		{"-2", 0, false},
		{"garbage", 0, false},
	}
	for _, tc := range cases {
		got, ok := parseRetryAfter(tc.raw)
		if ok != tc.ok || got != tc.want {
			t.Errorf("parseRetryAfter(%q) = %s,%v want %s,%v", tc.raw, got, ok, tc.want, tc.ok)
		}
	}
	if got, ok := parseRetryAfter(time.Now().Add(5 * time.Second).UTC().Format(http.TimeFormat)); !ok || got < 3*time.Second || got > 5*time.Second {
		t.Errorf("http-date Retry-After = %s,%v", got, ok)
	}
}

func TestEnvInt(t *testing.T) {
	const key = "PARRIER_TEST_ENV_INT"
	t.Setenv(key, "")
	if got := envInt(key, 1); got != 1 {
		t.Fatalf("unset = %d want 1", got)
	}
	t.Setenv(key, "3")
	if got := envInt(key, 1); got != 3 {
		t.Fatalf("set = %d want 3", got)
	}
	t.Setenv(key, "0")
	if got := envInt(key, 1); got != 0 {
		t.Fatalf("zero = %d want 0", got)
	}
	t.Setenv(key, "nonsense")
	if got := envInt(key, 1); got != 1 {
		t.Fatalf("garbage = %d want the default 1", got)
	}
}

// slowModel records how many calls overlap, the way the agent graph's lead and
// workers overlap.
type slowModel struct {
	hold     time.Duration
	inFlight atomic.Int32
	peak     atomic.Int32
}

func (m *slowModel) Generate(context.Context, []*schema.Message, ...model.Option) (*schema.Message, error) {
	n := m.inFlight.Add(1)
	for {
		peak := m.peak.Load()
		if n <= peak || m.peak.CompareAndSwap(peak, n) {
			break
		}
	}
	time.Sleep(m.hold)
	m.inFlight.Add(-1)
	return schema.AssistantMessage("ok", nil), nil
}

func (m *slowModel) Stream(ctx context.Context, in []*schema.Message, opts ...model.Option) (*schema.StreamReader[*schema.Message], error) {
	out, err := m.Generate(ctx, in, opts...)
	if err != nil {
		return nil, err
	}
	return schema.StreamReaderFromArray([]*schema.Message{out}), nil
}

// TestRetryModelThrottlesConcurrentAgents is the wiring proof: concurrent calls
// through one retry wrapper never overlap when the provider is serialized.
func TestRetryModelThrottlesConcurrentAgents(t *testing.T) {
	lim := newProviderLimiter(1, 0, io.Discard)
	next := &slowModel{hold: 20 * time.Millisecond}
	rm := &retryModel{next: next, limiter: lim, provider: "https://provider.example/v1", sleep: sleepCtx}

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := rm.Generate(context.Background(), []*schema.Message{schema.UserMessage("hi")}); err != nil {
				t.Errorf("Generate: %v", err)
			}
		}()
	}
	wg.Wait()
	if peak := next.peak.Load(); peak != 1 {
		t.Fatalf("peak in-flight = %d, want 1", peak)
	}
}

// TestNewChatModelSharesProviderThrottle proves the default path (no hand-built
// wrapper) is serialized per provider: this is what stops one scan from
// exceeding a 2-5 slot plan on its own.
func TestNewChatModelSharesProviderThrottle(t *testing.T) {
	if v := strings.TrimSpace(os.Getenv(envProviderConcurrency)); v != "" && v != "1" {
		t.Skipf("%s=%q overrides the default throttle", envProviderConcurrency, v)
	}
	var inFlight, peak atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := inFlight.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
		inFlight.Add(-1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "chatcmpl-1", "object": "chat.completion", "created": 1, "model": "glm-4.6",
			"choices": []any{map[string]any{"index": 0, "message": map[string]any{"role": "assistant", "content": "ok"}, "finish_reason": "stop"}},
			"usage":   map[string]any{"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
		})
	}))
	defer server.Close()

	m, _, err := NewChatModel(context.Background(), Config{Model: "glm-4.6", APIKey: "k", APIBase: server.URL})
	if err != nil {
		t.Fatalf("NewChatModel: %v", err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := m.Generate(context.Background(), []*schema.Message{schema.UserMessage("hi")}); err != nil {
				t.Errorf("Generate: %v", err)
			}
		}()
	}
	wg.Wait()
	if p := peak.Load(); p != 1 {
		t.Fatalf("peak in-flight requests = %d, want 1 (throttle not wired)", p)
	}
}
