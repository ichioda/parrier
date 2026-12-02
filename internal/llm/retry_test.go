package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/anthropics/anthropic-sdk-go"
	"github.com/cloudwego/eino-ext/components/model/openai"
	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/schema"
)

// flakyModel fails its first failures calls with err, then answers with reply.
type flakyModel struct {
	failures int
	err      error
	reply    *schema.Message
	calls    int
	streams  int
}

func (f *flakyModel) Generate(context.Context, []*schema.Message, ...model.Option) (*schema.Message, error) {
	f.calls++
	if f.calls <= f.failures {
		return nil, f.err
	}
	return f.reply, nil
}

func (f *flakyModel) Stream(context.Context, []*schema.Message, ...model.Option) (*schema.StreamReader[*schema.Message], error) {
	f.streams++
	if f.streams <= f.failures {
		return nil, f.err
	}
	return schema.StreamReaderFromArray([]*schema.Message{f.reply}), nil
}

// noSleep records the backoff schedule instead of waiting it out.
func noSleep(waits *[]time.Duration) func(context.Context, time.Duration) error {
	return func(_ context.Context, d time.Duration) error {
		*waits = append(*waits, d)
		return nil
	}
}

func transientNetError() error {
	return &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}
}

func TestRetryableModelError(t *testing.T) {
	wrapped := func(err error) error { return fmt.Errorf("failed to create chat completion: %w", err) }
	canceled, cancel := context.WithCancel(context.Background())
	cancel()

	cases := []struct {
		name string
		ctx  context.Context
		err  error
		want bool
	}{
		{"connection reset", context.Background(), wrapped(transientNetError()), true},
		{"connection refused", context.Background(), wrapped(&net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}), true},
		{"tcp timeout", context.Background(), wrapped(&net.OpError{Op: "read", Net: "tcp", Err: &timeoutError{}}), true},
		{"dns blip", context.Background(), wrapped(&net.DNSError{Err: "server misbehaving", Name: "api.deepseek.com", IsTemporary: true}), true},
		{"bare eof", context.Background(), io.EOF, true},
		{"unexpected eof", context.Background(), wrapped(io.ErrUnexpectedEOF), true},
		{"closed connection", context.Background(), wrapped(net.ErrClosed), true},
		{"http 429", context.Background(), wrapped(&openai.APIError{HTTPStatusCode: http.StatusTooManyRequests, Message: "rate limited"}), true},
		{"http 500", context.Background(), wrapped(&openai.APIError{HTTPStatusCode: http.StatusInternalServerError}), true},
		{"http 503", context.Background(), wrapped(&openai.APIError{HTTPStatusCode: http.StatusServiceUnavailable}), true},
		{"http 408", context.Background(), wrapped(&openai.APIError{HTTPStatusCode: http.StatusRequestTimeout}), true},
		{"http 400", context.Background(), wrapped(&openai.APIError{HTTPStatusCode: http.StatusBadRequest}), false},
		{"http 401", context.Background(), wrapped(&openai.APIError{HTTPStatusCode: http.StatusUnauthorized}), false},
		{"http 403", context.Background(), wrapped(&openai.APIError{HTTPStatusCode: http.StatusForbidden}), false},
		{"http 404", context.Background(), wrapped(&openai.APIError{HTTPStatusCode: http.StatusNotFound}), false},
		{"context canceled", context.Background(), wrapped(context.Canceled), false},
		{"parent canceled", canceled, wrapped(transientNetError()), false},
		{"plain message", context.Background(), errors.New("received empty choices from OpenAI API response"), false},
		{"nil", context.Background(), nil, false},
	}
	for _, tc := range cases {
		if got := retryableModelError(tc.ctx, tc.err); got != tc.want {
			t.Errorf("%s: retryable=%v want %v (%v)", tc.name, got, tc.want, tc.err)
		}
	}
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

func TestRetryModelRetriesTransientThenSucceeds(t *testing.T) {
	var waits []time.Duration
	var logged strings.Builder
	next := &flakyModel{failures: 2, err: transientNetError(), reply: schema.AssistantMessage("ok", nil)}
	rm := &retryModel{next: next, log: &logged, sleep: noSleep(&waits)}

	out, err := rm.Generate(context.Background(), []*schema.Message{schema.UserMessage("hi")})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if out.Content != "ok" {
		t.Fatalf("content=%q", out.Content)
	}
	if next.calls != 3 {
		t.Fatalf("calls=%d want 3", next.calls)
	}
	if len(waits) != 2 || waits[0] < time.Second || waits[0] > time.Second+retryJitterMax {
		t.Fatalf("waits=%v", waits)
	}
	if waits[1] < 2*time.Second || waits[1] > 2*time.Second+retryJitterMax {
		t.Fatalf("waits=%v", waits)
	}
	if strings.Count(logged.String(), "parrier: model call failed") != 2 {
		t.Fatalf("log=%q", logged.String())
	}
}

func TestRetryModelStreamRetriesOpen(t *testing.T) {
	var waits []time.Duration
	next := &flakyModel{failures: 1, err: &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}, reply: schema.AssistantMessage("ok", nil)}
	rm := &retryModel{next: next, sleep: noSleep(&waits)}

	stream, err := rm.Stream(context.Background(), []*schema.Message{schema.UserMessage("hi")})
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	defer stream.Close()
	msg, err := stream.Recv()
	if err != nil {
		t.Fatalf("Recv: %v", err)
	}
	if msg.Content != "ok" || next.streams != 2 || len(waits) != 1 {
		t.Fatalf("content=%q streams=%d waits=%v", msg.Content, next.streams, waits)
	}
}

func TestRetryModelDoesNotRetryPermanent(t *testing.T) {
	var waits []time.Duration
	next := &flakyModel{failures: 3, err: &openai.APIError{HTTPStatusCode: http.StatusUnauthorized, Message: "bad key"}, reply: schema.AssistantMessage("ok", nil)}
	rm := &retryModel{next: next, sleep: noSleep(&waits)}

	if _, err := rm.Generate(context.Background(), []*schema.Message{schema.UserMessage("hi")}); err == nil {
		t.Fatal("want error")
	}
	if next.calls != 1 || len(waits) != 0 {
		t.Fatalf("calls=%d waits=%v", next.calls, waits)
	}
}

func TestRetryModelGivesUp(t *testing.T) {
	var waits []time.Duration
	next := &flakyModel{failures: maxModelAttempts + 3, err: transientNetError()}
	rm := &retryModel{next: next, sleep: noSleep(&waits)}

	_, err := rm.Generate(context.Background(), []*schema.Message{schema.UserMessage("hi")})
	if !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("err=%v", err)
	}
	if next.calls != maxModelAttempts || len(waits) != maxModelAttempts-1 {
		t.Fatalf("calls=%d waits=%v", next.calls, waits)
	}
	if last := waits[len(waits)-1]; last < 8*time.Second {
		t.Fatalf("last wait=%v want >=8s", last)
	}
}

func TestRetryModelStopsWhenRunCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	next := &cancelAfterFailure{cancel: cancel}
	rm := &retryModel{next: next, sleep: sleepCtx}

	start := time.Now()
	_, err := rm.Generate(ctx, []*schema.Message{schema.UserMessage("hi")})
	if err == nil {
		t.Fatal("want error")
	}
	if next.calls != 1 {
		t.Fatalf("calls=%d want 1", next.calls)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("waited %s after cancellation", elapsed)
	}
}

// cancelAfterFailure cancels the run as soon as the model call fails, the way a
// seize or interrupt does.
type cancelAfterFailure struct {
	cancel context.CancelFunc
	calls  int
}

func (c *cancelAfterFailure) Generate(context.Context, []*schema.Message, ...model.Option) (*schema.Message, error) {
	c.calls++
	c.cancel()
	return nil, transientNetError()
}

func (c *cancelAfterFailure) Stream(context.Context, []*schema.Message, ...model.Option) (*schema.StreamReader[*schema.Message], error) {
	c.calls++
	c.cancel()
	return nil, transientNetError()
}

// A pause/seize cancels only the in-flight request, so the abort surfaces from
// the provider as context.Canceled while the run context is still alive. It must
// never be retried: the gate above re-issues the request when the run resumes.
func TestRetryModelDoesNotRetryCancelledCall(t *testing.T) {
	next := &selfCancellingModel{}
	rm := &retryModel{next: next, sleep: sleepCtx}

	_, err := rm.Generate(context.Background(), []*schema.Message{schema.UserMessage("hi")})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v want context.Canceled", err)
	}
	if next.calls != 1 {
		t.Fatalf("calls=%d want 1 (the aborted request must not be retried)", next.calls)
	}
}

// selfCancellingModel aborts its own request the way a cancelled HTTP call does:
// the error is context.Canceled and the caller's context was never cancelled.
type selfCancellingModel struct {
	calls int
}

func (m *selfCancellingModel) Generate(context.Context, []*schema.Message, ...model.Option) (*schema.Message, error) {
	m.calls++
	return nil, fmt.Errorf("failed to create chat completion: %w", context.Canceled)
}

func (m *selfCancellingModel) Stream(context.Context, []*schema.Message, ...model.Option) (*schema.StreamReader[*schema.Message], error) {
	m.calls++
	return nil, fmt.Errorf("failed to create chat completion: %w", context.Canceled)
}

// rateLimited is the provider's own 429 body shape: a type, a plan code and a
// message that says nothing about what the caller did wrong.
func rateLimited() *openai.APIError {
	return &openai.APIError{
		HTTPStatusCode: http.StatusTooManyRequests,
		Type:           "rate_limit",
		Code:           "1113",
		Message:        "concurrency/rate limited",
	}
}

// TestRateLimitBackoffLadder pins the 429 schedule: 5s, 15s, 30s, 60s, four
// retries, no jitter. The generic 1-2-4-8 ladder would re-enter the exhausted
// window immediately.
func TestRateLimitBackoffLadder(t *testing.T) {
	var waits []time.Duration
	next := &flakyModel{failures: 99, err: rateLimited()}
	rm := &retryModel{next: next, sleep: noSleep(&waits)}

	if _, err := rm.Generate(context.Background(), []*schema.Message{schema.UserMessage("hi")}); err == nil {
		t.Fatal("want error")
	}
	want := []time.Duration{5 * time.Second, 15 * time.Second, 30 * time.Second, 60 * time.Second}
	if len(waits) != len(want) {
		t.Fatalf("waits=%v want %v", waits, want)
	}
	for i := range want {
		if waits[i] != want[i] {
			t.Fatalf("waits=%v want %v", waits, want)
		}
	}
	if next.calls != maxModelAttempts {
		t.Fatalf("calls=%d want %d", next.calls, maxModelAttempts)
	}
}

// TestRateLimitRetryAfterHonored: a provider hint replaces the ladder.
func TestRateLimitRetryAfterHonored(t *testing.T) {
	lim := newProviderLimiter(1, 0, io.Discard)
	lim.noteResponse("p", 7*time.Second, "")
	var waits []time.Duration
	rm := &retryModel{next: &flakyModel{failures: 99, err: rateLimited()}, limiter: lim, provider: "p", sleep: noSleep(&waits)}

	if _, err := rm.Generate(context.Background(), []*schema.Message{schema.UserMessage("hi")}); err == nil {
		t.Fatal("want error")
	}
	if len(waits) == 0 {
		t.Fatal("no backoff recorded")
	}
	if waits[0] < 6*time.Second || waits[0] > 7*time.Second {
		t.Fatalf("first wait=%s want ~7s (Retry-After)", waits[0])
	}
}

// TestRateLimitRetryAfterCapped: an hour-long hint must not stall the scan.
func TestRateLimitRetryAfterCapped(t *testing.T) {
	lim := newProviderLimiter(1, 0, io.Discard)
	lim.noteResponse("p", time.Hour, "")
	var waits []time.Duration
	rm := &retryModel{next: &flakyModel{failures: 99, err: rateLimited()}, limiter: lim, provider: "p", sleep: noSleep(&waits)}

	if _, err := rm.Generate(context.Background(), []*schema.Message{schema.UserMessage("hi")}); err == nil {
		t.Fatal("want error")
	}
	if len(waits) == 0 || waits[0] != maxRetryAfter {
		t.Fatalf("waits=%v want first = %s", waits, maxRetryAfter)
	}
}

// TestRateLimitRetriesReducedUnderThrottle: with one slot, a surviving 429 is a
// plan-level refusal, so only two retries.
func TestRateLimitRetriesReducedUnderThrottle(t *testing.T) {
	lim := newProviderLimiter(1, 0, io.Discard)
	var waits []time.Duration
	next := &flakyModel{failures: 99, err: rateLimited()}
	rm := &retryModel{next: next, limiter: lim, provider: "p", sleep: noSleep(&waits)}

	if _, err := rm.Generate(context.Background(), []*schema.Message{schema.UserMessage("hi")}); err == nil {
		t.Fatal("want error")
	}
	if next.calls != maxSerializedRateLimitAttempts {
		t.Fatalf("calls=%d want %d", next.calls, maxSerializedRateLimitAttempts)
	}
	if len(waits) != maxSerializedRateLimitAttempts-1 {
		t.Fatalf("waits=%v", waits)
	}
}

// TestNonRateLimitKeepsGenericLadder: the 429 policy must not leak into 5xx.
func TestNonRateLimitKeepsGenericLadder(t *testing.T) {
	lim := newProviderLimiter(1, 0, io.Discard)
	var waits []time.Duration
	next := &flakyModel{failures: 99, err: &openai.APIError{HTTPStatusCode: http.StatusServiceUnavailable, Message: "overloaded"}}
	rm := &retryModel{next: next, limiter: lim, provider: "p", sleep: noSleep(&waits)}

	if _, err := rm.Generate(context.Background(), []*schema.Message{schema.UserMessage("hi")}); err == nil {
		t.Fatal("want error")
	}
	if next.calls != maxModelAttempts || len(waits) != maxModelAttempts-1 {
		t.Fatalf("calls=%d waits=%v", next.calls, waits)
	}
	if waits[0] < time.Second || waits[0] > time.Second+retryJitterMax {
		t.Fatalf("waits=%v want the 1s base ladder", waits)
	}
}

// TestRateLimitErrorSurfacesOpenAIBody: the wrapped error names the provider's
// code and the request id captured off the wire, not just "429".
func TestRateLimitErrorSurfacesOpenAIBody(t *testing.T) {
	lim := newProviderLimiter(1, 0, io.Discard)
	lim.noteResponse("https://open.bigmodel.cn/api/paas/v4", 0, "req_2026110102133")
	rm := &retryModel{
		next:     &flakyModel{failures: 99, err: rateLimited()},
		limiter:  lim,
		provider: "https://open.bigmodel.cn/api/paas/v4",
		sleep:    noSleep(new([]time.Duration)),
	}

	_, err := rm.Generate(context.Background(), []*schema.Message{schema.UserMessage("hi")})
	if err == nil {
		t.Fatal("want error")
	}
	for _, want := range []string{"rate_limit 1113", "concurrency/rate limited", "[req req_2026110102133]"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q missing %q", err.Error(), want)
		}
	}
	var apiErr *openai.APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("wrapped error lost the provider type: %v", err)
	}
}

// anthropicRateLimited builds the SDK error the Claude path returns for a 429,
// with the body the provider actually sent.
func anthropicRateLimited(t *testing.T, requestID string) *anthropic.Error {
	t.Helper()
	apiErr := &anthropic.Error{}
	body := `{"type":"error","error":{"type":"rate_limit_error","code":"1113","message":"concurrency limited"}}`
	if err := json.Unmarshal([]byte(body), apiErr); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	req, err := http.NewRequest(http.MethodPost, "https://open.bigmodel.cn/api/anthropic/v1/messages", nil)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	apiErr.StatusCode = http.StatusTooManyRequests
	apiErr.Request = req
	apiErr.Response = &http.Response{StatusCode: http.StatusTooManyRequests}
	apiErr.RequestID = requestID
	return apiErr
}

func TestRateLimitErrorSurfacesAnthropicBody(t *testing.T) {
	apiErr := anthropicRateLimited(t, "req_2026110102133_abc")
	rm := &retryModel{
		next:  &flakyModel{failures: 99, err: fmt.Errorf("failed to create message: %w", apiErr)},
		sleep: noSleep(new([]time.Duration)),
	}

	_, err := rm.Generate(context.Background(), []*schema.Message{schema.UserMessage("hi")})
	if err == nil {
		t.Fatal("want error")
	}
	for _, want := range []string{"rate_limit_error 1113", "concurrency limited", "[req req_2026110102133_abc]"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q missing %q", err.Error(), want)
		}
	}
	var got *anthropic.Error
	if !errors.As(err, &got) {
		t.Fatalf("wrapped error lost the provider type: %v", err)
	}
}

// TestNonRateLimitErrorSurfacesVerbatim: the extra detail is 429-only, so a bad
// key is not decorated with a rate-limit summary.
func TestNonRateLimitErrorSurfacesVerbatim(t *testing.T) {
	base := &openai.APIError{HTTPStatusCode: http.StatusUnauthorized, Message: "bad key"}
	rm := &retryModel{next: &flakyModel{failures: 1, err: base}, sleep: noSleep(new([]time.Duration))}

	_, err := rm.Generate(context.Background(), []*schema.Message{schema.UserMessage("hi")})
	if err == nil {
		t.Fatal("want error")
	}
	if !strings.Contains(err.Error(), "bad key") || strings.Contains(err.Error(), "[req") {
		t.Fatalf("error=%q", err.Error())
	}
}

// TestRetryModelStreamHoldsSlotUntilDrained is the throttle regression: with one
// slot per provider, a second stream cannot open while the first is still being
// consumed, and it opens as soon as the first is drained.
func TestRetryModelStreamHoldsSlotUntilDrained(t *testing.T) {
	ctx := context.Background()
	in := []*schema.Message{schema.UserMessage("hi")}
	rm := &retryModel{
		next:     &flakyModel{reply: schema.AssistantMessage("ok", nil)},
		limiter:  newProviderLimiter(1, 0, io.Discard),
		provider: "https://provider.example/v1",
		sleep:    sleepCtx,
	}

	first, err := rm.Stream(ctx, in)
	if err != nil {
		t.Fatalf("first Stream: %v", err)
	}
	opened := make(chan *schema.StreamReader[*schema.Message], 1)
	go func() {
		s, err := rm.Stream(ctx, in)
		if err != nil {
			t.Errorf("second Stream: %v", err)
		}
		opened <- s
	}()
	select {
	case <-opened:
		t.Fatal("second stream opened while the first was still undrained")
	case <-time.After(50 * time.Millisecond):
	}
	for {
		if _, err := first.Recv(); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatalf("Recv: %v", err)
		}
	}
	select {
	case s := <-opened:
		s.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("second stream never opened after the first was drained")
	}
}

// TestRetryModelStreamCloseReleasesSlot: a consumer that stops early and closes
// its reader gives the slot back, so the next request is not blocked forever.
func TestRetryModelStreamCloseReleasesSlot(t *testing.T) {
	ctx := context.Background()
	in := []*schema.Message{schema.UserMessage("hi")}
	rm := &retryModel{
		next:     &flakyModel{reply: schema.AssistantMessage("ok", nil)},
		limiter:  newProviderLimiter(1, 0, io.Discard),
		provider: "https://provider.example/v1",
		sleep:    sleepCtx,
	}
	first, err := rm.Stream(ctx, in)
	if err != nil {
		t.Fatalf("first Stream: %v", err)
	}
	first.Close()

	done := make(chan error, 1)
	go func() {
		s, err := rm.Stream(ctx, in)
		if err == nil {
			s.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("second Stream: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("slot still held after the first stream was closed")
	}
}
