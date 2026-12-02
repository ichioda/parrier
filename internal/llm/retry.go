package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/anthropics/anthropic-sdk-go"
	"github.com/cloudwego/eino-ext/components/model/openai"
	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/schema"
)

// maxModelAttempts bounds one model call: the first try plus four retries.
const maxModelAttempts = 5

// maxSerializedRateLimitAttempts bounds a 429 when the provider throttle is
// serializing traffic. The throttle removes OUR collisions, but a 429 like
// Kimi's "engine is currently overloaded" is transient on THEIR side, not
// plan exhaustion — it earns the same patience as any other transient error
// (5s, 15s, 30s, 60s of ladder) instead of dying after two quick retries.
const maxSerializedRateLimitAttempts = 5

// retryBaseDelay is the first backoff step for everything that is not a 429. It
// doubles per retry, so the wait sequence is 1s, 2s, 4s, 8s — 15s of slack
// before a provider blip becomes a dead run.
const retryBaseDelay = time.Second

// retryJitterMax caps the added jitter so concurrent agents do not retry in
// lockstep after a shared provider hiccup.
const retryJitterMax = 250 * time.Millisecond

// rateLimitLadder is the 429 backoff: 5s, 15s, 30s, 60s (four retries). A
// concurrency-capped plan that answers 429 needs the window to drain; the
// generic 1-2-4-8 ladder just re-enters it. No jitter: the throttle already
// keeps our own requests apart.
var rateLimitLadder = []time.Duration{5 * time.Second, 15 * time.Second, 30 * time.Second, 60 * time.Second}

// maxRetryAfter caps a provider's Retry-After hint; an hour-long hint would
// stall a scan with no progress.
const maxRetryAfter = 60 * time.Second

// maxFailureMessage caps how much of a provider error body rides into the
// agent-visible error string.
const maxFailureMessage = 200

// retryModel retries transient provider failures around a chat model, so one
// dropped connection (wsarecv reset, DNS blip, 429, 5xx) does not end a long
// scan. Every agent goes through it because every agent model is built by
// NewChatModel.
//
// It is also where the process-wide provider throttle sits: each attempt takes
// one slot for its provider, so lead, workers and reviewer queue instead of
// piling requests onto a capped plan. A nil limiter disables the throttle
// (tests and any caller that builds the wrapper by hand).
//
// ponytail: no circuit breaker; add one when a provider stays down across many
// runs. The gate above this wrapper notices a seize, so it can wait up to one
// backoff sequence before the run stops.
type retryModel struct {
	next     model.BaseModel[*schema.Message]
	log      io.Writer
	limiter  *providerLimiter
	provider string
	// sleep waits between attempts; tests replace it to keep runs fast.
	sleep func(context.Context, time.Duration) error
}

func newRetryModel(cm model.BaseModel[*schema.Message], provider string, limiter *providerLimiter) model.BaseModel[*schema.Message] {
	return &retryModel{next: cm, log: os.Stderr, limiter: limiter, provider: provider, sleep: sleepCtx}
}

func (r *retryModel) Generate(ctx context.Context, in []*schema.Message, opts ...model.Option) (*schema.Message, error) {
	return retryCall(ctx, r, func() (*schema.Message, error) {
		return r.next.Generate(ctx, in, opts...)
	})
}

// Stream retries only the call that opens the stream: a connection failure
// surfaces there, and replaying a half-consumed stream would duplicate text the
// agent has already emitted. The provider slot is taken for each open and then
// held until the caller has consumed or closed the returned reader (see
// holdSlot), so with a one-slot throttle a streamed reply still serializes
// against every other request to the same provider.
func (r *retryModel) Stream(ctx context.Context, in []*schema.Message, opts ...model.Option) (*schema.StreamReader[*schema.Message], error) {
	for attempt := 1; ; attempt++ {
		release, err := r.limiter.acquire(ctx, r.provider)
		if err != nil {
			return nil, err
		}
		sr, err := r.next.Stream(ctx, in, opts...)
		if err == nil {
			return holdSlot(sr, release), nil
		}
		release()
		if !r.shouldRetry(ctx, attempt, err) {
			return nil, r.surface(err)
		}
	}
}

// retryCall runs one model attempt under a provider slot, retrying the
// classified-transient failures.
func retryCall[T any](ctx context.Context, r *retryModel, call func() (T, error)) (T, error) {
	var zero T
	for attempt := 1; ; attempt++ {
		release, err := r.limiter.acquire(ctx, r.provider)
		if err != nil {
			return zero, err
		}
		out, err := call()
		release()
		if err == nil {
			return out, nil
		}
		if !r.shouldRetry(ctx, attempt, err) {
			return zero, r.surface(err)
		}
	}
}

// shouldRetry reports whether a failed attempt earns another one. It sleeps the
// backoff first; a cancelled backoff means no further attempt.
func (r *retryModel) shouldRetry(ctx context.Context, attempt int, err error) bool {
	if !retryableModelError(ctx, err) || attempt >= r.attemptBudget(err) {
		return false
	}
	return r.backoff(ctx, attempt, err) == nil
}

// holdSlot returns a reader that yields sr's chunks and gives the provider slot
// back once the stream is over: at EOF, at a provider error (forwarded to the
// consumer), or when the consumer closes its reader.
//
// ponytail: a consumer that closes early is noticed at the provider's next
// chunk, or when the run's context is cancelled, not instantly. Callers here
// always drain the stream or cancel it, so the slot is never held past that.
func holdSlot(sr *schema.StreamReader[*schema.Message], release func()) *schema.StreamReader[*schema.Message] {
	pr, pw := schema.Pipe[*schema.Message](0)
	go func() {
		defer func() {
			sr.Close()
			release()
			pw.Close()
		}()
		for {
			chunk, err := sr.Recv()
			if err != nil {
				if !errors.Is(err, io.EOF) {
					pw.Send(nil, err)
				}
				return
			}
			if closed := pw.Send(chunk, nil); closed {
				return
			}
		}
	}()
	return pr
}

// attemptBudget is how many tries this failure gets. A 429 retries less when the
// throttle is serializing, because the collisions it would paper over are
// already gone.
func (r *retryModel) attemptBudget(cause error) int {
	if isRateLimitError(cause) && r.limiter.serialized() {
		return maxSerializedRateLimitAttempts
	}
	return maxModelAttempts
}

// backoff logs the retry and waits its delay. A cancelled run returns context
// error so the caller stops instead of sleeping through a seize.
func (r *retryModel) backoff(ctx context.Context, attempt int, cause error) error {
	delay := r.delayFor(attempt, cause)
	if r.log != nil {
		fmt.Fprintf(r.log, "parrier: model call failed (%v); retry %d/%d in %s\n", cause, attempt, r.attemptBudget(cause)-1, delay.Round(time.Millisecond))
	}
	return r.sleep(ctx, delay)
}

// delayFor picks the wait before the next attempt: a provider's Retry-After
// wins for 429s, then the rate-limit ladder, then the generic doubling ladder.
func (r *retryModel) delayFor(attempt int, cause error) time.Duration {
	if !isRateLimitError(cause) {
		return retryBaseDelay<<(attempt-1) + rand.N(retryJitterMax)
	}
	if hint := r.limiter.retryAfter(r.provider); hint > 0 {
		return min(hint, maxRetryAfter)
	}
	idx := min(attempt-1, len(rateLimitLadder)-1)
	return rateLimitLadder[idx]
}

// surface makes a final provider 429 self-describing: the agent and run log see
// "rate_limit 1113 [req ...]" instead of a bare status code. The wrapped error
// keeps errors.As/Is working for every caller above.
func (r *retryModel) surface(err error) error {
	if err == nil || !isRateLimitError(err) {
		return err
	}
	failure, ok := describeProviderFailure(err, r.limiter.lastRequestID(r.provider))
	if !ok || failure.empty() {
		return err
	}
	return fmt.Errorf("%w: %s", err, failure)
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// retryableModelError classifies one failed model round trip. Transient means
// the same request could plausibly succeed unchanged: transport/network faults,
// HTTP 429, HTTP 408, and HTTP 5xx. Everything else — a malformed request, a bad
// key, a forbidden model, a cancelled run — is permanent and surfaces at once.
func retryableModelError(ctx context.Context, err error) bool {
	if err == nil {
		return false
	}
	// The run was seized, stopped, or hit its own deadline: retrying would
	// fight the shutdown.
	if ctx.Err() != nil || errors.Is(err, context.Canceled) {
		return false
	}
	var apiErr *openai.APIError
	if errors.As(err, &apiErr) && apiErr.HTTPStatusCode > 0 {
		return transientStatus(apiErr.HTTPStatusCode)
	}
	// The Anthropic path surfaces the SDK's typed error with the same status.
	var anthropicErr *anthropic.Error
	if errors.As(err, &anthropicErr) && anthropicErr.StatusCode > 0 {
		return transientStatus(anthropicErr.StatusCode)
	}
	// A truncated body is the tail of a dropped connection, not a bad request.
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	// net.Error covers the whole transport fault family seen in production:
	// wsarecv resets, connection refused, timeouts, and DNS blips (DNSError
	// also satisfies net.Error). A bare closed connection counts too.
	var netErr net.Error
	return errors.As(err, &netErr) || errors.Is(err, net.ErrClosed)
}

// transientStatus is the retryable half of the HTTP status vocabulary, shared
// by both protocol adapters.
func transientStatus(code int) bool {
	return code == http.StatusTooManyRequests || code == http.StatusRequestTimeout || code >= 500
}

// isRateLimitError is the 429 half of the classification, narrowed because the
// backoff ladder and the reduced retry budget are 429-only.
func isRateLimitError(err error) bool {
	if err == nil {
		return false
	}
	var apiErr *openai.APIError
	if errors.As(err, &apiErr) {
		return apiErr.HTTPStatusCode == http.StatusTooManyRequests
	}
	var anthropicErr *anthropic.Error
	if errors.As(err, &anthropicErr) {
		return anthropicErr.StatusCode == http.StatusTooManyRequests
	}
	return false
}

// providerFailure is the provider's own account of a failed request, assembled
// from whichever protocol error type surfaced.
type providerFailure struct {
	Kind      string
	Code      string
	Message   string
	RequestID string
}

func (f providerFailure) empty() bool {
	return f.Kind == "" && f.Code == "" && f.Message == "" && f.RequestID == ""
}

// String renders "rate_limit 1113: concurrency limited [req 2026...]".
func (f providerFailure) String() string {
	head := strings.TrimSpace(f.Kind)
	if f.Code != "" {
		head = strings.TrimSpace(head + " " + f.Code)
	}
	if msg := truncate(f.Message, maxFailureMessage); msg != "" {
		if head == "" {
			head = msg
		} else {
			head += ": " + msg
		}
	}
	if f.RequestID != "" {
		head = strings.TrimSpace(head) + " [req " + f.RequestID + "]"
	}
	return head
}

// describeProviderFailure reads code, type/message and request id out of the
// protocol error types. wireRequestID is the header captured by the transport,
// which the OpenAI-shaped error struct does not carry.
func describeProviderFailure(err error, wireRequestID string) (providerFailure, bool) {
	var apiErr *openai.APIError
	if errors.As(err, &apiErr) {
		return providerFailure{
			Kind:      firstNonEmpty(apiErr.Type, "rate_limit"),
			Code:      scalarString(apiErr.Code),
			Message:   apiErr.Message,
			RequestID: wireRequestID,
		}, true
	}
	var anthropicErr *anthropic.Error
	if errors.As(err, &anthropicErr) {
		var body struct {
			Error struct {
				Type    string `json:"type"`
				Code    any    `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		raw := anthropicErr.RawJSON()
		_ = json.Unmarshal([]byte(raw), &body)
		return providerFailure{
			Kind:      firstNonEmpty(body.Error.Type, string(anthropicErr.Type()), "rate_limit"),
			Code:      scalarString(body.Error.Code),
			Message:   firstNonEmpty(body.Error.Message, raw),
			RequestID: firstNonEmpty(anthropicErr.RequestID, wireRequestID),
		}, true
	}
	return providerFailure{}, false
}

// scalarString renders a JSON scalar that arrived as either a string or a
// number (providers disagree on the type of "code").
func scalarString(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(t)
	case float64:
		if t == math.Trunc(t) {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'g', -1, 64)
	case json.Number:
		return t.String()
	default:
		return strings.TrimSpace(fmt.Sprint(t))
	}
}

func truncate(s string, limit int) string {
	s = strings.TrimSpace(s)
	if len(s) <= limit {
		return s
	}
	return s[:limit] + "…"
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return ""
}
