package agent

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/schema"

	"parrier/internal/events"
	"parrier/internal/llm"
)

// streamScript is one provider stream: its chunks, then an optional error.
type streamScript struct {
	chunks []*schema.Message
	err    error
}

// scriptedStreamModel answers each Stream call with the next script entry.
// fallback answers the blocking Generate call.
type scriptedStreamModel struct {
	mu        sync.Mutex
	script    []streamScript
	fallback  *schema.Message
	streams   int
	generates int
}

func (m *scriptedStreamModel) Generate(context.Context, []*schema.Message, ...model.Option) (*schema.Message, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.generates++
	if m.fallback == nil {
		return nil, errors.New("unexpected blocking call")
	}
	return m.fallback, nil
}

func (m *scriptedStreamModel) Stream(context.Context, []*schema.Message, ...model.Option) (*schema.StreamReader[*schema.Message], error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	i := m.streams
	m.streams++
	if i >= len(m.script) {
		return nil, errors.New("unexpected stream")
	}
	s := m.script[i]
	r, w := schema.Pipe[*schema.Message](len(s.chunks) + 1)
	for _, c := range s.chunks {
		w.Send(c, nil)
	}
	if s.err != nil {
		w.Send(nil, s.err)
	}
	w.Close()
	return r, nil
}

// eventLog collects the events a gate emits.
type eventLog struct {
	mu  sync.Mutex
	evs []*events.Event
}

func (l *eventLog) emit(ev *events.Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.evs = append(l.evs, ev)
}

// of returns the events of one type, in order.
func (l *eventLog) of(typ string) []*events.Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []*events.Event
	for _, ev := range l.evs {
		if ev.Type == typ {
			out = append(out, ev)
		}
	}
	return out
}

// index returns the position of the first event of typ, or -1.
func (l *eventLog) index(typ string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i, ev := range l.evs {
		if ev.Type == typ {
			return i
		}
	}
	return -1
}

// streamingGate builds the lead-style gate the run wires: thoughts through
// onResponse, answers shown as messages, deltas to the log.
func streamingGate(fake model.BaseModel[*schema.Message], log *eventLog, streaming bool) *gateModel {
	gm := newGateModel(fake, nil, func(msg *schema.Message) {
		if r := strings.TrimSpace(msg.ReasoningContent); r != "" {
			log.emit(events.NewAgentThought("lead", r))
		}
	})
	gm.agentID = "lead"
	gm.lifecycle = &lifecycle{}
	gm.streaming = streaming
	gm.emit = log.emit
	gm.streamMessages = true
	return gm
}

func userTurn() []*schema.Message { return []*schema.Message{schema.UserMessage("go")} }

// toolCallChunk is a reply that calls a tool. A reply with no tool call and
// no finish is a text-only reply and the gate re-prompts it, so the tests that
// care about the answer text end on one.
func toolCallChunk() *schema.Message {
	return &schema.Message{Role: schema.Assistant, ToolCalls: []schema.ToolCall{{
		ID: "call-1", Type: "function", Function: schema.FunctionCall{Name: "record_coverage", Arguments: "{}"},
	}}}
}

func withToolCall(m *schema.Message) *schema.Message {
	m.ToolCalls = toolCallChunk().ToolCalls
	return m
}

func TestStreamedReplyMatchesBlockingReply(t *testing.T) {
	first, second := 0, 0
	chunks := []*schema.Message{
		{Role: schema.Assistant, ReasoningContent: "Let me "},
		{Role: schema.Assistant, ReasoningContent: "think.", Content: "Hel"},
		{Role: schema.Assistant, Content: "lo", ToolCalls: []schema.ToolCall{{
			Index: &first, ID: "call-1", Type: "function",
			Function: schema.FunctionCall{Name: "record_coverage", Arguments: `{"surface":`},
		}}},
		{Role: schema.Assistant, ToolCalls: []schema.ToolCall{{
			Index: &second, Function: schema.FunctionCall{Arguments: `"GET /"}`},
		}}, ResponseMeta: &schema.ResponseMeta{Usage: &schema.TokenUsage{PromptTokens: 1200, CompletionTokens: 40}}},
	}
	fake := &scriptedStreamModel{script: []streamScript{{chunks: chunks}}}
	log := &eventLog{}
	m := newMeter(time.Now(), 0, llm.PricingTable{}, log.emit)
	m.begin("lead", "lead", "mock/model", time.Now())
	gm := streamingGate(fake, log, true)
	gm.meter = m

	out, err := gm.Generate(context.Background(), userTurn())
	if err != nil {
		t.Fatal(err)
	}
	if out.Content != "Hello" || out.ReasoningContent != "Let me think." {
		t.Fatalf("content=%q reasoning=%q", out.Content, out.ReasoningContent)
	}
	if len(out.ToolCalls) != 1 || out.ToolCalls[0].Function.Name != "record_coverage" ||
		out.ToolCalls[0].Function.Arguments != `{"surface":"GET /"}` {
		t.Fatalf("tool calls=%+v", out.ToolCalls)
	}
	if fake.streams != 1 || fake.generates != 0 {
		t.Fatalf("streams=%d generates=%d", fake.streams, fake.generates)
	}
	if u := m.usage(); u.InputTokens != 1200 || u.OutputTokens != 40 {
		t.Fatalf("metered input=%d output=%d, want 1200/40 from the last chunk", u.InputTokens, u.OutputTokens)
	}
	if n := len(log.of("agent_thought")); n != 1 {
		t.Fatalf("agent_thought events=%d, want 1 (the full event, once)", n)
	}
	if log.index("agent_stream_reset") >= 0 {
		t.Fatal("a reply that becomes a message must not reset its partials")
	}
}

func TestStreamDeltasAreCoalescedAndThoughtFirst(t *testing.T) {
	var chunks []*schema.Message
	for i := 0; i < 50; i++ {
		chunks = append(chunks, &schema.Message{Role: schema.Assistant, ReasoningContent: "t"})
	}
	for i := 0; i < 300; i++ {
		chunks = append(chunks, &schema.Message{Role: schema.Assistant, Content: "a"})
	}
	chunks = append(chunks, toolCallChunk())
	fake := &scriptedStreamModel{script: []streamScript{{chunks: chunks}}}
	log := &eventLog{}
	gm := streamingGate(fake, log, true)

	if _, err := gm.Generate(context.Background(), userTurn()); err != nil {
		t.Fatal(err)
	}
	thoughts := log.of("agent_thought_delta")
	messages := log.of("agent_message_delta")
	if len(thoughts)+len(messages) > 12 {
		t.Fatalf("%d thought + %d message deltas for 350 chunks: not coalesced", len(thoughts), len(messages))
	}
	var thoughtText, messageText strings.Builder
	for _, ev := range thoughts {
		thoughtText.WriteString(ev.Text)
	}
	for _, ev := range messages {
		messageText.WriteString(ev.Text)
	}
	if thoughtText.String() != strings.Repeat("t", 50) || messageText.String() != strings.Repeat("a", 300) {
		t.Fatalf("delta text lost: thought=%d message=%d bytes", thoughtText.Len(), messageText.Len())
	}
	if ti, mi := log.index("agent_thought_delta"), log.index("agent_message_delta"); ti < 0 || mi < 0 || ti > mi {
		t.Fatalf("thought deltas must precede message deltas (first thought at %d, first message at %d)", ti, mi)
	}
	if n := len(log.of("agent_thought")); n != 1 {
		t.Fatalf("agent_thought events=%d, want 1", n)
	}
}

func TestWorkerStreamSendsNoMessageDeltas(t *testing.T) {
	fake := &scriptedStreamModel{script: []streamScript{{chunks: []*schema.Message{
		{Role: schema.Assistant, ReasoningContent: "plan"},
		{Role: schema.Assistant, Content: "answer for the lead"},
		toolCallChunk(),
	}}}}
	log := &eventLog{}
	gm := streamingGate(fake, log, true)
	gm.streamMessages = false
	gm.agentID = "worker-1"

	if _, err := gm.Generate(context.Background(), userTurn()); err != nil {
		t.Fatal(err)
	}
	if n := len(log.of("agent_message_delta")); n != 0 {
		t.Fatalf("worker answer streamed as %d message deltas; workers emit no agent_message", n)
	}
	if n := len(log.of("agent_thought_delta")); n == 0 {
		t.Fatal("worker reasoning should still stream")
	}
	if n := len(log.of("agent_stream_reset")); n != 0 {
		t.Fatalf("resets=%d, want 0: the worker thought is superseded by agent_thought", n)
	}
}

func TestMidStreamErrorResetsAndFallsBack(t *testing.T) {
	fake := &scriptedStreamModel{
		script:   []streamScript{{chunks: []*schema.Message{{Role: schema.Assistant, Content: "partial"}}, err: errors.New("connection reset")}},
		fallback: withToolCall(schema.AssistantMessage("full answer", nil)),
	}
	log := &eventLog{}
	gm := streamingGate(fake, log, true)

	out, err := gm.Generate(context.Background(), userTurn())
	if err != nil {
		t.Fatal(err)
	}
	if out.Content != "full answer" {
		t.Fatalf("content=%q, want the fallback reply", out.Content)
	}
	if fake.streams != 1 || fake.generates != 1 {
		t.Fatalf("streams=%d generates=%d, want one stream then one blocking call", fake.streams, fake.generates)
	}
	if n := len(log.of("agent_stream_reset")); n != 1 {
		t.Fatalf("resets=%d, want 1", n)
	}
	if log.index("agent_message_delta") > log.index("agent_stream_reset") {
		t.Fatal("reset must follow the partial it discards")
	}
}

func TestStreamingOffNeverOpensStream(t *testing.T) {
	fake := &scriptedStreamModel{fallback: withToolCall(schema.AssistantMessage("blocking", nil))}
	log := &eventLog{}
	gm := streamingGate(fake, log, false)

	out, err := gm.Generate(context.Background(), userTurn())
	if err != nil {
		t.Fatal(err)
	}
	if out.Content != "blocking" || fake.streams != 0 || fake.generates != 1 {
		t.Fatalf("content=%q streams=%d generates=%d", out.Content, fake.streams, fake.generates)
	}
	if len(log.evs) != 0 {
		t.Fatalf("events=%d, want none with streaming off", len(log.evs))
	}
}

func TestDiscardedTextOnlyReplyIsReset(t *testing.T) {
	fake := &scriptedStreamModel{script: []streamScript{
		{chunks: []*schema.Message{{Role: schema.Assistant, Content: "still thinking"}}},
		{chunks: []*schema.Message{schema.AssistantMessage("", []schema.ToolCall{{
			ID: "call-1", Type: "function", Function: schema.FunctionCall{Name: "record_coverage", Arguments: "{}"},
		}})}},
	}}
	log := &eventLog{}
	gm := streamingGate(fake, log, true)

	out, err := gm.Generate(context.Background(), userTurn())
	if err != nil {
		t.Fatal(err)
	}
	if len(out.ToolCalls) != 1 || fake.streams != 2 {
		t.Fatalf("out=%+v streams=%d", out, fake.streams)
	}
	if n := len(log.of("agent_stream_reset")); n != 1 {
		t.Fatalf("resets=%d, want 1 for the discarded text-only reply", n)
	}
	if log.index("agent_message_delta") > log.index("agent_stream_reset") {
		t.Fatal("the discarded reply's partial must be reset before the retry")
	}
}

func TestStreamedThinkingSignatureConcatenates(t *testing.T) {
	fake := &scriptedStreamModel{script: []streamScript{{chunks: []*schema.Message{
		{Role: schema.Assistant, Extra: map[string]any{"signature": "sig-"}},
		{Role: schema.Assistant, Extra: map[string]any{"signature": "abc"}, Content: "x"},
		toolCallChunk(),
	}}}}
	gm := streamingGate(fake, &eventLog{}, true)

	out, err := gm.Generate(context.Background(), userTurn())
	if err != nil {
		t.Fatal(err)
	}
	if got := out.Extra["signature"]; got != "sig-abc" {
		t.Fatalf("signature=%v, want the chunks joined", got)
	}
}
