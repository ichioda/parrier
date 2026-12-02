package agent

import (
	"context"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/schema"

	"parrier/internal/events"
)

// Streamed replies. When streaming is on (PARRIER_STREAM, default on) the gate
// makes its provider call as a stream and concatenates the chunks into the same
// message a blocking call would return. Everything above the call (guards,
// metering, history, the full agent_message / agent_thought events) therefore
// sees a complete reply exactly as before. While the chunks arrive, their text
// is also forwarded as coalesced agent_*_delta events so the operator can watch
// the answer form.

const (
	// streamFlushInterval bounds how often one kind of delta reaches events.jsonl.
	streamFlushInterval = 150 * time.Millisecond
	// streamFlushBytes flushes early when a burst outgrows the interval.
	streamFlushBytes = 512
)

// streamShown records which partial outputs a streamed reply put on the event
// stream, so the gate knows whether a reset is owed when the reply is settled.
type streamShown struct{ thought, message bool }

// callModel is the one provider call inside Generate: streamed when streaming is
// on, otherwise a single blocking call.
func (g *gateModel) callModel(callCtx context.Context, req []*schema.Message, opts ...model.Option) (*schema.Message, streamShown, error) {
	if !g.streaming {
		out, err := g.next.Generate(callCtx, req, opts...)
		return out, streamShown{}, err
	}
	return g.generateStreamed(callCtx, req, opts...)
}

// generateStreamed opens a stream, forwards its text as deltas while it arrives,
// and returns the concatenated reply. A stream that fails after it opened gets
// one blocking retry (the retry wrapper below covers the open), unless the call
// itself was cancelled by a pause or seize: that error goes back to Generate,
// which handles the abort.
func (g *gateModel) generateStreamed(callCtx context.Context, req []*schema.Message, opts ...model.Option) (*schema.Message, streamShown, error) {
	sr, err := g.next.Stream(callCtx, req, opts...)
	if err != nil {
		return nil, streamShown{}, err
	}
	defer sr.Close()
	deltas := g.newDeltaStream()
	var chunks []*schema.Message
	for {
		chunk, err := sr.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			// The partial reply is discarded, so clear what the operator saw.
			if deltas.shown.thought || deltas.shown.message {
				g.publish(events.NewAgentStreamReset(g.agentID))
			}
			if callCtx.Err() != nil {
				return nil, streamShown{}, err
			}
			out, err := g.next.Generate(callCtx, req, opts...)
			return out, streamShown{}, err
		}
		if g.activity != nil {
			g.activity() // a long reply is progress, not a stall
		}
		chunks = append(chunks, chunk)
		deltas.add(true, chunk.ReasoningContent)
		deltas.add(false, chunk.Content)
	}
	deltas.finish()
	if len(chunks) == 0 {
		return schema.AssistantMessage("", nil), deltas.shown, nil
	}
	out, err := schema.ConcatMessages(chunks)
	return out, deltas.shown, err
}

// settleStream clears the partial output of a streamed reply when the full event
// that supersedes it will not follow. thoughtFull and messageFull say whether
// the agent_thought / agent_message for this reply are emitted.
func (g *gateModel) settleStream(shown streamShown, thoughtFull, messageFull bool) {
	if (shown.thought && !thoughtFull) || (shown.message && !messageFull) {
		g.publish(events.NewAgentStreamReset(g.agentID))
	}
}

func (g *gateModel) publish(ev *events.Event) {
	if g.emit != nil {
		g.emit(ev)
	}
}

// deltaStream coalesces one reply's streamed text into delta events. Each kind
// is sent when its buffer reaches streamFlushBytes or the previous event of that
// kind is streamFlushInterval old, and whatever is left is sent at the end.
// ponytail: the age check runs when the next chunk arrives, so a pause in the
// stream delays the tail of the buffer until the next chunk or the end. A timer
// would close that gap; not worth a goroutine while chunks come steadily.
type deltaStream struct {
	agent    string
	emit     func(*events.Event)
	messages bool
	shown    streamShown
	thought  deltaBuffer
	message  deltaBuffer
}

type deltaBuffer struct {
	thought  bool
	text     strings.Builder
	lastSent time.Time
}

func (g *gateModel) newDeltaStream() *deltaStream {
	d := &deltaStream{agent: g.agentID, emit: g.emit, messages: g.streamMessages}
	d.thought.thought = true
	return d
}

// add takes one chunk's text. Answer text is dropped for agents whose answers
// are not shown as agent_message, since nothing would supersede it.
func (d *deltaStream) add(thought bool, text string) {
	if text == "" || d.emit == nil {
		return
	}
	if thought {
		d.thought.text.WriteString(text)
		d.maybeFlush(&d.thought)
		return
	}
	if !d.messages {
		return
	}
	d.flush(&d.thought) // reasoning comes before the answer it precedes
	d.message.text.WriteString(text)
	d.maybeFlush(&d.message)
}

func (d *deltaStream) finish() {
	d.flush(&d.thought)
	d.flush(&d.message)
}

func (d *deltaStream) maybeFlush(b *deltaBuffer) {
	if b.text.Len() >= streamFlushBytes || time.Since(b.lastSent) >= streamFlushInterval {
		d.flush(b)
	}
}

func (d *deltaStream) flush(b *deltaBuffer) {
	if b.text.Len() == 0 {
		return
	}
	text := b.text.String()
	b.text.Reset()
	b.lastSent = time.Now()
	if b.thought {
		d.emit(events.NewAgentThoughtDelta(d.agent, text))
		d.shown.thought = true
		return
	}
	d.emit(events.NewAgentMessageDelta(d.agent, text))
	d.shown.message = true
}
