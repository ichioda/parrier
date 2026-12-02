package agent

import (
	"strings"
	"sync"
)

// steerInbox is a worker's per-agent inbox. The operator pushes steer text at
// any time; the worker's gateModel drains it into the next model request as an
// extra-context document (the DSH "Steer": the message reaches the agent at its
// next step without killing the run). It is deliberately unbounded-but-small:
// steer is low-volume operator input, not a data channel.
//
// This replaces the old global events.Controller instruction queue, where any
// agent could drain any instruction (review finding F4). An inbox is owned by
// exactly one worker name, so a steer addressed to "recon-2" can only ever be
// read by recon-2.
type steerInbox struct {
	mu      sync.Mutex
	pending []string
}

// Push appends operator steer text. Empty/whitespace text is ignored so a
// malformed command never produces a blank "[OPERATOR STEER]" block.
func (b *steerInbox) Push(text string) {
	if b == nil {
		return
	}
	text = strings.TrimSpace(text)
	if text == "" {
		return
	}
	b.mu.Lock()
	b.pending = append(b.pending, text)
	b.mu.Unlock()
}

// drain returns and clears the buffered steer text. The caller folds it into
// the next model request. Draining is one-shot: steer is applied once, then the
// agent carries it in its own history like any other turn.
func (b *steerInbox) drain() []string {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.pending) == 0 {
		return nil
	}
	out := b.pending
	b.pending = nil
	return out
}

// pendingCount reports buffered steer messages (for status/tests).
func (b *steerInbox) pendingCount() int {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.pending)
}
