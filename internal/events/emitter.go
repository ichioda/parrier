package events

import (
	"bufio"
	"fmt"
	"io"
	"sync"
)

// Emitter writes one JSON envelope per line to a single destination, assigning
// monotonically increasing per-run sequence numbers at write time.
//
// Writes are serialized so concurrent agents cannot interleave fragments of a
// line. A write that fails does not consume a sequence number.
type Emitter struct {
	mu    sync.Mutex
	w     *bufio.Writer
	runID string
	seq   uint64
}

// NewEmitter wraps w. Callers own closing w if it needs closing.
func NewEmitter(w io.Writer, runID string) *Emitter {
	return NewEmitterAt(w, runID, 0)
}

// NewEmitterAt starts the sequence at startSeq. Resume uses the previous log's
// highest seq so the appended wire stream stays monotonic.
func NewEmitterAt(w io.Writer, runID string, startSeq uint64) *Emitter {
	return &Emitter{w: bufio.NewWriter(w), runID: runID, seq: startSeq}
}

// Emit assigns the next sequence number and writes the event as one line.
func (e *Emitter) Emit(ev *Event) error {
	if ev == nil {
		return fmt.Errorf("events: nil event")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	line, err := ev.MarshalLine(e.runID, e.seq+1)
	if err != nil {
		return fmt.Errorf("events: marshal %s: %w", ev.Type, err)
	}
	if _, err := e.w.Write(line); err != nil {
		return fmt.Errorf("events: write %s: %w", ev.Type, err)
	}
	if err := e.w.WriteByte('\n'); err != nil {
		return fmt.Errorf("events: write %s: %w", ev.Type, err)
	}
	if err := e.w.Flush(); err != nil {
		return fmt.Errorf("events: flush %s: %w", ev.Type, err)
	}
	e.seq++
	return nil
}

// Seq is the number of events successfully written.
func (e *Emitter) Seq() uint64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.seq
}

// Close flushes buffered output.
func (e *Emitter) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.w.Flush()
}
