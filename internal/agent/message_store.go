package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"parrier/internal/report"
)

// messageItem / agentQueue mirror the messages.json shape: per-agent
// pending and in-flight instruction queues. This engine settles each delivered
// instruction with the model turn, so in_flight is empty in practice; the key
// is emitted for shape compatibility and future ack support.
type messageItem struct {
	ID   uint64 `json:"id"`
	Text string `json:"text"`
}

type agentQueue struct {
	Pending  []messageItem `json:"pending"`
	InFlight []messageItem `json:"in_flight"`
}

type messageStore struct {
	mu      sync.Mutex
	path    string
	nextID  uint64
	pending []messageItem
}

func loadMessageStore(path string) (*messageStore, error) {
	s := &messageStore{path: path, nextID: 1, pending: []messageItem{}}
	if path == "" {
		return s, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return nil, err
	}
	var doc map[string]agentQueue
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("malformed messages state %s: %w", path, err)
	}
	q := doc["lead"]
	s.pending = append([]messageItem(nil), q.Pending...)
	for _, item := range append(q.Pending, q.InFlight...) {
		if item.ID >= s.nextID {
			s.nextID = item.ID + 1
		}
	}
	return s, nil
}

func (s *messageStore) Texts() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.pending))
	for _, item := range s.pending {
		out = append(out, item.Text)
	}
	return out
}

// SetPending replaces the lead's pending queue, preserving the id of an item
// that is still at the same position. Delivered items disappear when the
// controller drains them.
func (s *messageStore) SetPending(texts []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := make([]messageItem, 0, len(texts))
	for i, text := range texts {
		if i < len(s.pending) && s.pending[i].Text == text {
			next = append(next, s.pending[i])
			continue
		}
		next = append(next, messageItem{ID: s.nextID, Text: text})
		s.nextID++
	}
	s.pending = next
	return s.saveLocked()
}

func (s *messageStore) saveLocked() error {
	if s.path == "" {
		return nil
	}
	pending := make([]messageItem, len(s.pending))
	copy(pending, s.pending)
	doc := map[string]agentQueue{
		"lead": {Pending: pending, InFlight: []messageItem{}},
	}
	payload, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return err
	}
	return report.AtomicWriteText(s.path, string(payload)+"\n")
}
