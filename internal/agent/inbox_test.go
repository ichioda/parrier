package agent

import (
	"sync"
	"testing"
)

func TestSteerInboxDrainOnce(t *testing.T) {
	var b steerInbox
	b.Push(" focus on payment flow ")
	b.Push("") // ignored
	b.Push("skip /admin")
	if got := b.pendingCount(); got != 2 {
		t.Fatalf("pending=%d want 2", got)
	}
	got := b.drain()
	if len(got) != 2 || got[0] != "focus on payment flow" || got[1] != "skip /admin" {
		t.Fatalf("drain=%v", got)
	}
	if b.drain() != nil {
		t.Fatalf("second drain should be empty")
	}
	if b.pendingCount() != 0 {
		t.Fatalf("pending not cleared")
	}
}

func TestSteerInboxConcurrent(t *testing.T) {
	var b steerInbox
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); b.Push("x") }()
	}
	drained := 0
	var dwg sync.WaitGroup
	var mu sync.Mutex
	for i := 0; i < 10; i++ {
		dwg.Add(1)
		go func() {
			defer dwg.Done()
			n := len(b.drain())
			mu.Lock()
			drained += n
			mu.Unlock()
		}()
	}
	wg.Wait()
	dwg.Wait()
	// Drain whatever is left after all pushes settled.
	drained += len(b.drain())
	if drained > 50 {
		t.Fatalf("drained %d > 50 pushed", drained)
	}
}

func TestSteerInboxNil(t *testing.T) {
	var b *steerInbox
	b.Push("x")           // no panic
	if b.drain() != nil { // nil-safe
		t.Fatal("nil drain")
	}
	if b.pendingCount() != 0 {
		t.Fatal("nil count")
	}
}
