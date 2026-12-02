package agent

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestCheckpointStoreRoundTrip(t *testing.T) {
	s, err := newFileCheckPointStore(t.TempDir())
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	ctx := context.Background()
	if _, ok, err := s.Get(ctx, "run1"); err != nil || ok {
		t.Fatalf("missing checkpoint: ok=%v err=%v", ok, err)
	}
	payload := []byte{0, 1, 2, 3, 0xff, 0xfe}
	if err := s.Set(ctx, "run1", payload); err != nil {
		t.Fatalf("set: %v", err)
	}
	got, ok, err := s.Get(ctx, "run1")
	if err != nil || !ok {
		t.Fatalf("get after set: ok=%v err=%v", ok, err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("round trip mismatch: got %v want %v", got, payload)
	}
	// Overwrite replaces, not appends.
	if err := s.Set(ctx, "run1", []byte("x")); err != nil {
		t.Fatalf("overwrite: %v", err)
	}
	got, _, _ = s.Get(ctx, "run1")
	if string(got) != "x" {
		t.Fatalf("overwrite mismatch: %q", got)
	}
	if err := s.Delete(ctx, "run1"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, ok, _ := s.Get(ctx, "run1"); ok {
		t.Fatalf("checkpoint present after delete")
	}
	// Delete of a missing key is a no-op.
	if err := s.Delete(ctx, "run1"); err != nil {
		t.Fatalf("delete missing: %v", err)
	}
}

func TestCheckpointStoreUnsafeKey(t *testing.T) {
	s, err := newFileCheckPointStore(t.TempDir())
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	ctx := context.Background()
	for _, key := range []string{"", "..", ".", "a/b", `a\b`, "../escape"} {
		if err := s.Set(ctx, key, []byte("x")); err == nil {
			t.Fatalf("expected error for unsafe key %q", key)
		}
	}
}

func TestCheckpointStoreSizeLimit(t *testing.T) {
	s, err := newFileCheckPointStore(t.TempDir())
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	big := make([]byte, maxCheckpointBytes+1)
	if err := s.Set(context.Background(), "run1", big); err == nil {
		t.Fatalf("expected size-limit error")
	}
}

func TestCheckpointStoreCorruptIsReadable(t *testing.T) {
	// A corrupt checkpoint still Gets as bytes; decoding is the caller's job and
	// must surface a decode error, not a read error. The store only guarantees
	// the bytes it returns are the bytes on disk.
	dir := t.TempDir()
	s, err := newFileCheckPointStore(dir)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "run1.ckpt"), []byte("not gob"), 0o644); err != nil {
		t.Fatalf("seed: %v", err)
	}
	got, ok, err := s.Get(context.Background(), "run1")
	if err != nil || !ok || string(got) != "not gob" {
		t.Fatalf("get corrupt: ok=%v err=%v got=%q", ok, err, got)
	}
}

func TestCheckpointStoreConcurrent(t *testing.T) {
	s, err := newFileCheckPointStore(t.TempDir())
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	ctx := context.Background()
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_ = s.Set(ctx, "run1", []byte{byte(i)})
			_, _, _ = s.Get(ctx, "run1")
		}(i)
	}
	wg.Wait()
	// One of the writers won; the file is readable and whole.
	if _, ok, err := s.Get(ctx, "run1"); err != nil || !ok {
		t.Fatalf("final get: ok=%v err=%v", ok, err)
	}
}
