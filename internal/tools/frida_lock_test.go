package tools

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestAcquireFridaLockSerializesSameDeviceAndRespectsCancel(t *testing.T) {
	dev := "test-serial-" + t.Name()
	release, err := acquireFridaLock(context.Background(), dev)
	if err != nil {
		t.Fatalf("first acquire: %v", err)
	}

	// Second caller on same device must block until canceled.
	cancelCtx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	if _, err := acquireFridaLock(cancelCtx, dev); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second acquire err = %v, want context.DeadlineExceeded", err)
	}

	// Different device serial must not block.
	otherRelease, err := acquireFridaLock(context.Background(), dev+"-other")
	if err != nil {
		t.Fatalf("other device acquire: %v", err)
	}
	otherRelease()

	// Releasing lets the next caller on the same device proceed immediately.
	release()
	release2, err := acquireFridaLock(context.Background(), dev)
	if err != nil {
		t.Fatalf("acquire after release: %v", err)
	}
	release2()
}
