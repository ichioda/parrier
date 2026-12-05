package tools

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestComposeFridaScriptWithModes(t *testing.T) {
	t.Run("empty modes returns custom verbatim", func(t *testing.T) {
		custom := `import Java from "frida-java-bridge";` + "\n" + `send({ok: 1});`
		got, err := composeFridaScriptWithModes("", custom)
		if err != nil {
			t.Fatalf("err: %v", err)
		}
		if got != custom {
			t.Fatalf("got %q, want %q", got, custom)
		}
	})

	t.Run("bypass prelude dedupes java import and isolates prelude", func(t *testing.T) {
		custom := `import Java from "frida-java-bridge";` + "\n" + `var libc = Process.getModuleByName("libc.so"); send({custom: true});`
		got, err := composeFridaScriptWithModes("bypass", custom)
		if err != nil {
			t.Fatalf("err: %v", err)
		}
		if c := strings.Count(got, "frida-java-bridge"); c != 1 {
			t.Fatalf("frida-java-bridge import count = %d, want 1", c)
		}
		if !strings.HasPrefix(got, fridaJavaImport) {
			t.Fatalf("expected hoisted Java import at top, got: %q", got[:min(len(got), 80)])
		}
		if !strings.Contains(got, "hookStrstr") || !strings.Contains(got, "send({custom: true});") {
			t.Fatalf("composed script missing prelude or custom body")
		}
	})

	t.Run("invalid mode errors", func(t *testing.T) {
		if _, err := composeFridaScriptWithModes("bogus_mode", "send(1);"); err == nil {
			t.Fatal("expected error for bogus mode")
		}
	})
}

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
