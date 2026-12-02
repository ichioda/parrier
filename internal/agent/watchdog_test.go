package agent

import (
	"sync/atomic"
	"testing"
	"time"

	"parrier/internal/events"
)

func TestWatchdogStaleOnceThenLiveOnActivity(t *testing.T) {
	var paused atomic.Bool
	statuses := make(chan string, 16)
	wd := newWatchdog(40*time.Millisecond, 5*time.Millisecond, paused.Load, func(s string) { statuses <- s })
	wd.Start()
	defer wd.Stop()

	waitStatus(t, statuses, events.StatusStale)
	assertNoStatus(t, statuses, 80*time.Millisecond)

	wd.Touch()
	waitStatus(t, statuses, events.StatusLive)

	// Repeated activity never spams live.
	wd.Touch()
	wd.Touch()
	assertNoStatus(t, statuses, 30*time.Millisecond)

	// Idle again: exactly one more stale.
	waitStatus(t, statuses, events.StatusStale)
	assertNoStatus(t, statuses, 60*time.Millisecond)
}

func TestWatchdogSuppressedWhilePaused(t *testing.T) {
	var paused atomic.Bool
	statuses := make(chan string, 16)
	wd := newWatchdog(30*time.Millisecond, 5*time.Millisecond, paused.Load, func(s string) { statuses <- s })
	wd.Start()
	defer wd.Stop()

	paused.Store(true)
	assertNoStatus(t, statuses, 120*time.Millisecond)
	paused.Store(false)
	waitStatus(t, statuses, events.StatusStale)
}

func TestWatchdogDisabledAndStop(t *testing.T) {
	statuses := make(chan string, 4)
	wd := newWatchdog(0, time.Millisecond, nil, func(s string) { statuses <- s })
	wd.Start()
	wd.Touch()
	assertNoStatus(t, statuses, 20*time.Millisecond)
	wd.Stop()

	wd2 := newWatchdog(20*time.Millisecond, 2*time.Millisecond, nil, func(s string) { statuses <- s })
	wd2.Start()
	wd2.Touch()
	wd2.Stop()
	wd2.Touch()
	assertNoStatus(t, statuses, 30*time.Millisecond)
}

func waitStatus(t *testing.T, ch <-chan string, want string) {
	t.Helper()
	select {
	case got := <-ch:
		if got != want {
			t.Fatalf("status=%q want %q", got, want)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for %q", want)
	}
}

func assertNoStatus(t *testing.T, ch <-chan string, d time.Duration) {
	t.Helper()
	select {
	case got := <-ch:
		t.Fatalf("unexpected status %q", got)
	case <-time.After(d):
	}
}
