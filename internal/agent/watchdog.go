package agent

import (
	"sync"
	"time"

	"parrier/internal/events"
)

// watchdog emits at most one stale status per idle period and one live status
// on recovery. Activity is touched before/after each model call and tool
// dispatch. Pause is a deliberate state: the idle clock resets while paused so
// a resume does not immediately look stale.
type watchdog struct {
	mu         sync.Mutex
	staleAfter time.Duration
	interval   time.Duration
	last       time.Time
	stale      bool
	paused     func() bool
	emit       func(string)
	stop       chan struct{}
	done       chan struct{}
	started    bool
	stopped    bool
}

func newWatchdog(staleAfter, interval time.Duration, paused func() bool, emit func(string)) *watchdog {
	if interval <= 0 {
		interval = 5 * time.Second
	}
	if staleAfter > 0 && interval > staleAfter/4 {
		interval = staleAfter / 4
		if interval <= 0 {
			interval = staleAfter
		}
	}
	return &watchdog{
		staleAfter: staleAfter, interval: interval, paused: paused, emit: emit,
		stop: make(chan struct{}), done: make(chan struct{}),
	}
}

func (w *watchdog) Start() {
	if w == nil || w.staleAfter <= 0 {
		return
	}
	w.mu.Lock()
	if w.started {
		w.mu.Unlock()
		return
	}
	w.started = true
	w.last = time.Now()
	w.mu.Unlock()
	go w.run()
}

func (w *watchdog) run() {
	defer close(w.done)
	ticker := time.NewTicker(w.interval)
	defer ticker.Stop()
	for {
		select {
		case <-w.stop:
			return
		case now := <-ticker.C:
			w.mu.Lock()
			if w.stopped {
				w.mu.Unlock()
				return
			}
			if w.paused != nil && w.paused() {
				w.last = now
				w.mu.Unlock()
				continue
			}
			if !w.stale && now.Sub(w.last) >= w.staleAfter {
				w.stale = true
				w.mu.Unlock()
				w.emit(events.StatusStale)
				continue
			}
			w.mu.Unlock()
		}
	}
}

// Touch records activity and clears a stale overlay with one live event.
func (w *watchdog) Touch() {
	if w == nil || w.staleAfter <= 0 {
		return
	}
	w.mu.Lock()
	if w.stopped {
		w.mu.Unlock()
		return
	}
	w.last = time.Now()
	recovered := w.stale
	w.stale = false
	w.mu.Unlock()
	if recovered {
		w.emit(events.StatusLive)
	}
}

// Stop ends the watchdog before a terminal status/run_finished is emitted.
func (w *watchdog) Stop() {
	if w == nil || w.staleAfter <= 0 {
		return
	}
	w.mu.Lock()
	if w.stopped || !w.started {
		w.stopped = true
		w.mu.Unlock()
		return
	}
	w.stopped = true
	close(w.stop)
	w.mu.Unlock()
	<-w.done
}
