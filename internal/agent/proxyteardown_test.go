package agent

import (
	"context"
	"strings"
	"testing"

	"parrier/internal/android"
	"parrier/internal/events"
	"parrier/internal/tools"
)

// The end-of-run teardown replays the pre-flight's report: device, listen
// port, everything the unwiring needs. Seam-level check — the finalize wiring
// is compile-guaranteed and exercised by the android run path.
func TestAndroidProxyFinishTeardownReceivesSetupReport(t *testing.T) {
	report := &tools.AndroidProxyReport{Success: true, ProxySet: true, CAInstalled: true, ListenPort: 8080, Device: "emulator-5554"}
	var got *tools.AndroidProxyReport
	opts := Options{ProxyTeardown: func(r *tools.AndroidProxyReport) { got = r }}
	androidProxyFinishTeardown(context.Background(), opts, "http://127.0.0.1:48080", report, func(*events.Event) {})
	if got != report {
		t.Fatalf("teardown seam got %v, want the pre-flight report", got)
	}
}

// Without the seam the real path runs: adb must exist or the teardown reports
// a skip line — never a panic, never blocking the run's result.
func TestAndroidProxyFinishTeardownWithoutAdbIsHonestNotice(t *testing.T) {
	if _, err := adbPathForTest(); err == nil {
		t.Skip("adb present on this machine: the real path would touch the device")
	}
	var lines []string
	emit := func(e *events.Event) {
		if e.Type == "agent_message" {
			lines = append(lines, e.Text)
		}
	}
	androidProxyFinishTeardown(context.Background(), Options{}, "", nil, emit)
	if len(lines) == 0 {
		t.Fatal("expected an honest teardown notice, got none")
	}
	found := false
	for _, l := range lines {
		if strings.Contains(l, "proxy teardown") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected a teardown notice, got %v", lines)
	}
}

func adbPathForTest() (string, error) {
	return android.LocateADB(nil, nil)
}
