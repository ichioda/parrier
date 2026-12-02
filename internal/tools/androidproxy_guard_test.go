package tools

import (
	"context"
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
)

// The setup order is the contamination contract: the device global proxy is
// only ever pointed at a reverse socket that just ANSWERED, and a stale proxy
// from a dead run is swept before wiring a fresh one.

// indexOf finds a call's position for ordering assertions.
func indexOf(calls [][]string, want []string) int {
	for i, c := range calls {
		if strings.Join(c, " ") == strings.Join(want, " ") {
			return i
		}
	}
	return -1
}

func stepInReport(r *AndroidProxyReport, step string) *AndroidProxyStep {
	for i := range r.Steps {
		if r.Steps[i].Step == step {
			return &r.Steps[i]
		}
	}
	return nil
}

// A reverse that fails must never be followed by `settings put` — pointing the
// device at a socket nobody serves is the contamination bug.
func TestSetupAndroidProxyNeverProxiesDeadReverse(t *testing.T) {
	server := caServer(t)
	adb := &fakeProxyADB{reply: func(args []string) (string, error) {
		switch {
		case hasArgs(args, "reverse", "tcp:8080"):
			return "", errors.New("adb: cannot bind socket")
		case hasArgs(args, "get-serialno"):
			return "emulator-5554\n", nil
		}
		return "", nil
	}}
	report, err := SetupAndroidProxy(context.Background(), AndroidProxyOptions{
		ADB: "adb", CaidoURL: server.URL, Runner: adb.run, Client: server.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.ProxySet {
		t.Fatal("proxy was set with a dead reverse socket")
	}
	if call := adb.find(func(a []string) bool { return hasArgs(a, "settings", "put") }); call != nil {
		t.Fatalf("settings put ran anyway: %v", call)
	}
	if step := stepInReport(report, "global_proxy"); step == nil || step.OK {
		t.Fatalf("the guard step is missing or claims success: %+v", report.Steps)
	}
}

// A reverse that registered but whose Caido is dead (the sidecar died between
// the bind and the CA fetch) is just as dead: no settings put.
func TestSetupAndroidProxySkipsProxyWhenCaidoDead(t *testing.T) {
	server := caServer(t)
	server.Close() // the proxy URL resolves, nothing answers
	adb := &fakeProxyADB{reply: func(args []string) (string, error) {
		switch {
		case hasArgs(args, "get-serialno"):
			return "emulator-5554\n", nil
		}
		return "", nil
	}}
	report, err := SetupAndroidProxy(context.Background(), AndroidProxyOptions{
		ADB: "adb", CaidoURL: server.URL, Runner: adb.run, Client: server.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.ProxySet {
		t.Fatal("proxy was set although Caido is dead")
	}
	if step := stepInReport(report, "caido_alive"); step == nil || step.OK {
		t.Fatalf("caido_alive must record the dead proxy: %+v", report.Steps)
	}
	if call := adb.find(func(a []string) bool { return hasArgs(a, "settings", "put") }); call != nil {
		t.Fatalf("settings put ran anyway: %v", call)
	}
}

// A device left proxied by a run that died before teardown is cleaned on the
// next setup: the setting points at loopback and its reverse socket is gone.
func TestSetupAndroidProxySweepsStaleProxy(t *testing.T) {
	server := caServer(t)
	adb := &fakeProxyADB{reply: func(args []string) (string, error) {
		switch {
		case hasArgs(args, "get-serialno"):
			return "emulator-5554\n", nil
		case hasArgs(args, "settings", "get", "global", "http_proxy"):
			return "127.0.0.1:8080\n", nil
		case hasArgs(args, "reverse", "--list"):
			return "", nil // the socket from the dead run is gone
		case hasArgs(args, "shell") && strings.Contains(strings.Join(args, " "), "curl"):
			return "200", nil
		case hasArgs(args, "shell", "sha256sum"):
			return caPEMsha256Hex(testCaidoCA) + "  x\n", nil
		}
		return "", nil
	}}
	report, err := SetupAndroidProxy(context.Background(), AndroidProxyOptions{
		ADB: "adb", CaidoURL: server.URL, Runner: adb.run, Client: server.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if step := stepInReport(report, "stale_proxy_sweep"); step == nil || !step.OK {
		t.Fatalf("sweep step missing: %+v", report.Steps)
	}
	if call := adb.find(func(a []string) bool { return hasArgs(a, "settings", "delete", "global", "http_proxy") }); call == nil {
		t.Fatal("stale proxy setting was not deleted")
	}
}

// The sweep leaves a LIVE run's proxy alone: the reverse socket still exists
// on this adb server AND its far end answers — a listed rule with a dead far
// end is the fingerprint of a run that died before teardown and is swept.
func TestSetupAndroidProxyKeepsLiveProxy(t *testing.T) {
	server := caServer(t)
	live, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	port := strconv.Itoa(live.Addr().(*net.TCPAddr).Port)
	adb := &fakeProxyADB{reply: func(args []string) (string, error) {
		switch {
		case hasArgs(args, "get-serialno"):
			return "emulator-5554\n", nil
		case hasArgs(args, "settings", "get", "global", "http_proxy"):
			return "127.0.0.1:" + port + "\n", nil
		case hasArgs(args, "reverse", "--list"):
			return "emulator-5554 tcp:" + port + " tcp:48081\n", nil
		case hasArgs(args, "shell") && strings.Contains(strings.Join(args, " "), "curl"):
			return "200", nil
		}
		return "", nil
	}}
	report, err := SetupAndroidProxy(context.Background(), AndroidProxyOptions{
		ADB: "adb", CaidoURL: server.URL, Runner: adb.run, Client: server.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if step := stepInReport(report, "stale_proxy_sweep"); step != nil {
		t.Fatal("sweep ran on a live run's proxy")
	}
}

// The happy path sets the proxy only AFTER Caido proved alive: the
// caido_alive step must precede global_proxy in the report.
func TestSetupAndroidProxyProbesBeforeProxying(t *testing.T) {
	server := caServer(t)
	adb := &fakeProxyADB{reply: func(args []string) (string, error) {
		switch {
		case hasArgs(args, "get-serialno"):
			return "emulator-5554\n", nil
		case hasArgs(args, "shell") && strings.Contains(strings.Join(args, " "), "curl"):
			return "200", nil
		case hasArgs(args, "shell", "sha256sum"):
			return caPEMsha256Hex(testCaidoCA) + "  x\n", nil
		case hasArgs(args, "push"):
			data, err := os.ReadFile(args[len(args)-2])
			if err != nil {
				t.Fatalf("pushed file unreadable: %v", err)
			}
			if string(data) != testCaidoCA {
				t.Fatalf("pushed file is not the fetched CA")
			}
			return "", nil
		}
		return "", nil
	}}
	report, err := SetupAndroidProxy(context.Background(), AndroidProxyOptions{
		ADB: "adb", CaidoURL: server.URL, Runner: adb.run, Client: server.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !report.ProxySet {
		t.Fatalf("healthy path must set the proxy: %+v", report.Steps)
	}
	alive, put := -1, -1
	for i, st := range report.Steps {
		switch st.Step {
		case "caido_alive":
			alive = i
		case "global_proxy":
			put = i
		}
	}
	if alive < 0 || put < 0 || alive > put {
		t.Fatalf("step order wrong (alive=%d put=%d): %+v", alive, put, report.Steps)
	}
}
