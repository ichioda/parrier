package android

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"parrier/internal/frida"
)

func TestRecoverDeviceReconnectsOfflineAndWaitsForBoot(t *testing.T) {
	states := 0
	reconnected := false
	runner := func(_ context.Context, _ string, args ...string) ([]byte, error) {
		line := strings.Join(args, " ")
		switch {
		case strings.Contains(line, "reconnect offline"):
			reconnected = true
			return nil, nil
		case strings.Contains(line, "get-state"):
			states++
			if states == 1 {
				return []byte("offline\n"), nil
			}
			return []byte("device\n"), nil
		case strings.Contains(line, "sys.boot_completed"):
			return []byte("1\n"), nil
		default:
			return nil, errors.New("unexpected adb call: " + line)
		}
	}
	serial, err := RecoverDevice(context.Background(), RecoverOptions{
		ADB: "adb", Device: "emulator-5554", Runner: runner,
		Timeout: time.Second, ReadyTimeout: time.Second, Poll: time.Millisecond,
	})
	if err != nil || serial != "emulator-5554" {
		t.Fatalf("serial=%q err=%v", serial, err)
	}
	if !reconnected {
		t.Fatal("offline device was not reconnected")
	}
}

func TestRecoverDeviceTCPUsesConnectNotKillServer(t *testing.T) {
	connected := false
	states := 0
	runner := func(_ context.Context, _ string, args ...string) ([]byte, error) {
		line := strings.Join(args, " ")
		if strings.Contains(line, "kill-server") {
			t.Fatal("recovery must not kill the shared adb server")
		}
		switch {
		case strings.HasPrefix(line, "connect "):
			connected = true
			return []byte("connected\n"), nil
		case strings.Contains(line, "get-state"):
			states++
			if states == 1 {
				return nil, errors.New("device offline")
			}
			return []byte("device\n"), nil
		case strings.Contains(line, "dev.bootcomplete"):
			return []byte("1\n"), nil
		default:
			return nil, errors.New("unexpected adb call: " + line)
		}
	}
	serial, err := RecoverDevice(context.Background(), RecoverOptions{
		ADB: "adb", Device: "127.0.0.1:5555", Runner: runner,
		ReadyTimeout: time.Second, Poll: time.Millisecond,
	})
	if err != nil || serial != "127.0.0.1:5555" || !connected {
		t.Fatalf("serial=%q connected=%v err=%v", serial, connected, err)
	}
}

func TestRecoverDevicePersistentOfflineFailsHonestly(t *testing.T) {
	runner := func(_ context.Context, _ string, args ...string) ([]byte, error) {
		line := strings.Join(args, " ")
		if strings.Contains(line, "kill-server") {
			t.Fatal("recovery must not kill the shared adb server")
		}
		if strings.Contains(line, "get-state") {
			return []byte("offline\n"), nil
		}
		return nil, nil
	}
	_, err := RecoverDevice(context.Background(), RecoverOptions{
		ADB: "adb", Device: "emulator-5554", Runner: runner,
		Timeout: 2 * time.Millisecond, ReadyTimeout: 15 * time.Millisecond, Poll: time.Millisecond,
	})
	if err == nil || !strings.Contains(err.Error(), "did not reach a booted device") {
		t.Fatalf("persistent offline must fail honestly, got %v", err)
	}
}

// EnsureFridaServer is the existing re-entry point after a dropped session:
// it recovers adbd first, then replaces any server it cannot prove with a
// fresh pinned launch — an unproven state is no longer reported as healthy.
func TestEnsureFridaServerRecoversADBThenRestartsUnprovenServer(t *testing.T) {
	fake := &fridaFakeADB{
		root: "0", arch: "x86_64", deviceVersion: frida.ServerVersion, binaryMtime: 1000,
		liveStat: liveStatLine(4999, 1000), uptime: "1709.07", now: 1000000,
	}
	states := 0
	reconnected := false
	runner := func(ctx context.Context, name string, args ...string) ([]byte, error) {
		line := strings.Join(args, " ")
		switch {
		case strings.Contains(line, "reconnect offline"):
			reconnected = true
			return nil, nil
		case strings.Contains(line, "get-state"):
			states++
			if states == 1 {
				return []byte("offline\n"), nil
			}
			return []byte("device\n"), nil
		default:
			return fake.run(ctx, name, args...)
		}
	}
	report, err := EnsureFridaServer(context.Background(), FridaOptions{
		ADB: "adb", Runner: runner, HostVersion: pinnedHostVersion,
		Fetch: func(context.Context, string) ([]byte, error) { t.Fatal("must not download"); return nil, nil },
		Ping:  func(context.Context) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if !reconnected || !strings.HasPrefix(report.Action, "restarted") {
		t.Fatalf("reconnected=%v report=%+v", reconnected, report)
	}
	if fake.launches != 1 {
		t.Fatalf("unproven server after recovery must be replaced: launches=%d", fake.launches)
	}
	if len(fake.killed) != 1 || !strings.Contains(fake.killed[0], "pkill -f "+fridaServerPath) {
		t.Fatalf("kill must stay scoped to the pinned path pattern: kills=%v", fake.killed)
	}
}
