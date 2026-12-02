package android

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// fakeADB is an injectable Runner keyed by the joined argv (without the binary).
type fakeADB struct {
	replies map[string]string
	errs    map[string]error
	calls   []string
}

func (f *fakeADB) run(_ context.Context, name string, args ...string) ([]byte, error) {
	key := strings.Join(args, " ")
	f.calls = append(f.calls, name+" "+key)
	if err, ok := f.errs[key]; ok {
		return nil, err
	}
	if out, ok := f.replies[key]; ok {
		return []byte(out), nil
	}
	return nil, fmt.Errorf("fake adb: unexpected call %q", key)
}

func noADB(string) (string, error) { return "", errors.New("executable file not found in $PATH") }

func newEnv(adb *fakeADB) (Env, *bytes.Buffer, *bytes.Buffer) {
	stdout := &bytes.Buffer{}
	stderr := &bytes.Buffer{}
	return Env{
		Getenv:   func(string) string { return "" },
		LookPath: func(string) (string, error) { return "/fake/adb", nil },
		Runner:   adb.run,
		Stdout:   stdout,
		Stderr:   stderr,
	}, stdout, stderr
}

const mixedDevices = `List of devices attached
emulator-5554          device product:sdk_gphone64_x86_64 model:sdk_gphone64_x86_64 device:emu64x transport_id:1
R58M12345              unauthorized usb:1-1 transport_id:2
0123456789ABCDEF       offline transport_id:3
* daemon not running; starting now at tcp:5037
adb server version (41) does not match this client (40)
garbage-line
`

func TestParseDevicesMixedStates(t *testing.T) {
	devices := ParseDevices(mixedDevices)
	if len(devices) != 3 {
		t.Fatalf("want 3 devices, got %d: %+v", len(devices), devices)
	}
	online, unauthorized, offline := devices[0], devices[1], devices[2]
	if online.Serial != "emulator-5554" || online.State != "device" || !online.Online() {
		t.Fatalf("bad online device: %+v", online)
	}
	if online.Model != "sdk_gphone64_x86_64" {
		t.Fatalf("want model from -l extras, got %q", online.Model)
	}
	if online.Hint != "" || online.Packages == nil {
		t.Fatalf("online device should have no hint and an empty package slice: %+v", online)
	}
	if unauthorized.Serial != "R58M12345" || unauthorized.State != "unauthorized" || unauthorized.Online() {
		t.Fatalf("bad unauthorized device: %+v", unauthorized)
	}
	if !strings.Contains(unauthorized.Hint, "RSA prompt") {
		t.Fatalf("unauthorized hint missing: %+v", unauthorized)
	}
	if offline.State != "offline" || offline.Online() || offline.Hint == "" {
		t.Fatalf("bad offline device: %+v", offline)
	}
}

func TestParseDevicesToleratesEmptyAndNoise(t *testing.T) {
	if devices := ParseDevices(""); len(devices) != 0 {
		t.Fatalf("want none, got %+v", devices)
	}
	if devices := ParseDevices("List of devices attached\n"); len(devices) != 0 {
		t.Fatalf("want none, got %+v", devices)
	}
}

func TestParsePackages(t *testing.T) {
	out := "package:com.example.zeta\npackage:com.example.alpha\n\npackage:com.example.zeta\n" +
		"package:com.example.beta\r\nException occurred while executing 'list': java.lang.SecurityException\n"
	packages := ParsePackages(out)
	want := []string{"com.example.alpha", "com.example.beta", "com.example.zeta"}
	if strings.Join(packages, ",") != strings.Join(want, ",") {
		t.Fatalf("want %v, got %v", want, packages)
	}
}

func TestRunADBNotFound(t *testing.T) {
	stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
	code := Run(context.Background(), nil, Env{
		Getenv:   func(string) string { return "" },
		LookPath: noADB,
		Stdout:   stdout,
		Stderr:   stderr,
	})
	if code == 0 {
		t.Fatal("want nonzero exit when adb is missing")
	}
	if want := "adb not found on PATH; install Android platform-tools or set ADB=/path/to/adb"; !strings.Contains(stderr.String(), want) {
		t.Fatalf("want %q in stderr, got %q", want, stderr.String())
	}
}

func TestRunNoDevices(t *testing.T) {
	adb := &fakeADB{replies: map[string]string{"devices -l": "List of devices attached\n"}}
	env, _, stderr := newEnv(adb)
	if code := Run(context.Background(), nil, env); code == 0 {
		t.Fatal("want nonzero exit when no devices are attached")
	}
	if want := "no Android devices/emulators detected"; !strings.Contains(stderr.String(), want) {
		t.Fatalf("want %q in stderr, got %q", want, stderr.String())
	}
}

func TestRunTextListing(t *testing.T) {
	adb := &fakeADB{replies: map[string]string{
		"devices -l": mixedDevices,
		"-s emulator-5554 shell getprop ro.product.model": "Pixel 7\n",
		"-s emulator-5554 shell pm list packages -3":      "package:com.example.beta\npackage:com.example.alpha\n",
	}}
	env, stdout, stderr := newEnv(adb)
	if code := Run(context.Background(), nil, env); code != 0 {
		t.Fatalf("want exit 0, got %d (%s)", code, stderr.String())
	}
	got := stdout.String()
	for _, want := range []string{
		"emulator-5554  Pixel 7  state=device",
		"1. com.example.alpha",
		"2. com.example.beta",
		"R58M12345",
		"unauthorized - accept the RSA prompt on the device",
		"0123456789ABCDEF",
		"offline - the device is not responding",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("want %q in listing:\n%s", want, got)
		}
	}
	// Offline/unauthorized devices must not get a package list.
	if strings.Count(got, "third-party packages") != 1 {
		t.Fatalf("only the online device should list packages:\n%s", got)
	}
}

func TestRunJSONShape(t *testing.T) {
	adb := &fakeADB{
		replies: map[string]string{
			"devices -l": mixedDevices,
			"-s emulator-5554 shell getprop ro.product.model": "Pixel 7\n",
			"-s emulator-5554 shell pm list packages -3":      "package:com.example.beta\npackage:com.example.alpha\n",
		},
		// getprop failure keeps the model label parsed from `adb devices -l`.
		errs: map[string]error{
			"-s emulator-5554 shell getprop ro.product.model": errors.New("getprop failed"),
		},
	}
	env, stdout, stderr := newEnv(adb)
	if code := Run(context.Background(), []string{"--json"}, env); code != 0 {
		t.Fatalf("want exit 0, got %d (%s)", code, stderr.String())
	}
	var report struct {
		ADB     string `json:"adb"`
		Devices []struct {
			Serial   string   `json:"serial"`
			State    string   `json:"state"`
			Model    string   `json:"model"`
			Hint     string   `json:"hint"`
			Packages []string `json:"packages"`
		} `json:"devices"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, stdout.String())
	}
	if report.ADB != "/fake/adb" {
		t.Fatalf("want the resolved adb path, got %q", report.ADB)
	}
	if len(report.Devices) != 3 {
		t.Fatalf("want 3 devices, got %d", len(report.Devices))
	}
	online := report.Devices[0]
	if online.Serial != "emulator-5554" || online.State != "device" {
		t.Fatalf("bad online device: %+v", online)
	}
	if online.Model != "sdk_gphone64_x86_64" {
		t.Fatalf("getprop failure should keep the -l model label, got %q", online.Model)
	}
	if strings.Join(online.Packages, ",") != "com.example.alpha,com.example.beta" {
		t.Fatalf("bad packages: %v", online.Packages)
	}
	if !strings.Contains(report.Devices[1].Hint, "RSA prompt") {
		t.Fatalf("bad unauthorized entry: %+v", report.Devices[1])
	}
	// Offline/unauthorized devices serialize an empty array, not null.
	if !strings.Contains(stdout.String(), `"packages": []`) {
		t.Fatalf("want empty packages array in JSON:\n%s", stdout.String())
	}
}

func TestRunDeviceFilter(t *testing.T) {
	adb := &fakeADB{replies: map[string]string{
		"devices -l": mixedDevices,
		"-s R58M12345 shell getprop ro.product.model": "Pixel 7\n",
	}}
	env, stdout, stderr := newEnv(adb)
	if code := Run(context.Background(), []string{"--device", "R58M12345"}, env); code != 0 {
		t.Fatalf("want exit 0, got %d (%s)", code, stderr.String())
	}
	got := stdout.String()
	if strings.Contains(got, "emulator-5554") || !strings.Contains(got, "R58M12345") {
		t.Fatalf("filter should list only the requested device:\n%s", got)
	}
	for _, call := range adb.calls {
		if strings.Contains(call, "emulator-5554") {
			t.Fatalf("filtered run should not touch other devices: %v", adb.calls)
		}
	}

	env2, _, stderr2 := newEnv(&fakeADB{replies: map[string]string{"devices -l": mixedDevices}})
	if code := Run(context.Background(), []string{"--device", "nope"}, env2); code == 0 {
		t.Fatal("want nonzero exit for an unknown serial")
	}
	if !strings.Contains(stderr2.String(), `device "nope" not found; available: emulator-5554, R58M12345`) {
		t.Fatalf("bad unknown-device error: %q", stderr2.String())
	}
}

func TestDiscoverTimesOut(t *testing.T) {
	slow := func(ctx context.Context, _ string, _ ...string) ([]byte, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	start := time.Now()
	_, err := Discover(context.Background(), Options{ADB: "/fake/adb", Runner: slow, Timeout: 20 * time.Millisecond})
	if err == nil || !strings.Contains(err.Error(), "timed out after 20ms") {
		t.Fatalf("want a timeout error, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("timeout should be bounded, took %s", elapsed)
	}
}

func TestDiscoverPackageCap(t *testing.T) {
	var listing strings.Builder
	for i := 0; i < 5; i++ {
		fmt.Fprintf(&listing, "package:com.example.pkg%d\n", i)
	}
	adb := &fakeADB{replies: map[string]string{
		"devices -l": "emulator-5554 device model:A\n",
		"-s emulator-5554 shell getprop ro.product.model": "A\n",
		"-s emulator-5554 shell pm list packages -3":      listing.String(),
	}}
	report, err := Discover(context.Background(), Options{ADB: "/fake/adb", Runner: adb.run, MaxPackages: 2})
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	d := report.Devices[0]
	if len(d.Packages) != 2 || d.More != 3 {
		t.Fatalf("want 2 listed + 3 more, got %d/%d", len(d.Packages), d.More)
	}
}

func TestDiscoverConnectsConfiguredAddrs(t *testing.T) {
	f := &fakeADB{
		replies: map[string]string{
			"connect host.docker.internal:5555": "connected to host.docker.internal:5555\n",
			"connect 10.0.0.9:5555":             "failed to connect to '10.0.0.9:5555': Connection refused\n",
			"devices -l":                        "List of devices attached\nhost.docker.internal:5555 device model:Pixel transport_id:1\n",
			"-s host.docker.internal:5555 shell getprop ro.product.model": "Pixel\n",
			"-s host.docker.internal:5555 shell pm list packages -3":      "package:a.b\n",
		},
	}
	r, err := Discover(context.Background(), Options{ADB: "adb", Runner: f.run,
		Addrs: []string{"host.docker.internal:5555", "10.0.0.9:5555"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(f.calls) < 3 || f.calls[0] != "adb connect host.docker.internal:5555" || f.calls[1] != "adb connect 10.0.0.9:5555" {
		t.Fatalf("connect must precede listing for each addr: %v", f.calls)
	}
	if len(r.ConnectErrors) != 1 || !strings.Contains(r.ConnectErrors[0], "10.0.0.9:5555") || !strings.Contains(r.ConnectErrors[0], "refused") {
		t.Fatalf("failed addr not surfaced: %v", r.ConnectErrors)
	}
}

func TestDiscoverNoDevicesCopy(t *testing.T) {
	f := &fakeADB{replies: map[string]string{"devices -l": "List of devices attached\n"}}
	_, err := Discover(context.Background(), Options{ADB: "adb", Runner: f.run})
	if !errors.Is(err, ErrNoDevices) || !strings.Contains(err.Error(), "PARRIER_DEVICE_ADDR") || !strings.Contains(err.Error(), "adb tcpip 5555") {
		t.Fatalf("want how-to-enable hint, got %v", err)
	}

	f = &fakeADB{
		replies: map[string]string{"devices -l": "List of devices attached\n"},
		errs:    map[string]error{"connect h:1": errors.New("boom")},
	}
	_, err = Discover(context.Background(), Options{ADB: "adb", Runner: f.run, Addrs: []string{"h:1"}})
	if !errors.Is(err, ErrNoDevices) || !strings.Contains(err.Error(), "h:1: boom") || strings.Contains(err.Error(), "set PARRIER_DEVICE_ADDR") {
		t.Fatalf("want failed addr and reason, got %v", err)
	}
}

func TestAddrsFromEnvInvalid(t *testing.T) {
	_, err := AddrsFromEnv(func(string) string { return "http://x:1" })
	if err == nil {
		t.Fatal("scheme must be rejected")
	}
}
