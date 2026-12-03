package android

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"parrier/internal/frida"
)

func TestFridaAssetForABI(t *testing.T) {
	cases := map[string]string{
		"x86_64": "x86_64", "x86": "x86", "arm64-v8a": "arm64", "armeabi-v7a": "arm",
	}
	for abi, want := range cases {
		arch, asset, err := fridaAssetFor(abi)
		if err != nil || arch != want || !strings.Contains(asset.name, "-android-"+want+".xz") || len(asset.sha256) != 64 {
			t.Fatalf("%s => arch=%q asset=%+v err=%v", abi, arch, asset, err)
		}
	}
	if _, _, err := fridaAssetFor("mips"); err == nil {
		t.Fatal("unknown ABI must be rejected")
	}
}

func TestParseFridaVersion(t *testing.T) {
	cases := map[string]string{
		"17.10.1\n":           "17.10.1",
		"Frida 17.5.1":        "17.5.1",
		"  v17.5.1 ":          "17.5.1",
		"":                    "",
		"not a version line ": "",
	}
	for in, want := range cases {
		if got := parseFridaVersion(in); got != want {
			t.Fatalf("%q => %q, want %q", in, got, want)
		}
	}
}

// fridaFakeADB serves the probe calls and records push/chmod/kill/launch.
type fridaFakeADB struct {
	deviceVersion string
	root          string
	arch          string
	pushedTo      []string
	pushedFrom    []string
	launches      int

	// Live server probe (/proc identity, not version).
	livePIDs     []int
	liveExe      string // readlink /proc/<pid>/exe, "" means unreadable
	liveStat     string // /proc/<pid>/stat line, "" means unreadable
	uptime       string // /proc/uptime
	now          int64  // device clock, `date +%s`
	binaryMtime  int64  // stat -c %Y of the pinned binary, 0 means unknown
	staleVersion string // --version of a live exe outside the pinned path
	killed       []string
	// keepStale leaves the stale process in place after a launch, which models a
	// kill that did not land.
	keepStale bool
	// psOut answers `ps -A` when pidof finds nothing (a renamed server).
	psOut string
}

func (f *fridaFakeADB) run(_ context.Context, _ string, args ...string) ([]byte, error) {
	line := strings.Join(args, " ")
	switch {
	case line == "devices -l":
		return []byte("List of devices attached\nemulator-5554\tdevice\n"), nil
	case strings.Contains(line, "get-state"):
		return []byte("device\n"), nil
	case strings.Contains(line, "sys.boot_completed"):
		return []byte("1\n"), nil
	case strings.Contains(line, "id -u"):
		return []byte(f.root + "\n"), nil
	case strings.Contains(line, "ro.product.cpu.abi"):
		return []byte(f.arch + "\n"), nil
	case strings.Contains(line, "pidof"):
		if len(f.livePIDs) == 0 {
			return nil, errors.New("exit status 1")
		}
		parts := make([]string, len(f.livePIDs))
		for i, pid := range f.livePIDs {
			parts[i] = strconv.Itoa(pid)
		}
		return []byte(strings.Join(parts, " ") + "\n"), nil
	case strings.Contains(line, "ps -A"):
		if f.psOut == "" {
			return nil, errors.New("exit status 1")
		}
		return []byte(f.psOut), nil
	case strings.Contains(line, "readlink"):
		if f.liveExe == "" {
			return nil, errors.New("readlink: permission denied")
		}
		return []byte(f.liveExe + "\n"), nil
	case strings.Contains(line, "cat /proc/"):
		if f.liveStat == "" {
			return nil, errors.New("cat: /proc/4321/stat: No such file or directory")
		}
		return []byte(f.liveStat + "\n" + f.uptime + "\n"), nil
	case strings.Contains(line, "stat -c"):
		if f.binaryMtime == 0 {
			return nil, errors.New("stat: No such file or directory")
		}
		return []byte(strconv.FormatInt(f.binaryMtime, 10) + "\n"), nil
	case strings.Contains(line, "date"):
		return []byte(strconv.FormatInt(f.now, 10) + "\n"), nil
	case strings.Contains(line, "--version"):
		if f.liveExe != "" && f.liveExe != fridaServerPath && strings.Contains(line, f.liveExe) {
			if f.staleVersion == "" {
				return nil, errors.New("no such file")
			}
			return []byte(f.staleVersion + "\n"), nil
		}
		if f.deviceVersion == "" {
			return nil, errors.New("no such file")
		}
		return []byte(f.deviceVersion + "\n"), nil
	case strings.Contains(line, " push "):
		if len(args) >= 2 {
			f.pushedFrom = append(f.pushedFrom, args[len(args)-2])
			f.pushedTo = append(f.pushedTo, args[len(args)-1])
		}
		return nil, nil
	case strings.Contains(line, "chmod"):
		return nil, nil
	case strings.Contains(line, " kill "):
		f.killed = append(f.killed, line)
		return nil, nil
	case strings.Contains(line, "pkill"):
		f.killed = append(f.killed, line)
		return nil, nil
	case strings.Contains(line, "nohup"):
		f.launches++
		if !f.keepStale {
			f.livePIDs = []int{4999}
			f.liveExe = fridaServerPath
		}
		return nil, nil
	}
	return nil, nil
}

// liveStatLine builds a /proc/<pid>/stat line whose starttime is startTicks.
func liveStatLine(pid, startTicks int) string {
	head := strconv.Itoa(pid) + " (frida-server) S 0 0 0 0 -1 4194560 1 0 0 0 5 3 0 0 20 0 1 0 "
	tail := " 1 1 93890884569216 0 0"
	return head + strconv.Itoa(startTicks) + tail
}

func TestEnsureFridaServerAlreadyRunning(t *testing.T) {
	fake := &fridaFakeADB{
		root: "0", arch: "x86_64",
		deviceVersion: frida.ServerVersion, binaryMtime: 1000,
		livePIDs: []int{1234}, liveExe: fridaServerPath, liveStat: liveStatLine(1234, 900),
		uptime: "1709.07", now: 1000000,
	}
	fetches := 0
	report, err := EnsureFridaServer(context.Background(), FridaOptions{
		ADB: "adb", Runner: fake.run, HostVersion: pinnedHostVersion,
		Fetch: func(context.Context, string) ([]byte, error) {
			fetches++
			return nil, errors.New("must not download")
		},
		Ping:  func(context.Context) error { return nil },
		Sleep: func(context.Context, time.Duration) bool { return true },
	})
	if err != nil {
		t.Fatal(err)
	}
	if !report.OK || report.Action != "already-running" || report.Serial != "emulator-5554" {
		t.Fatalf("report=%+v", report)
	}
	if fetches != 0 || len(fake.pushedTo) != 0 || fake.launches != 0 || len(fake.killed) != 0 {
		t.Fatalf("already-running server was reinstalled: fetches=%d pushes=%v launches=%d kills=%v", fetches, fake.pushedTo, fake.launches, fake.killed)
	}
}

// A server that answers RPC but has no visible process cannot be proven: a
// stale adb forward makes dead ports answer at dial level, so the only safe
// action is restart + verify. The kill stays scoped to the pinned path, so a
// renamed operator server is never killed blind.
func TestEnsureFridaServerUnidentifiableLiveServer(t *testing.T) {
	fake := &fridaFakeADB{
		root: "0", arch: "x86_64", deviceVersion: frida.ServerVersion, binaryMtime: 1000,
		// Post-launch identity: the freshly started pid must present a readable
		// /proc start time so fridaVerifyRestart can prove it is the pinned one.
		liveStat: liveStatLine(4999, 1000), uptime: "1709.07", now: 1000000,
	}
	report, err := EnsureFridaServer(context.Background(), FridaOptions{
		ADB: "adb", Runner: fake.run, HostVersion: pinnedHostVersion,
		Fetch: func(context.Context, string) ([]byte, error) { t.Fatal("must not download"); return nil, nil },
		Ping:  func(context.Context) error { return nil },
		Sleep: func(context.Context, time.Duration) bool { return true },
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Action != "restarted (live server pid not identifiable, pinned "+frida.ServerVersion+")" {
		t.Fatalf("report=%+v", report)
	}
	if fake.launches != 1 {
		t.Fatalf("unproven server must be replaced by a fresh launch: launches=%d", fake.launches)
	}
	if len(fake.killed) != 1 || !strings.Contains(fake.killed[0], "pkill -f "+fridaServerPath) {
		t.Fatalf("kill must stay scoped to the pinned path pattern: kills=%v", fake.killed)
	}
}

// The live bug: a manually started 17.5.1 server keeps serving while the
// on-disk binary is already 17.10.1, so "already-running" was a lie.
func TestEnsureFridaServerRestartsStaleLiveServer(t *testing.T) {
	fake := &fridaFakeADB{
		root: "0", arch: "x86_64",
		deviceVersion: frida.ServerVersion, binaryMtime: 1000,
		livePIDs: []int{4321}, liveExe: "/data/local/tmp/frida-server-17.5.1",
		liveStat: liveStatLine(4321, 900), uptime: "1709.07", now: 1000000,
		staleVersion: "17.5.1",
	}
	fetches := 0
	report, err := EnsureFridaServer(context.Background(), FridaOptions{
		ADB: "adb", Runner: fake.run, HostVersion: pinnedHostVersion,
		Fetch: func(context.Context, string) ([]byte, error) {
			fetches++
			return nil, errors.New("must not download")
		},
		Ping:  func(context.Context) error { return nil },
		Sleep: func(context.Context, time.Duration) bool { return true },
	})
	if err != nil {
		t.Fatal(err)
	}
	if !report.OK || !strings.HasPrefix(report.Action, "restarted") {
		t.Fatalf("report=%+v", report)
	}
	for _, want := range []string{"17.5.1", "pid 4321", "pinned " + frida.ServerVersion} {
		if !strings.Contains(report.Action, want) {
			t.Fatalf("action %q does not mention %q", report.Action, want)
		}
	}
	if fetches != 0 || len(fake.pushedTo) != 0 {
		t.Fatalf("a matching binary must not be reinstalled: fetches=%d pushes=%v", fetches, fake.pushedTo)
	}
	if len(fake.killed) == 0 {
		t.Fatal("stale server was not killed")
	}
	if fake.launches != 1 {
		t.Fatalf("launches=%d, want 1", fake.launches)
	}
}

// A kill that does not land must fail the ensure, not report a restart.
func TestEnsureFridaServerFailsWhenStaleServerSurvives(t *testing.T) {
	fake := &fridaFakeADB{
		root: "0", arch: "x86_64",
		deviceVersion: frida.ServerVersion, binaryMtime: 1000,
		livePIDs: []int{4321}, liveExe: "/data/local/tmp/frida-server-17.5.1",
		liveStat: liveStatLine(4321, 900), uptime: "1709.07", now: 1000000,
		staleVersion: "17.5.1", keepStale: true,
	}
	_, err := EnsureFridaServer(context.Background(), FridaOptions{
		ADB: "adb", Runner: fake.run, HostVersion: pinnedHostVersion,
		Fetch: func(context.Context, string) ([]byte, error) { return nil, errors.New("must not download") },
		Ping:  func(context.Context) error { return nil },
		Sleep: func(context.Context, time.Duration) bool { return true },
	})
	if err == nil || !strings.Contains(err.Error(), "still live") {
		t.Fatalf("err=%v", err)
	}
}

func TestEnsureFridaServerInstallsVerifiedBinary(t *testing.T) {
	payload := []byte("fake xz payload")
	sum := sha256.Sum256(payload)
	original, ok := fridaAssets["x86_64"]
	if !ok {
		t.Fatal("missing pinned asset")
	}
	fridaAssets["x86_64"] = fridaAsset{name: original.name, sha256: hex.EncodeToString(sum[:])}
	defer func() { fridaAssets["x86_64"] = original }()

	fake := &fridaFakeADB{root: "0", arch: "x86_64", deviceVersion: ""}
	decompressed := ""
	pings := 0
	report, err := EnsureFridaServer(context.Background(), FridaOptions{
		ADB: "adb", Runner: fake.run, HostVersion: pinnedHostVersion,
		Fetch: func(context.Context, string) ([]byte, error) { return payload, nil },
		Decompress: func(_ context.Context, xzPath, outPath string) error {
			data, err := os.ReadFile(xzPath)
			if err != nil {
				return err
			}
			decompressed = string(data)
			return os.WriteFile(outPath, []byte("frida-server binary"), 0o600)
		},
		Ping: func(context.Context) error {
			pings++
			if pings < 3 {
				return errors.New("server not up yet")
			}
			return nil
		},
		Sleep: func(context.Context, time.Duration) bool { return true },
	})
	if err != nil {
		t.Fatal(err)
	}
	if !report.OK || report.Action != "installed-and-started" || decompressed != string(payload) {
		t.Fatalf("report=%+v decompressed=%q", report, decompressed)
	}
	if len(fake.pushedTo) != 1 || fake.pushedTo[0] != fridaServerPath {
		t.Fatalf("pushes=%v", fake.pushedTo)
	}
	if !strings.HasSuffix(fake.pushedFrom[0], "frida-server-"+frida.ServerVersion+"-android-x86_64") {
		t.Fatalf("pushed local path=%q", fake.pushedFrom[0])
	}
	if fake.launches != 1 || pings < 3 {
		t.Fatalf("launches=%d pings=%d", fake.launches, pings)
	}
}

func TestEnsureFridaServerRejectsBadChecksum(t *testing.T) {
	fake := &fridaFakeADB{root: "0", arch: "x86", deviceVersion: "17.5.1"}
	report, err := EnsureFridaServer(context.Background(), FridaOptions{
		ADB: "adb", Runner: fake.run, HostVersion: pinnedHostVersion,
		Fetch:      func(context.Context, string) ([]byte, error) { return []byte("tampered"), nil },
		Decompress: func(context.Context, string, string) error { t.Fatal("must not decompress"); return nil },
		Ping:       func(context.Context) error { return errors.New("down") },
		Sleep:      func(context.Context, time.Duration) bool { return true },
	})
	if err == nil || !errors.Is(err, ErrFridaChecksum) {
		t.Fatalf("err=%v", err)
	}
	if report != nil || len(fake.pushedTo) != 0 {
		t.Fatalf("tampered binary reached the device: report=%+v pushes=%v", report, fake.pushedTo)
	}
}

func TestEnsureFridaServerRequiresRoot(t *testing.T) {
	fake := &fridaFakeADB{root: "2000", arch: "x86_64"}
	_, err := EnsureFridaServer(context.Background(), FridaOptions{ADB: "adb", Runner: fake.run, HostVersion: pinnedHostVersion})
	if err == nil || !strings.Contains(err.Error(), "not rooted") {
		t.Fatalf("err=%v", err)
	}
}

// TestFridaDecide is the decision matrix: the on-disk binary version combined
// with what the live process looks like decides the action.
func TestFridaDecide(t *testing.T) {
	const pinned = "17.10.1"
	pinnedLive := fridaLive{PID: 1234, Exe: fridaServerPath, StartUnix: 2000}
	cases := []struct {
		name          string
		binaryVersion string
		lives         []fridaLive
		mtime         int64
		alive         bool
		wantAction    string
		wantReason    string // substring; "" means the action carries no reason
	}{
		{name: "old binary on disk", binaryVersion: "17.5.1", mtime: 1000, alive: true,
			wantAction: fridaInstalled},
		{name: "missing binary on disk", binaryVersion: "", alive: true, wantAction: fridaInstalled},
		{name: "pinned, nothing running", binaryVersion: pinned, wantAction: fridaStarted},
		{name: "pinned, answering but no visible pid", binaryVersion: pinned, alive: true,
			wantAction: fridaRestarted, wantReason: "not identifiable"},
		{name: "pinned live server answering", binaryVersion: pinned, lives: []fridaLive{pinnedLive}, mtime: 1000, alive: true,
			wantAction: fridaAlreadyRunning},
		{name: "pinned live server not answering", binaryVersion: pinned, lives: []fridaLive{pinnedLive}, mtime: 1000,
			wantAction: fridaRestarted, wantReason: "did not answer"},
		{name: "pinned live server started after the binary was written", binaryVersion: pinned,
			lives: []fridaLive{{PID: 1234, Exe: fridaServerPath, StartUnix: 1000}}, mtime: 1000, alive: true,
			wantAction: fridaAlreadyRunning},
		{name: "pinned path but older than the binary", binaryVersion: pinned,
			lives: []fridaLive{{PID: 1234, Exe: fridaServerPath, StartUnix: 500}}, mtime: 1000, alive: true,
			wantAction: fridaRestarted, wantReason: "started before"},
		{name: "server from another path", binaryVersion: pinned,
			lives: []fridaLive{{PID: 4321, Exe: "/data/local/tmp/frida-server-17.5.1", Version: "17.5.1", StartUnix: 2000}}, mtime: 1000, alive: true,
			wantAction: fridaRestarted, wantReason: "frida-server-17.5.1 (v17.5.1)"},
		{name: "binary replaced under a running server", binaryVersion: pinned,
			lives: []fridaLive{{PID: 4321, Exe: fridaServerPath + " (deleted)", StartUnix: 2000}}, mtime: 1000, alive: true,
			wantAction: fridaRestarted, wantReason: "replaced while running"},
		{name: "unreadable exe", binaryVersion: pinned,
			lives: []fridaLive{{PID: 4321, StartUnix: 2000}}, mtime: 1000, alive: true,
			wantAction: fridaRestarted, wantReason: "executable unreadable"},
		{name: "unreadable start time", binaryVersion: pinned,
			lives: []fridaLive{{PID: 4321, Exe: fridaServerPath}}, mtime: 1000, alive: true,
			wantAction: fridaRestarted, wantReason: "start time unreadable"},
		{name: "one of two servers is stale", binaryVersion: pinned,
			lives: []fridaLive{pinnedLive, {PID: 4321, Exe: "/data/local/tmp/frida-server-17.5.1", Version: "17.5.1", StartUnix: 2000}}, mtime: 1000, alive: true,
			wantAction: fridaRestarted, wantReason: "pid 4321"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			action, reason := fridaDecide(pinned, tc.binaryVersion, tc.lives, tc.mtime, tc.alive)
			if action != tc.wantAction {
				t.Fatalf("action=%q want %q (reason %q)", action, tc.wantAction, reason)
			}
			if !strings.Contains(reason, tc.wantReason) {
				t.Fatalf("reason=%q want it to contain %q", reason, tc.wantReason)
			}
			if tc.wantReason != "" && !strings.Contains(reason, "pinned") && tc.wantAction == fridaRestarted && tc.alive {
				t.Fatalf("restart reason %q does not name the pinned version", reason)
			}
		})
	}
}

// TestFridaProcStart parses a real /proc/<pid>/stat line captured from an
// Android 12 emulator (pid 1, starttime 2 ticks, uptime 1709.07s).
func TestFridaProcStart(t *testing.T) {
	stat := "1 (init) S 0 0 0 0 -1 1077936384 11231 207038 462 2187 8 443 91 499 20 0 2 0 2 11168129024 979 18446744073709551615 93890883054112 0 0 0 0 0 65536 0 1073779960 0 0 0 17 2 0 0 57 0 0 93890884569216 93890884569712 93890885984256"
	if got := fridaProcStart(stat, 1709.07, 1793415154); got != 1793415154-1709 {
		t.Fatalf("start=%d want %d", got, 1793415154-1709)
	}
	// A comm field with spaces and parentheses must not shift the fields.
	messy := "7 (a b) c) S 0 0 0 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 12500 0 0"
	if got := fridaProcStart(messy, 100, 1000000); got != 1000000-100+125 {
		t.Fatalf("messy start=%d want %d", got, 1000000-100+125)
	}
	if got := fridaProcStart("garbage", 1, 1); got != 0 {
		t.Fatalf("garbage start=%d want 0", got)
	}
}

func TestParsePIDs(t *testing.T) {
	if got := parsePIDs("4321 4322\n"); len(got) != 2 || got[0] != 4321 || got[1] != 4322 {
		t.Fatalf("got %v", got)
	}
	if got := parsePIDs(""); len(got) != 0 {
		t.Fatalf("got %v", got)
	}
	if got := parsePIDs(" 4321 "); len(got) != 1 || got[0] != 4321 {
		t.Fatalf("got %v", got)
	}
}

// A host frida python module that does not match the pinned frida-server makes
// every spawn fail with cryptic linker aborts while the server pings healthy —
// the check must fire BEFORE any device mutation, with the fix in the message.
func TestEnsureFridaServerRejectsHostModuleMismatch(t *testing.T) {
	calls := 0
	_, err := EnsureFridaServer(context.Background(), FridaOptions{
		ADB: "adb",
		HostVersion: func(context.Context) (string, error) {
			calls++
			return "17.2.9", nil
		},
		Runner: func(ctx context.Context, path string, args ...string) ([]byte, error) {
			t.Fatalf("no adb call may run before the host check: %v", args)
			return nil, nil
		},
	})
	if err == nil || !strings.Contains(err.Error(), "pip install frida=="+frida.ServerVersion) {
		t.Fatalf("mismatch error=%v", err)
	}
	if calls != 1 {
		t.Fatalf("host version checked %d times", calls)
	}
}

// pinnedHostVersion keeps tests independent of the frida python module
// installed on the machine running them.
func pinnedHostVersion(context.Context) (string, error) { return frida.ServerVersion, nil }
