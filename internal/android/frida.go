package android

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"parrier/internal/frida"
)

const (
	// fridaServerPath is where frida-server is installed on the device.
	fridaServerPath = "/data/local/tmp/frida-server"
	// fridaLaunchPolls is how many 1.5s rounds we wait for a launched server
	// to answer RPC before declaring the launch failed.
	fridaLaunchPolls = 10
	// fridaDownloadTimeout bounds the release-asset download.
	fridaDownloadTimeout = 5 * time.Minute
	// maxFridaAssetBytes caps the compressed asset (real size ~32 MB).
	maxFridaAssetBytes = 128 << 20
	// userHZ is the fixed tick rate of /proc/<pid>/stat starttime on Linux.
	// /proc always reports clock ticks in USER_HZ (100), independent of the
	// kernel's internal HZ.
	userHZ = 100
)

// FridaReport.Action values. "restarted" always carries a parenthesised reason
// (which server was replaced and why) so an operator can see the mismatch.
const (
	fridaAlreadyRunning = "already-running"
	fridaStarted        = "started"
	fridaRestarted      = "restarted"
	fridaInstalled      = "installed-and-started"
)

// ErrFridaChecksum means the downloaded frida-server asset did not match the
// pinned sha256 and was therefore never pushed to the device.
var ErrFridaChecksum = errors.New("frida-server download failed sha256 verification")

// fridaAsset is one pinned release artifact: the compressed GitHub release
// asset and the sha256 GitHub publishes for it.
type fridaAsset struct {
	name   string
	sha256 string
}

// fridaAssets pins frida-server assets for frida.ServerVersion. These are the
// GitHub release asset digests for 17.10.1, the version matching the host
// `frida` python module. Bump the version and every digest together.
var fridaAssets = map[string]fridaAsset{
	"x86_64": {"frida-server-" + frida.ServerVersion + "-android-x86_64.xz", "9e37483706bab8ae58a0f04ab5bff88e49a71dfc52952c8399d8403e87178115"},
	"x86":    {"frida-server-" + frida.ServerVersion + "-android-x86.xz", "0820d8ba165d9e019caf4e97ff4839f622176ef7b99babbdb7a3338fc9f7ba3b"},
	"arm64":  {"frida-server-" + frida.ServerVersion + "-android-arm64.xz", "d03c696410e609e849abcccc24018673a1a9bff4b8a0c547a2ef33458f6d72ef"},
	"arm":    {"frida-server-" + frida.ServerVersion + "-android-arm.xz", "b0c6eeb486c15309a69d13699ec7291adc2e170d0c6ca0e4331c3a7262ca47a1"},
}

// FridaReport is the outcome of EnsureFridaServer.
type FridaReport struct {
	OK      bool   `json:"ok"`
	Serial  string `json:"serial"`
	Arch    string `json:"arch"`
	Version string `json:"version"`
	Path    string `json:"path"`
	Action  string `json:"action"` // already-running | started | restarted (...) | installed-and-started
}

// FridaOptions configures EnsureFridaServer. Zero values mean the real host.
type FridaOptions struct {
	ADB     string        // resolved adb path (see LocateADB)
	Device  string        // target serial; "" picks the first online device
	Runner  Runner        // nil uses ExecRunner
	Timeout time.Duration // per adb call; <=0 uses DefaultTimeout
	// Fetch downloads one release asset. Nil uses net/http.
	Fetch func(ctx context.Context, url string) ([]byte, error)
	// Decompress expands an .xz file into a binary file. Nil uses python lzma.
	Decompress func(ctx context.Context, xzPath, outPath string) error
	// Ping probes the running server. Nil uses frida.CheckServer.
	Ping func(ctx context.Context) error
	// HostVersion reports the host frida python module version. Nil uses
	// frida.HostVersion; tests inject. A mismatch with ServerVersion is a
	// hard error before any device mutation.
	HostVersion func(ctx context.Context) (string, error)
	// Sleep waits between launch polls and reports whether ctx survived.
	Sleep func(ctx context.Context, d time.Duration) bool
}

// fridaAssetFor maps a device ABI to the pinned frida-server asset.
func fridaAssetFor(abi string) (string, fridaAsset, error) {
	arch := ""
	switch abi {
	case "x86_64":
		arch = "x86_64"
	case "x86":
		arch = "x86"
	case "arm64-v8a", "arm64":
		arch = "arm64"
	case "armeabi-v7a", "armeabi", "arm":
		arch = "arm"
	default:
		return "", fridaAsset{}, fmt.Errorf("unsupported device ABI %q (frida-server ships x86, x86_64, arm, arm64)", abi)
	}
	asset, ok := fridaAssets[arch]
	if !ok {
		return "", fridaAsset{}, fmt.Errorf("no pinned frida-server asset for arch %q", arch)
	}
	return arch, asset, nil
}

func fridaAssetURL(asset fridaAsset) string {
	return "https://github.com/frida/frida/releases/download/" + frida.ServerVersion + "/" + asset.name
}

// parseFridaVersion pulls a version out of `frida-server --version` output,
// which may be bare ("17.5.1") or prefixed ("Frida 17.5.1").
func parseFridaVersion(out string) string {
	for _, field := range strings.Fields(out) {
		field = strings.TrimPrefix(field, "v")
		if len(field) > 0 && field[0] >= '0' && field[0] <= '9' && strings.Contains(field, ".") {
			return field
		}
	}
	return ""
}

// EnsureFridaServer makes frida-server on the device match frida.ServerVersion
// and answer RPC. Idempotent: a running matching server is left alone. A pushed
// binary is only installed after its pinned sha256 verified.
func EnsureFridaServer(ctx context.Context, opts FridaOptions) (*FridaReport, error) {
	if strings.TrimSpace(opts.ADB) == "" {
		return nil, ErrADBNotFound
	}
	if opts.Runner == nil {
		opts.Runner = ExecRunner
	}
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultTimeout
	}
	if opts.Fetch == nil {
		opts.Fetch = httpGet
	}
	if opts.Decompress == nil {
		opts.Decompress = pythonDecompress
	}
	if opts.Ping == nil {
		opts.Ping = frida.CheckServer
	}
	if opts.Sleep == nil {
		opts.Sleep = sleepCtx
	}
	a := &adb{path: opts.ADB, run: opts.Runner, timeout: opts.Timeout}

	// The host module and the device server must match EXACTLY: a host frida
	// python module newer or older than frida-server makes every spawn fail
	// with cryptic linker aborts while the server itself pings healthy — the
	// "frida often fails" trap. Checked before anything touches the device.
	hostVersion := opts.HostVersion
	if hostVersion == nil {
		hostVersion = frida.HostVersion
	}
	if v, err := hostVersion(ctx); err == nil && v != frida.ServerVersion {
		return nil, fmt.Errorf("host frida python module is %s but the pinned frida-server is %s — spawns would fail with linker errors: pip install frida==%s and retry", v, frida.ServerVersion, frida.ServerVersion)
	}

	serial, err := RecoverDevice(ctx, RecoverOptions{
		ADB: opts.ADB, Device: opts.Device, Runner: opts.Runner, Timeout: opts.Timeout,
	})
	if err != nil {
		return nil, err
	}
	if out, err := a.do(ctx, "-s", serial, "shell", "su", "0", "id", "-u"); err != nil || strings.TrimSpace(string(out)) != "0" {
		return nil, fmt.Errorf("device %s is not rooted: `su 0 id -u` did not return 0 (frida-server needs root)", serial)
	}
	abi, err := fridaDeviceABI(ctx, a, serial)
	if err != nil {
		return nil, err
	}
	arch, asset, err := fridaAssetFor(abi)
	if err != nil {
		return nil, err
	}
	report := &FridaReport{Serial: serial, Arch: arch, Version: frida.ServerVersion, Path: fridaServerPath}

	// Validate the running server, not just the file on disk: a manually started
	// server of another version keeps serving from its own mappings and breaks
	// every spawn with frida-agent linker aborts.
	binaryVersion := fridaDeviceVersion(ctx, a, serial)
	alive := false
	if binaryVersion == frida.ServerVersion {
		alive = opts.Ping(ctx) == nil
	}
	mtime := fridaBinaryMtime(ctx, a, serial)
	lives := fridaLiveServers(ctx, a, serial)
	action, reason := fridaDecide(frida.ServerVersion, binaryVersion, lives, mtime, alive)
	if reason != "" {
		report.Action = action + " (" + reason + ")"
	} else {
		report.Action = action
	}

	if action == fridaAlreadyRunning {
		report.OK = true
		return report, nil
	}

	if action == fridaStarted || action == fridaRestarted {
		killFridaServer(ctx, a, serial, lives)
		if err := launchFridaServer(ctx, a, serial); err != nil {
			return nil, err
		}
		if err := waitFridaServer(ctx, opts.Ping, opts.Sleep); err != nil {
			return nil, fmt.Errorf("frida-server %s is installed but did not answer after launch: %w", frida.ServerVersion, err)
		}
		if err := fridaVerifyRestart(ctx, a, serial); err != nil {
			return nil, err
		}
		report.OK = true
		return report, nil
	}

	downloadCtx, cancel := context.WithTimeout(ctx, fridaDownloadTimeout)
	defer cancel()
	assetURL := fridaAssetURL(asset)
	body, err := opts.Fetch(downloadCtx, assetURL)
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", assetURL, err)
	}
	sum := sha256.Sum256(body)
	if got := hex.EncodeToString(sum[:]); got != asset.sha256 {
		return nil, fmt.Errorf("%w: %s sha256 %s, pinned %s", ErrFridaChecksum, asset.name, got, asset.sha256)
	}

	tmpDir, err := os.MkdirTemp("", "parrier-frida-server")
	if err != nil {
		return nil, fmt.Errorf("create frida staging directory: %w", err)
	}
	defer os.RemoveAll(tmpDir)
	xzPath := filepath.Join(tmpDir, asset.name)
	binPath := filepath.Join(tmpDir, strings.TrimSuffix(asset.name, ".xz"))
	if err := os.WriteFile(xzPath, body, 0o600); err != nil {
		return nil, fmt.Errorf("stage frida-server download: %w", err)
	}
	if err := opts.Decompress(ctx, xzPath, binPath); err != nil {
		return nil, fmt.Errorf("decompress %s: %w", asset.name, err)
	}

	// A running server holds the old binary open; stop it before replacing.
	killFridaServer(ctx, a, serial, lives)
	if _, err := a.do(ctx, "-s", serial, "push", binPath, fridaServerPath); err != nil {
		return nil, fmt.Errorf("push frida-server to %s: %w", fridaServerPath, err)
	}
	if _, err := a.do(ctx, "-s", serial, "shell", "chmod", "755", fridaServerPath); err != nil {
		return nil, fmt.Errorf("chmod frida-server: %w", err)
	}
	if err := launchFridaServer(ctx, a, serial); err != nil {
		return nil, err
	}
	if err := waitFridaServer(ctx, opts.Ping, opts.Sleep); err != nil {
		return nil, fmt.Errorf("frida-server %s was installed but did not answer: %w", frida.ServerVersion, err)
	}
	report.OK = true
	return report, nil
}

// fridaDevice picks the requested serial, else the first online device.
func fridaDevice(ctx context.Context, a *adb, want string) (string, error) {
	out, err := a.do(ctx, "devices", "-l")
	if err != nil {
		return "", err
	}
	devices := ParseDevices(string(out))
	if len(devices) == 0 {
		return "", ErrNoDevices
	}
	want = deviceFromEnv(want)
	if want != "" {
		for _, d := range devices {
			if d.Serial == want {
				if !d.Online() {
					return "", fmt.Errorf("device %s is %s; reconnect it first", want, d.State)
				}
				return want, nil
			}
		}
		return "", fmt.Errorf("device %q not found; available: %s", want, strings.Join(serials(devices), ", "))
	}
	for _, d := range devices {
		if d.Online() {
			return d.Serial, nil
		}
	}
	return "", ErrNoDevices
}

func fridaDeviceABI(ctx context.Context, a *adb, serial string) (string, error) {
	out, err := a.do(ctx, "-s", serial, "shell", "getprop", "ro.product.cpu.abi")
	if err != nil {
		return "", err
	}
	abi := strings.TrimSpace(string(out))
	if abi != "" {
		return abi, nil
	}
	out, err = a.do(ctx, "-s", serial, "shell", "getprop", "ro.product.cpu.abilist")
	if err != nil {
		return "", err
	}
	if fields := strings.Split(strings.TrimSpace(string(out)), ","); len(fields) > 0 {
		abi = strings.TrimSpace(fields[0])
	}
	if abi == "" {
		return "", fmt.Errorf("device %s did not report a CPU ABI", serial)
	}
	return abi, nil
}

func fridaDeviceVersion(ctx context.Context, a *adb, serial string) string {
	return fridaBinaryVersion(ctx, a, serial, fridaServerPath)
}

// fridaBinaryVersion runs one on-device binary with --version. It reports the
// *file's* version, never the running server's.
func fridaBinaryVersion(ctx context.Context, a *adb, serial, path string) string {
	out, err := a.do(ctx, "-s", serial, "shell", "su", "0", path, "--version")
	if err != nil {
		return ""
	}
	return parseFridaVersion(string(out))
}

// fridaLive is one running frida-server process as seen through /proc.
//
// Frida cannot tell us a live server's version: the python API exposes no
// server-version call (device.query_system_parameters() reports os/arch/
// platform/api-level/access only, verified against frida 17.10.1), and the only
// in-band version is Frida.version inside an injected agent, which needs a
// spawn/attach — and an Android server only spawns apps, so probing that way
// would inject into an operator's app on every ensure. So a live server is
// judged by identity instead: the executable its process started from, and
// whether that process started before the pinned binary was written.
type fridaLive struct {
	PID       int
	Exe       string // readlink /proc/<pid>/exe, "" when unreadable
	Version   string // the exe's own --version when the file still exists
	StartUnix int64  // process start on the device clock, 0 when unreadable
}

// stale explains why this process cannot be running the pinned binary, or ""
// when it provably is. An unreadable mtime degrades to the exe identity check:
// a file cannot be rewritten while a process maps it as its executable, so a
// matching exe path is already strong evidence.
func (l fridaLive) stale(mtime int64) string {
	where := "pid " + strconv.Itoa(l.PID)
	switch {
	case l.Exe == "":
		return where + ": executable unreadable"
	case l.Exe == fridaServerPath:
		// The pinned path, so only staleness is left to check.
	case strings.TrimSuffix(l.Exe, " (deleted)") == fridaServerPath:
		return where + ": " + fridaServerPath + " was replaced while running"
	default:
		return where + ": exe " + l.Exe + fridaVersionNote(l.Version)
	}
	if l.StartUnix <= 0 {
		return where + ": start time unreadable"
	}
	if mtime > 0 && l.StartUnix < mtime {
		return where + ": started before " + fridaServerPath + " was written"
	}
	return ""
}

func fridaVersionNote(version string) string {
	if version == "" {
		return ""
	}
	return " (v" + version + ")"
}

// fridaStale returns the reason for the first live server that is not the
// pinned binary, or "" when none is stale (including when none is visible).
func fridaStale(lives []fridaLive, mtime int64) string {
	for _, live := range lives {
		if why := live.stale(mtime); why != "" {
			return why
		}
	}
	return ""
}

// fridaDecide picks what EnsureFridaServer does and why. Pure: everything it
// reads is passed in, so the whole decision matrix is unit-testable.
//
// alive is whether the running server answered the frida USB handshake; it says
// nothing about which version is answering, which is exactly the bug this
// function exists to fix.
func fridaDecide(pinned, binaryVersion string, lives []fridaLive, mtime int64, alive bool) (action, reason string) {
	if binaryVersion != pinned {
		// The on-device binary is wrong or missing: reinstall it.
		return fridaInstalled, ""
	}
	if why := fridaStale(lives, mtime); why != "" {
		// A live process that is not the pinned binary keeps serving until it is
		// killed, no matter what is on disk or what RPC answers.
		return fridaRestarted, why + ", pinned " + pinned
	}
	if len(lives) == 0 {
		if alive {
			// Something answers RPC but no frida-server process is visible, so the
			// live version cannot be proven — and a stale adb forward makes a dead
			// port answer at dial level, which is exactly how a dead server gets
			// reported as running. Never claim a match: restart the pinned binary
			// and verify. The kill is not blind — only the pinned path pattern is
			// pkilled, so a renamed operator server survives it.
			return fridaRestarted, "live server pid not identifiable, pinned " + pinned
		}
		return fridaStarted, ""
	}
	if alive {
		return fridaAlreadyRunning, ""
	}
	return fridaRestarted, "live server pid " + strconv.Itoa(lives[0].PID) + " did not answer, pinned " + pinned
}

// fridaLiveServers lists visible frida-server processes. A manually started
// server is the usual source of a version mismatch, so this looks for any
// process named like frida-server, not only pidof's exact answer.
func fridaLiveServers(ctx context.Context, a *adb, serial string) []fridaLive {
	var lives []fridaLive
	for _, pid := range fridaServerPIDs(ctx, a, serial) {
		live := fridaLive{PID: pid}
		if out, err := a.do(ctx, "-s", serial, "shell", "su", "0", "readlink", "/proc/"+strconv.Itoa(pid)+"/exe"); err == nil {
			live.Exe = strings.TrimSpace(string(out))
		}
		live.StartUnix = fridaProcessStart(ctx, a, serial, pid)
		if live.Exe != "" && strings.TrimSuffix(live.Exe, " (deleted)") != fridaServerPath {
			// Only worth running when the path differs: that is the stale copy.
			live.Version = fridaBinaryVersion(ctx, a, serial, strings.TrimSuffix(live.Exe, " (deleted)"))
		}
		lives = append(lives, live)
	}
	return lives
}

// fridaServerPIDs finds running frida-server pids: pidof first, then a ps scan
// for a renamed or relocated server that pidof would miss.
func fridaServerPIDs(ctx context.Context, a *adb, serial string) []int {
	if out, err := a.do(ctx, "-s", serial, "shell", "su", "0", "pidof", "frida-server"); err == nil {
		if pids := parsePIDs(string(out)); len(pids) > 0 {
			return pids
		}
	}
	out, err := a.do(ctx, "-s", serial, "shell", "su", "0", "ps", "-A")
	if err != nil {
		return nil
	}
	var pids []int
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if !strings.Contains(strings.ToLower(fields[len(fields)-1]), "frida-server") {
			continue
		}
		if pid, err := strconv.Atoi(fields[1]); err == nil {
			pids = append(pids, pid)
		}
	}
	return pids
}

func parsePIDs(out string) []int {
	var pids []int
	for _, field := range strings.Fields(out) {
		if pid, err := strconv.Atoi(field); err == nil && pid > 0 {
			pids = append(pids, pid)
		}
	}
	return pids
}

// fridaProcessStart reports one process's start time on the device's own clock,
// so it is directly comparable to a device file mtime (no host clock skew).
func fridaProcessStart(ctx context.Context, a *adb, serial string, pid int) int64 {
	out, err := a.do(ctx, "-s", serial, "shell", "su", "0", "cat", "/proc/"+strconv.Itoa(pid)+"/stat", "/proc/uptime")
	if err != nil {
		return 0
	}
	lines := strings.SplitN(strings.TrimSpace(string(out)), "\n", 2)
	if len(lines) != 2 {
		return 0
	}
	uptimeFields := strings.Fields(lines[1])
	if len(uptimeFields) == 0 {
		return 0
	}
	uptime, err := strconv.ParseFloat(uptimeFields[0], 64)
	if err != nil {
		return 0
	}
	nowOut, err := a.do(ctx, "-s", serial, "shell", "su", "0", "date", "+%s")
	if err != nil {
		return 0
	}
	now, err := strconv.ParseInt(strings.TrimSpace(string(nowOut)), 10, 64)
	if err != nil {
		return 0
	}
	return fridaProcStart(lines[0], uptime, now)
}

// fridaProcStart converts /proc/<pid>/stat field 22 (starttime in USER_HZ
// ticks since boot) into a device-clock epoch.
func fridaProcStart(stat string, uptime float64, now int64) int64 {
	end := strings.LastIndexByte(stat, ')')
	if end < 0 {
		return 0
	}
	// After the comm field the fields are space separated and field 3 is the
	// state, so starttime (field 22) is index 19.
	fields := strings.Fields(stat[end+1:])
	if len(fields) < 20 {
		return 0
	}
	ticks, err := strconv.ParseInt(fields[19], 10, 64)
	if err != nil || ticks < 0 {
		return 0
	}
	return now - int64(uptime) + ticks/userHZ
}

// fridaBinaryMtime is the pinned binary's mtime on the device clock, 0 when
// unknown. A process started before it was written is a stale server.
func fridaBinaryMtime(ctx context.Context, a *adb, serial string) int64 {
	out, err := a.do(ctx, "-s", serial, "shell", "su", "0", "stat", "-c", "%Y", fridaServerPath)
	if err != nil {
		return 0
	}
	mtime, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	if err != nil {
		return 0
	}
	return mtime
}

// killFridaServer stops every running server: by pid where the probe found one,
// and by pattern for a server that answers RPC but hides from /proc. pkill -f
// matches the path prefix, so servers launched from copies beside the pinned
// path (frida-server-17.5.1) die too.
func killFridaServer(ctx context.Context, a *adb, serial string, lives []fridaLive) {
	for _, live := range lives {
		_, _ = a.do(ctx, "-s", serial, "shell", "su", "0", "kill", "-9", strconv.Itoa(live.PID))
	}
	_, _ = a.do(ctx, "-s", serial, "shell", "su", "0", "pkill", "-f", fridaServerPath)
}

// fridaVerifyRestart re-probes after a restart: nothing live may still be a
// different binary. A survivor means the kill did not land and the stale
// version is still the one serving.
func fridaVerifyRestart(ctx context.Context, a *adb, serial string) error {
	if why := fridaStale(fridaLiveServers(ctx, a, serial), fridaBinaryMtime(ctx, a, serial)); why != "" {
		return fmt.Errorf("a stale frida-server is still live after restart (%s); kill it manually", why)
	}
	return nil
}

// launchFridaServer backgrounds the server inside the device shell. The pty
// can tear down before adb reports success, so a deadline is not fatal; the
// caller confirms liveness by polling RPC.
func launchFridaServer(ctx context.Context, a *adb, serial string) error {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	command := "nohup su 0 " + fridaServerPath + " >/dev/null 2>&1 &"
	_, err := a.run(cctx, a.path, "-s", serial, "shell", command)
	if err != nil && cctx.Err() == nil {
		return fmt.Errorf("launch frida-server: %w", err)
	}
	return nil
}

func waitFridaServer(ctx context.Context, ping func(context.Context) error, sleep func(context.Context, time.Duration) bool) error {
	var last error
	for attempt := 0; attempt < fridaLaunchPolls; attempt++ {
		if err := ping(ctx); err == nil {
			return nil
		} else {
			last = err
		}
		if attempt+1 < fridaLaunchPolls && !sleep(ctx, 1500*time.Millisecond) {
			return ctx.Err()
		}
	}
	if last == nil {
		last = errors.New("no response")
	}
	return last
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func httpGet(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxFridaAssetBytes))
	if err != nil {
		return nil, err
	}
	if len(body) == 0 {
		return nil, fmt.Errorf("empty response from %s", url)
	}
	return body, nil
}

// pythonDecompress expands the .xz asset with python's stdlib lzma. Go has no
// xz decoder and adding a dependency for one call is not worth it.
func pythonDecompress(ctx context.Context, xzPath, outPath string) error {
	python, err := frida.LocatePython(nil, nil)
	if err != nil {
		return err
	}
	code := "import lzma,sys; open(sys.argv[2],'wb').write(lzma.open(sys.argv[1],'rb').read())"
	out, err := exec.CommandContext(ctx, python, "-c", code, xzPath, outPath).CombinedOutput()
	if err != nil {
		if msg := strings.TrimSpace(string(out)); msg != "" {
			return fmt.Errorf("%w: %s", err, trimFirstLine(msg))
		}
		return err
	}
	return nil
}

func trimFirstLine(text string) string {
	if idx := strings.IndexAny(text, "\r\n"); idx >= 0 {
		text = text[:idx]
	}
	if len(text) > 300 {
		text = text[:300]
	}
	return strings.TrimSpace(text)
}
