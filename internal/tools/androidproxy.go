package tools

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"

	"parrier/internal/android"
	"parrier/internal/caido"
)

// SetupAndroidProxyInput is the setup_android_proxy schema.
type SetupAndroidProxyInput struct {
	Device     string `json:"device,omitempty" jsonschema:"description=Target device serial (default: the only connected adb device)"`
	ListenPort int    `json:"listen_port,omitempty" jsonschema:"description=Device-side proxy port that adb reverse publishes to the host Caido (default 8080)"`
	Teardown   bool   `json:"teardown,omitempty" jsonschema:"description=Remove the reverse socket and clear the device global proxy instead of wiring them up"`
}

// AndroidProxyConfig enables the setup_android_proxy tool. ADB, Runner and
// Client are test seams; production resolves adb from the host and uses the
// default HTTP client.
type AndroidProxyConfig struct {
	Enabled  bool
	CaidoURL string
	ADB      string
	Runner   android.Runner
	Client   *http.Client
}

const (
	// defaultAndroidProxyListenPort is the device-side port adb reverse
	// publishes; the device global proxy points at 127.0.0.1:<that port>.
	defaultAndroidProxyListenPort = 8080
	// caidoCAPath is where Caido serves its own CA as PEM on its listener the
	// proxy and the UI/API share (Caido docs, Android setup).
	caidoCAPath = "/ca.crt"
	// deviceCAPath is where the fetched CA is pushed before installation.
	deviceCAPath = "/data/local/tmp/caido-ca.pem"
	// deviceCACertDir is the Android system trust store the CA lands in.
	deviceCACertDir = "/system/etc/security/cacerts"
	// caPinDir/caPinFile record the CA identity this machine has adopted:
	// ~/.parrier/caido-ca.pin holds the sha256 of the last CA Caido served.
	caPinDir  = ".parrier"
	caPinFile = "caido-ca.pin"
	// caPinChangedNotice is loud on purpose: a new CA means the proxy identity
	// the device trusts is no longer the one recorded for this machine.
	caPinChangedNotice = "caido CA changed — proxy identity differs from the recorded pin"
	// androidProxyStepTimeout bounds one adb step.
	androidProxyStepTimeout = 30 * time.Second
	// androidProxyCATimeout bounds the CA fetch from Caido.
	androidProxyCATimeout = 20 * time.Second
	// maxAndroidProxyCABytes caps the CA body (a CA PEM is ~1-4 KB).
	maxAndroidProxyCABytes = 64 << 10
	// androidProxyTextLimit bounds one step's surfaced output.
	androidProxyTextLimit = 200
)

// androidCAInstallScript installs the pushed CA as a *system* cert on a rooted
// device: Android 7+ ignores user certs for app traffic. The read-only cacerts
// dir is shadowed with a tmpfs, the stock certs restored, then ours added as
// $1.0, where $1 is the cert's OpenSSL subject_hash_old. On Android 14+ (API
// 34+), system trust anchors also live in the Conscrypt APEX store, which is
// shadowed the same way and best-effort propagated into zygote mount
// namespaces. $1 is passed positionally so the hash is never interpolated into
// the script body.
const androidCAInstallScript = `set -e
D=/system/etc/security/cacerts
mkdir -p /data/local/tmp/cacerts-copy
cp $D/* /data/local/tmp/cacerts-copy/ 2>/dev/null || true
mount -t tmpfs tmpfs $D
cp /data/local/tmp/cacerts-copy/* $D/ 2>/dev/null || true
cp /data/local/tmp/caido-ca.pem $D/$1.0
chown root:root $D/*
chmod 644 $D/*
chcon u:object_r:system_file:s0 $D/* 2>/dev/null || true
A=/apex/com.android.conscrypt/cacerts
if [ -d $A ]; then
  mkdir -p /data/local/tmp/apex-cacerts-copy
  cp /data/local/tmp/cacerts-copy/* /data/local/tmp/apex-cacerts-copy/ 2>/dev/null || true
  cp $A/* /data/local/tmp/apex-cacerts-copy/ 2>/dev/null || true
  mount -t tmpfs tmpfs $A
  cp /data/local/tmp/apex-cacerts-copy/* $A/ 2>/dev/null || true
  cp /data/local/tmp/caido-ca.pem $A/$1.0
  chown root:root $A/*
  chmod 644 $A/*
  chcon u:object_r:system_security_cacerts_file:s0 $A $A/* 2>/dev/null || chcon u:object_r:system_file:s0 $A $A/* 2>/dev/null || true
  if command -v nsenter >/dev/null 2>&1 && command -v pidof >/dev/null 2>&1; then
    for name in zygote zygote64; do
      for pid in $(pidof $name 2>/dev/null || true); do
        nsenter --mount=/proc/$pid/ns/mnt -- sh -c "mount -t tmpfs tmpfs $A && { cp /data/local/tmp/apex-cacerts-copy/* $A/ 2>/dev/null || true; } && cp /data/local/tmp/caido-ca.pem $A/$1.0 && chown root:root $A/* && chmod 644 $A/* && { chcon u:object_r:system_security_cacerts_file:s0 $A $A/* 2>/dev/null || chcon u:object_r:system_file:s0 $A $A/* 2>/dev/null || true; }" 2>/dev/null || true
      done
    done
  fi
fi
`

// androidProxyVerifyStatus values. "skipped" means the device has no curl, so
// the path could not be exercised at all; the reference treats that as
// unverified rather than failed so a working reverse+proxy is not sunk by a
// missing test binary.
const (
	proxyVerifyOK      = "ok"
	proxyVerifyFailed  = "failed"
	proxyVerifySkipped = "skipped"
)

// caPin* are the adoption states of ~/.parrier/caido-ca.pin. "adopted" is the
// first run on a machine, "matched" the silent steady state, "changed" a CA
// whose identity differs from the recorded one (reported loudly, then adopted).
const (
	caPinAdopted     = "adopted"
	caPinMatched     = "matched"
	caPinChanged     = "changed"
	caPinUnavailable = "unavailable"
)

// AndroidProxyStep is one best-effort step of the wiring sequence.
type AndroidProxyStep struct {
	Step   string `json:"step"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// AndroidProxyVerify is the end-to-end HTTPS-through-the-proxy check.
type AndroidProxyVerify struct {
	Status   string `json:"status"`
	Reason   string `json:"reason,omitempty"`
	HTTPCode string `json:"http_code,omitempty"`
}

// AndroidProxyReport is the setup_android_proxy result, and the summary the
// start-of-run pre-flight reports.
type AndroidProxyReport struct {
	Success     bool   `json:"success"`
	Device      string `json:"device,omitempty"`
	CaidoPort   int    `json:"caido_port"`
	ListenPort  int    `json:"listen_port"`
	ProxySet    bool   `json:"proxy_set"`
	CAInstalled bool   `json:"ca_installed"`
	CAHashName  string `json:"ca_hash_name,omitempty"`
	// CAFetchedSHA256 is the identity of the CA Caido served this call.
	CAFetchedSHA256 string `json:"ca_fetched_sha256,omitempty"`
	// CAInstalledSHA256 is the hash read back from the device system store.
	CAInstalledSHA256 string `json:"ca_installed_sha256,omitempty"`
	// CAMatch reports whether the installed cert is byte-identical to the
	// served one. False is reported, never fatal: the install already happened.
	CAMatch bool `json:"ca_match"`
	// CAPin is the pin adoption state (adopted/matched/changed/unavailable).
	CAPin string `json:"ca_pin,omitempty"`
	// CAPinNotice carries the loud line when the CA identity changed.
	CAPinNotice string             `json:"ca_pin_notice,omitempty"`
	Verify      AndroidProxyVerify `json:"verify"`
	Teardown    bool               `json:"teardown,omitempty"`
	Error       string             `json:"error,omitempty"`
	Message     string             `json:"message,omitempty"`
	Steps       []AndroidProxyStep `json:"steps"`
}

// FailureReason names what went wrong, for a one-line notice.
func (r *AndroidProxyReport) FailureReason() string {
	if r == nil {
		return "no report"
	}
	if r.Error != "" {
		return r.Error
	}
	if r.Verify.Status == proxyVerifyFailed {
		return "verify: " + firstNonEmpty(r.Verify.Reason, r.Verify.HTTPCode, "failed")
	}
	// ca_root is only a best-effort step (an already-root device fails `adb root`
	// and still installs the cert), so it is reported last.
	for _, skipRoot := range []bool{true, false} {
		for _, step := range r.Steps {
			if step.OK || (skipRoot && step.Step == "ca_root") {
				continue
			}
			if step.Detail != "" {
				return step.Step + ": " + step.Detail
			}
			return step.Step + " failed"
		}
	}
	return "unverified"
}

// AndroidProxyOptions is the seam the tool fills from the host; tests inject a
// fake android.Runner and http.Client.
type AndroidProxyOptions struct {
	ADB        string
	Device     string
	ListenPort int
	CaidoURL   string
	// Package names the target app for test-rig reconciliation: iptables
	// redirects a previous run may have installed carry a hard-coded uid that
	// silently stops matching after a reinstall. Empty disables the step.
	Package  string
	Teardown bool
	Runner   android.Runner
	Client   *http.Client
	Timeout  time.Duration
}

func newAndroidProxyTools(cfg AndroidProxyConfig) ([]tool.InvokableTool, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	setup, err := utils.InferTool("setup_android_proxy",
		"Wire an Android device's traffic into the host Caido proxy and trust its CA. One call does the whole capture path, best-effort, in order: `adb reverse tcp:<listen_port> tcp:<caido port>` (device loopback -> the adb host's loopback; NOT 10.0.2.2), `settings put global http_proxy 127.0.0.1:<listen_port>`, install Caido's CA as a SYSTEM cert (fetched from <caido-url>/ca.crt, pushed to /data/local/tmp, then shadow-mounted into /system/etc/security/cacerts under its OpenSSL subject_hash_old filename; root required), and an end-to-end HTTPS check through the proxy. The Caido port comes from PARRIER_CAIDO_URL or the run's Caido sidecar URL and must be reachable on the adb host's loopback. Every step is attempted and reported with its own error; the JSON result is the truth, never a fabricated success. Set teardown=true to remove the reverse socket and clear the global proxy. After this, read traffic with proxy_list_requests / proxy_view_request and replay with proxy_repeat_request; a pinned app shows nothing until the frida SSL-pinning bypass runs.",
		func(ctx context.Context, in *SetupAndroidProxyInput) (string, error) {
			return runSetupAndroidProxy(ctx, cfg, in), nil
		})
	if err != nil {
		return nil, err
	}
	return []tool.InvokableTool{setup}, nil
}

func runSetupAndroidProxy(ctx context.Context, cfg AndroidProxyConfig, in *SetupAndroidProxyInput) string {
	if in == nil {
		in = &SetupAndroidProxyInput{}
	}
	adbPath := strings.TrimSpace(cfg.ADB)
	if adbPath == "" {
		path, err := android.LocateADB(nil, nil)
		if err != nil {
			data, _ := json.MarshalIndent(map[string]any{"success": false, "error": err.Error()}, "", "  ")
			return string(data)
		}
		adbPath = path
	}
	device := firstNonEmpty(in.Device, os.Getenv("PARRIER_ANDROID_DEVICE"))
	report, err := SetupAndroidProxy(ctx, AndroidProxyOptions{
		ADB: adbPath, Device: device, ListenPort: in.ListenPort,
		CaidoURL: cfg.CaidoURL, Teardown: in.Teardown,
		Runner: cfg.Runner, Client: cfg.Client,
	})
	if err != nil {
		data, _ := json.MarshalIndent(map[string]any{
			"success": false, "device": device, "error": err.Error(),
		}, "", "  ")
		return string(data)
	}
	data, _ := json.MarshalIndent(report, "", "  ")
	return string(data)
}

// SetupAndroidProxy performs the reference sequence (reverse, device global
// proxy, system CA, end-to-end verify) or its teardown, and reports every step.
func SetupAndroidProxy(ctx context.Context, opts AndroidProxyOptions) (*AndroidProxyReport, error) {
	if strings.TrimSpace(opts.ADB) == "" {
		return nil, android.ErrADBNotFound
	}
	if opts.Runner == nil {
		opts.Runner = android.ExecRunner
	}
	if opts.Timeout <= 0 {
		opts.Timeout = androidProxyStepTimeout
	}
	if opts.ListenPort <= 0 {
		opts.ListenPort = defaultAndroidProxyListenPort
	}
	port, err := caidoPort(opts.CaidoURL)
	if err != nil {
		return nil, err
	}
	device := firstNonEmpty(opts.Device, os.Getenv("PARRIER_ANDROID_DEVICE"))
	a := proxyADB{path: opts.ADB, run: opts.Runner, timeout: opts.Timeout}
	report := &AndroidProxyReport{
		Device: device, CaidoPort: port,
		ListenPort: opts.ListenPort, Teardown: opts.Teardown,
		Verify: AndroidProxyVerify{Status: proxyVerifySkipped},
	}
	// Recover adbd before mutating anything, but never kill the shared adb
	// server. A persistent failure stops before reverse/proxy/mount changes.
	serial, err := android.RecoverDevice(ctx, android.RecoverOptions{
		ADB: opts.ADB, Device: device, Runner: opts.Runner, Timeout: opts.Timeout,
	})
	if err != nil {
		return nil, err
	}
	report.Device = serial
	if opts.Teardown {
		return teardownAndroidProxy(ctx, a, opts, report), nil
	}
	// A previous run that died before its teardown leaves the device pointing
	// at a loopback proxy whose reverse socket is gone — every app offline
	// until someone finds the setting. Clear it before wiring a fresh one.
	sweepStaleDeviceProxy(ctx, a, report)

	if pkg := strings.TrimSpace(opts.Package); pkg != "" {
		reconcileRigRedirects(ctx, a, report, pkg)
	}

	// Reverse: device:listen_port -> host 127.0.0.1:<caido port>.
	reverse := fmt.Sprintf("tcp:%d", opts.ListenPort)
	_, reverseErr := a.do(ctx, adbArgs(report.Device,
		"reverse", reverse, fmt.Sprintf("tcp:%d", port))...)
	reverseOK := reverseErr == nil
	report.Steps = append(report.Steps, AndroidProxyStep{
		Step: "reverse", OK: reverseOK, Detail: androidProxyText(reverseErr),
	})

	// Caido must be alive BEFORE the device is pointed at anything: fetch its
	// CA now (the same bytes the install step will push). A Caido that cannot
	// serve /ca.crt is a proxy the device would be pointed at blind — the
	// contamination bug — and a reverse whose far end is dead is exactly that.
	// This is host-side, so a device without curl is never blocked.
	caPEM, caErr := fetchCaidoCA(ctx, opts)
	report.Steps = append(report.Steps, AndroidProxyStep{
		Step: "caido_alive", OK: caErr == nil, Detail: androidProxyText(caErr),
	})
	if reverseOK && caErr == nil {
		// Point the app at the reversed proxy only with a live far end.
		_, proxyErr := a.do(ctx, adbArgs(report.Device,
			"shell", "settings", "put", "global", "http_proxy", fmt.Sprintf("127.0.0.1:%d", opts.ListenPort))...)
		report.ProxySet = proxyErr == nil
		report.Steps = append(report.Steps, AndroidProxyStep{
			Step: "global_proxy", OK: report.ProxySet, Detail: androidProxyText(proxyErr),
		})
	} else {
		report.Steps = append(report.Steps, AndroidProxyStep{
			Step:   "global_proxy",
			Detail: "reverse or Caido is dead — device proxy NOT set (no contamination)",
		})
	}

	report.CAInstalled = installAndroidSystemCA(ctx, a, opts, report, caPEM)

	// Verify HTTPS end-to-end THROUGH the proxy (curl -x, not the settings
	// proxy): a 2xx/3xx proves reverse + proxy + CA work together.
	verifyCmd := fmt.Sprintf(
		"curl -s -x 127.0.0.1:%d -m 10 -o /dev/null -w %%{http_code} https://example.com",
		opts.ListenPort)
	out, verifyErr := a.do(ctx, adbArgs(report.Device, "shell", verifyCmd)...)
	outText := strings.TrimSpace(string(out))
	verifyText := firstNonEmpty(outText, strings.TrimSpace(androidProxyText(verifyErr)))
	code := verifyText
	if len(code) > 16 {
		code = code[:16]
	}
	report.Verify.HTTPCode = code
	switch {
	case verifyErr == nil && isHTTPStatusOK(report.Verify.HTTPCode):
		report.Verify.Status = proxyVerifyOK
	case androidProxyMissingCurl(outText + " " + androidProxyText(verifyErr)):
		report.Verify.Status = proxyVerifySkipped
		report.Verify.Reason = truncateAndroidProxyText("curl is not available on the device: " + verifyText)
	default:
		report.Verify.Status = proxyVerifyFailed
		report.Verify.Reason = truncateAndroidProxyText(firstNonEmpty(verifyText, "no output"))
	}

	// A failed verify means the device is now pointed at a broken capture path
	// (Caido alive but erroring, CA wrong, …) and every app on the device is
	// offline until someone notices — the failure mode that killed Play
	// licensing on a production banking app. Roll the wiring back: a failed capture must
	// not cost the device its connectivity.
	if report.Verify.Status == proxyVerifyFailed {
		for _, key := range androidProxySettingKeys {
			_, _ = a.do(ctx, adbArgs(report.Device, "shell", "settings", "delete", "global", key)...)
		}
		_, _ = a.do(ctx, adbArgs(report.Device, "reverse", "--remove", reverse)...)
		report.ProxySet = false
		report.Steps = append(report.Steps, AndroidProxyStep{
			Step: "rollback", OK: true,
			Detail: "verify failed — device proxy cleared and reverse removed so the device keeps its connectivity",
		})
	}

	report.Success = reverseOK && report.ProxySet
	if report.Verify.Status != proxyVerifySkipped {
		report.Success = report.Success && report.Verify.Status == proxyVerifyOK
	}
	report.Message = "Traffic now routes through Caido. For a pinned app run the Frida SSL-pinning bypass first. " +
		"Read captured requests with proxy_list_requests / proxy_view_request and replay with proxy_repeat_request. " +
		fmt.Sprintf("Reset later with teardown=true (adb shell settings delete global http_proxy && adb reverse --remove %s).", reverse)
	return report, nil
}

// androidProxySettingKeys is the shared decontamination list (android package
// owns it: the CLI's proxy-clear clears the same keys).
var androidProxySettingKeys = android.ProxySettingKeys

// sweepStaleDeviceProxy clears a loopback proxy setting whose adb reverse
// socket no longer exists on this adb server — the fingerprint of a run that
// died before its teardown (crash, SIGKILL, power loss). A setting pointing at
// a LIVE socket belongs to a running run and is left alone; a setting that is
// not loopback:port is not ours and is left alone.
// hostPortAlive probes whether anything on the adb host actually listens on
// the port a stale reverse rule names. `adb reverse --list` proves only that
// the forwarding rule exists — its far end can be long dead (a run that died
// before its teardown), and traffic into a rule with no far end just fails.
func hostPortAlive(port string) bool {
	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+port, time.Second)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// reconcileRigRedirects repairs the iptables redirects a previous run's test
// rig may have installed with a hard-coded uid: after a reinstall the app's
// uid changes and the redirect silently stops matching. Best effort by design
// — the step never fails the proxy wiring, and apps without a rig resolve to
// a no-op detail line.
func reconcileRigRedirects(ctx context.Context, a proxyADB, report *AndroidProxyReport, pkg string) {
	out, err := a.do(ctx, adbArgs(report.Device, "shell", "dumpsys package "+pkg+" 2>/dev/null")...)
	if err != nil {
		report.Steps = append(report.Steps, AndroidProxyStep{Step: "rig_reconcile", OK: true,
			Detail: "skipped: dumpsys package " + pkg + ": " + androidProxyText(err)})
		return
	}
	uid := ""
	for _, line := range strings.Split(string(out), "\n") {
		if i := strings.Index(line, "userId="); i >= 0 {
			if tail := strings.TrimSpace(line[i+len("userId="):]); isASCIIDigits(tail) {
				uid = tail
				break
			}
		}
	}
	if uid == "" {
		report.Steps = append(report.Steps, AndroidProxyStep{Step: "rig_reconcile", OK: true,
			Detail: "skipped: no userId found for " + pkg})
		return
	}
	rulesOut, err := a.do(ctx, adbArgs(report.Device, "shell", "su 0 iptables -t nat -S OUTPUT 2>/dev/null")...)
	if err != nil {
		report.Steps = append(report.Steps, AndroidProxyStep{Step: "rig_reconcile", OK: true,
			Detail: "skipped: iptables -S OUTPUT: " + androidProxyText(err)})
		return
	}
	rigRules, staleRules, correct := 0, 0, 0
	for _, line := range strings.Split(strings.TrimSpace(string(rulesOut)), "\n") {
		line = strings.TrimSpace(line)
		if !strings.Contains(line, "--dport 8899") || !strings.Contains(line, "-j REDIRECT") {
			continue
		}
		rigRules++
		owner := rigRuleOwner(line)
		switch {
		case owner == uid:
			correct++
		case owner != "":
			del := strings.Replace(line, "-A OUTPUT", "-D OUTPUT", 1)
			if _, err := a.do(ctx, adbArgs(report.Device, "shell", "su 0 iptables -t nat "+del)...); err == nil {
				staleRules++
			}
		}
	}
	if rigRules == 0 {
		report.Steps = append(report.Steps, AndroidProxyStep{Step: "rig_reconcile", OK: true,
			Detail: "no rig redirect rules for dport 8899 — nothing to reconcile"})
		return
	}
	if correct == 0 {
		_, _ = a.do(ctx, adbArgs(report.Device, "shell", "su 0 iptables -t nat -I OUTPUT -p tcp -d 127.0.0.1 --dport 8899 -m owner --uid-owner "+uid+" -j REDIRECT --to-ports 8898")...)
	}
	detail := fmt.Sprintf("uid %s: %d stale rule(s) removed", uid, staleRules)
	if correct == 0 {
		detail += ", redirect ensured"
	} else {
		detail += ", redirect already matched"
	}
	report.Steps = append(report.Steps, AndroidProxyStep{Step: "rig_reconcile", OK: true, Detail: detail})
}

// rigRuleOwner extracts the --uid-owner value from an iptables -S rule line.
func rigRuleOwner(line string) string {
	i := strings.Index(line, "--uid-owner ")
	if i < 0 {
		return ""
	}
	tail := strings.TrimSpace(line[i+len("--uid-owner "):])
	if end := strings.IndexAny(tail, " \t"); end >= 0 {
		tail = tail[:end]
	}
	if !isASCIIDigits(tail) {
		return ""
	}
	return tail
}

// isASCIIDigits reports whether s is a non-empty run of ASCII digits.
func isASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func sweepStaleDeviceProxy(ctx context.Context, a proxyADB, report *AndroidProxyReport) {
	out, err := a.do(ctx, adbArgs(report.Device, "shell", "settings", "get", "global", "http_proxy")...)
	if err != nil {
		return // best-effort discovery; the run's own teardown remains the cleaner
	}
	value := strings.TrimSpace(string(out))
	if value == "" || value == "null" || !strings.HasPrefix(value, "127.0.0.1:") {
		return
	}
	port := strings.TrimPrefix(value, "127.0.0.1:")
	list, _ := a.do(ctx, adbArgs(report.Device, "reverse", "--list")...)
	if strings.Contains(string(list), "tcp:"+port) && hostPortAlive(port) {
		return // the socket is alive end to end: a live run owns this proxy
	}
	for _, key := range androidProxySettingKeys {
		_, _ = a.do(ctx, adbArgs(report.Device, "shell", "settings", "delete", "global", key)...)
	}
	report.Steps = append(report.Steps, AndroidProxyStep{
		Step: "stale_proxy_sweep", OK: true,
		Detail: "cleared " + value + " — its reverse socket is gone (left by a dead run)",
	})
}

// teardownAndroidProxy mirrors the reference's cleanup: drop the reverse socket,
// then clear the device global proxy. The installed system cert is left alone;
// it is only reachable through the tmpfs shadow and removing certs from a live
// trust store is not a safe thing to script.
func teardownAndroidProxy(ctx context.Context, a proxyADB, opts AndroidProxyOptions, report *AndroidProxyReport) *AndroidProxyReport {
	reverse := fmt.Sprintf("tcp:%d", report.ListenPort)
	_, reverseErr := a.do(ctx, adbArgs(report.Device, "reverse", "--remove", reverse)...)
	// Idempotent teardown: a run that died before creating the reverse has no
	// listener to remove — "not found" is the desired end state, not a failure.
	if reverseErr != nil && strings.Contains(reverseErr.Error(), "not found") {
		reverseErr = nil
	}
	report.Steps = append(report.Steps, AndroidProxyStep{
		Step: "reverse_remove", OK: reverseErr == nil, Detail: androidProxyText(reverseErr),
	})
	// The proxy lives in BOTH the combined setting and the legacy per-field
	// ones (written by the Android proxy dialog and older tooling); leaving the
	// legacy fields behind keeps the device proxied even with http_proxy null.
	proxyOK := true
	for _, key := range androidProxySettingKeys {
		_, err := a.do(ctx, adbArgs(report.Device, "shell", "settings", "delete", "global", key)...)
		proxyOK = proxyOK && err == nil
		report.Steps = append(report.Steps, AndroidProxyStep{
			Step: "clear_" + key, OK: err == nil, Detail: androidProxyText(err),
		})
	}
	// Best-effort CA removal: recompute the system-store filename from the CA
	// the proxy serves. If Caido is already down the step says so honestly —
	// the cert stays installed and the report reflects it.
	caRemoved := false
	if caPEM, err := fetchCaidoCA(ctx, opts); err == nil {
		if cert, err := parseCACertificate(caPEM); err == nil {
			if hash, err := androidCAHashName(cert); err == nil {
				// Do NOT use `adb root` here: on emulator builds it restarts adbd
				// and drops every dependent tool. su is enough for the cert removal.
				_, rmErr := a.do(ctx, adbArgs(report.Device, "shell", "su", "0", "rm", "-f", "/system/etc/security/cacerts/"+hash)...)
				if rmErr != nil {
					_, rmErr = a.do(ctx, adbArgs(report.Device, "shell", "rm", "-f", "/system/etc/security/cacerts/"+hash)...)
				}
				caRemoved = rmErr == nil
				report.CAHashName = hash
				report.Steps = append(report.Steps, AndroidProxyStep{
					Step: "ca_remove", OK: caRemoved, Detail: hash + " " + androidProxyText(rmErr),
				})
			} else {
				report.Steps = append(report.Steps, AndroidProxyStep{Step: "ca_remove", Detail: "hash: " + err.Error()})
			}
		} else {
			report.Steps = append(report.Steps, AndroidProxyStep{Step: "ca_remove", Detail: "parse: " + err.Error()})
		}
	} else {
		report.Steps = append(report.Steps, AndroidProxyStep{Step: "ca_remove", Detail: "caido unreachable; cert left installed"})
	}
	// Success is the proxy promise: settings cleared and reverse gone. CA
	// removal is best-effort and reported as its own step — the sidecar is
	// often already gone by teardown time, and that must not fail the verb.
	report.Success = reverseErr == nil && proxyOK
	report.Message = "Proxy settings cleared (combined + legacy fields), reverse removed"
	if caRemoved {
		report.Message += ", CA removed from the system store"
	} else {
		report.Message += "; CA not removed — see ca_remove step"
	}
	return report
}

// installAndroidSystemCA fetches Caido's CA, hashes it the way Android looks it
// up, pushes it, and installs it as a system cert. Every failure is recorded on
// the report; the caller keeps going either way.
func installAndroidSystemCA(ctx context.Context, a proxyADB, opts AndroidProxyOptions, report *AndroidProxyReport, prefetched []byte) bool {
	// The install script tries `su 0 sh -c` and then plain `sh -c`. Calling
	// `adb root` first would restart adbd on many emulators and disconnect the
	// very session this setup depends on, without making su more available.
	caPEM := prefetched
	var err error
	if caPEM == nil {
		caPEM, err = fetchCaidoCA(ctx, opts)
	}
	if err != nil {
		report.Steps = append(report.Steps, AndroidProxyStep{Step: "ca_fetch", Detail: err.Error()})
		report.Error = err.Error()
		return false
	}
	// Record the CA's identity for the next run on this machine, before anything
	// can fail: the pin tracks what the proxy actually serves.
	report.CAPin, report.CAFetchedSHA256 = recordCaidoCAPin(caPEM)
	if report.CAPin == caPinChanged {
		report.CAPinNotice = caPinChangedNotice
	}
	cert, err := parseCACertificate(caPEM)
	if err != nil {
		report.Steps = append(report.Steps, AndroidProxyStep{Step: "ca_fetch", Detail: err.Error()})
		report.Error = err.Error()
		return false
	}
	report.Steps = append(report.Steps, AndroidProxyStep{Step: "ca_fetch", OK: true,
		Detail: fmt.Sprintf("%d bytes from %s%s", len(caPEM), caidoBaseURL(opts.CaidoURL), caidoCAPath)})

	hash, err := androidCAHashName(cert)
	if err != nil {
		report.Steps = append(report.Steps, AndroidProxyStep{Step: "ca_hash", Detail: err.Error()})
		report.Error = err.Error()
		return false
	}
	report.CAHashName = hash
	report.Steps = append(report.Steps, AndroidProxyStep{Step: "ca_hash", OK: true, Detail: report.CAHashName})

	local, err := writeAndroidProxyTemp(caPEM)
	if err != nil {
		report.Steps = append(report.Steps, AndroidProxyStep{Step: "ca_push", Detail: err.Error()})
		report.Error = err.Error()
		return false
	}
	defer os.Remove(local)
	_, pushErr := a.do(ctx, adbArgs(report.Device, "push", local, deviceCAPath)...)
	report.Steps = append(report.Steps, AndroidProxyStep{
		Step: "ca_push", OK: pushErr == nil, Detail: androidProxyText(pushErr),
	})
	if pushErr != nil {
		report.Error = "ca push: " + androidProxyText(pushErr)
		return false
	}

	// Try root, then plain sh for devices whose shell is already root.
	var installErr error
	for _, prefix := range []string{"su 0 sh -c", "sh -c"} {
		cmd := prefix + " " + shellQuote(androidCAInstallScript) + " sh " +
			strings.TrimSuffix(report.CAHashName, ".0")
		if _, err := a.do(ctx, adbArgs(report.Device, "shell", cmd)...); err == nil {
			report.Steps = append(report.Steps, AndroidProxyStep{Step: "ca_install", OK: true,
				Detail: "system store: " + deviceCACertDir + "/" + report.CAHashName})
			verifyAndroidCAHash(ctx, a, report)
			return true
		} else {
			installErr = err
		}
	}
	report.Steps = append(report.Steps, AndroidProxyStep{
		Step: "ca_install", Detail: androidProxyText(installErr),
	})
	report.Error = "ca install: " + androidProxyText(installErr) +
		" (system certs need a rooted device/emulator; a non-rooted device has to trust a user CA via a patched network_security_config instead)"
	return false
}

// caPinHome is the home directory the pin lives under; a variable so tests never
// write a real ~/.parrier.
var caPinHome = os.UserHomeDir

// caPEMsha256 is the CA's identity: the bytes Caido served, exactly.
func caPEMsha256(caPEM []byte) string {
	sum := sha256.Sum256(caPEM)
	return fmt.Sprintf("%x", sum)
}

// recordCaidoCAPin adopts the served CA's sha256 into
// ~/.parrier/caido-ca.pin. Adoption, not enforcement: a CA that differs from the
// recorded pin is reported loudly, the pin is rewritten to what is served now,
// and the capture path keeps working. Every IO failure degrades to
// caPinUnavailable — losing the pin must never cost the run.
func recordCaidoCAPin(caPEM []byte) (string, string) {
	sum := caPEMsha256(caPEM)
	home, err := caPinHome()
	if err != nil || strings.TrimSpace(home) == "" {
		return caPinUnavailable, sum
	}
	dir := filepath.Join(home, caPinDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return caPinUnavailable, sum
	}
	path := filepath.Join(dir, caPinFile)
	pinned, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		if os.WriteFile(path, []byte(sum+"\n"), 0o600) != nil {
			return caPinUnavailable, sum
		}
		return caPinAdopted, sum
	}
	if err != nil {
		return caPinUnavailable, sum
	}
	if strings.TrimSpace(string(pinned)) == sum {
		return caPinMatched, sum
	}
	// A failed rewrite keeps the stale pin (so the next run reports it again);
	// the identity still changed, so the status is changed either way.
	_ = os.WriteFile(path, []byte(sum+"\n"), 0o600)
	return caPinChanged, sum
}

// verifyAndroidCAHash reads the installed cert back off the device and compares
// it with what Caido served. Fail-open: a device without sha256sum, or a file
// that differs, is reported and never undoes a working install.
func verifyAndroidCAHash(ctx context.Context, a proxyADB, report *AndroidProxyReport) {
	remote := deviceCACertDir + "/" + report.CAHashName
	out, err := a.do(ctx, adbArgs(report.Device, "shell", "sha256sum "+remote)...)
	if err != nil {
		report.Steps = append(report.Steps, AndroidProxyStep{Step: "ca_verify",
			Detail: "sha256sum " + remote + ": " + androidProxyText(err)})
		return
	}
	report.CAInstalledSHA256 = firstSHA256Field(string(out))
	report.CAMatch = report.CAInstalledSHA256 != "" && report.CAInstalledSHA256 == report.CAFetchedSHA256
	report.Steps = append(report.Steps, AndroidProxyStep{Step: "ca_verify", OK: report.CAMatch,
		Detail: fmt.Sprintf("fetched %s · installed %s",
			report.CAFetchedSHA256, firstNonEmpty(report.CAInstalledSHA256, "unreadable"))})
}

// firstSHA256Field picks the digest out of `sha256sum` output ("<hex>  <path>").
func firstSHA256Field(out string) string {
	for _, field := range strings.Fields(out) {
		if len(field) != 64 {
			continue
		}
		if _, err := hex.DecodeString(field); err == nil {
			return strings.ToLower(field)
		}
	}
	return ""
}

// fetchCaidoCA downloads Caido's CA as served by its own listener.
func fetchCaidoCA(ctx context.Context, opts AndroidProxyOptions) ([]byte, error) {
	client := opts.Client
	if client == nil {
		client = &http.Client{Timeout: androidProxyCATimeout}
	}
	target := caidoBaseURL(opts.CaidoURL) + caidoCAPath
	cctx, cancel := context.WithTimeout(ctx, androidProxyCATimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, fmt.Errorf("CA fetch: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("Caido is not reachable at %s for its CA: %w", caidoBaseURL(opts.CaidoURL), err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAndroidProxyCABytes))
	if err != nil {
		return nil, fmt.Errorf("CA fetch from %s: %w", target, err)
	}
	if resp.StatusCode != http.StatusOK {
		hint := ""
		if resp.StatusCode == http.StatusForbidden {
			hint = caido.HostAllowlistHint(caidoBaseURL(opts.CaidoURL))
		}
		return nil, fmt.Errorf("CA fetch from %s: HTTP %d%s", target, resp.StatusCode, hint)
	}
	if !strings.Contains(string(body), "BEGIN CERTIFICATE") {
		return nil, fmt.Errorf("CA fetch from %s: response is not a PEM certificate", target)
	}
	return body, nil
}

// caidoBaseURL resolves the Caido endpoint the run is configured with; the
// reference resolves Caido's published port at runtime, here the operator's
// PARRIER_CAIDO_URL is that same truth.
func caidoBaseURL(raw string) string {
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	if raw == "" {
		return caido.DefaultURL
	}
	return raw
}

// caidoPort is the port adb reverse targets on the HOST loopback (adb reverse
// forwards to the adb server's host, so the Caido URL has to name a port that is
// reachable there — the reference's published container port).
func caidoPort(raw string) (int, error) {
	base := caidoBaseURL(raw)
	parsed, err := url.Parse(base)
	if err != nil || parsed.Host == "" {
		return 0, fmt.Errorf("invalid Caido URL %q", base)
	}
	if port := parsed.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n <= 0 || n > 65535 {
			return 0, fmt.Errorf("invalid Caido port %q in %q", port, base)
		}
		return n, nil
	}
	if parsed.Scheme == "https" {
		return 443, nil
	}
	return 80, nil
}

// parseCACertificate parses the PEM body Caido serves on /ca.crt.
func parseCACertificate(body []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(body)
	if block == nil {
		return nil, errors.New("CA is not PEM: no certificate block found")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("CA is not a parseable certificate: %w", err)
	}
	return cert, nil
}

// androidCAHashName is the filename Android's TrustedCertificateStore looks the
// cert up by: the 8-hex-digit OpenSSL `subject_hash_old` plus ".0". That hash is
// MD5 over the certificate's DER-encoded subject Name, read as a little-endian
// uint32 — no openssl binary and no canonical re-encoding involved, which is
// exactly what `openssl x509 -subject_hash_old` prints.
func androidCAHashName(cert *x509.Certificate) (string, error) {
	if cert == nil || len(cert.RawSubject) == 0 {
		return "", errors.New("certificate has no subject")
	}
	sum := md5.Sum(cert.RawSubject)
	hash := uint32(sum[0]) | uint32(sum[1])<<8 | uint32(sum[2])<<16 | uint32(sum[3])<<24
	return fmt.Sprintf("%08x.0", hash), nil
}

// isHTTPStatusOK reports whether code is a 2xx/3xx HTTP status.
func isHTTPStatusOK(code string) bool {
	n, err := strconv.Atoi(code)
	return err == nil && n >= 200 && n < 400
}

// androidProxyMissingCurl matches a device without curl, which cannot verify at
// all; that is unverified, not failed.
func androidProxyMissingCurl(output string) bool {
	lower := strings.ToLower(output)
	for _, marker := range []string{"not found", "no such", "inaccessible", "not executable"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// writeAndroidProxyTemp stages the CA PEM on the host for `adb push`.
func writeAndroidProxyTemp(caPEM []byte) (string, error) {
	f, err := os.CreateTemp("", "caido-ca-*.pem")
	if err != nil {
		return "", fmt.Errorf("staging the CA: %w", err)
	}
	if _, err := f.Write(caPEM); err != nil {
		f.Close()
		os.Remove(f.Name())
		return "", fmt.Errorf("staging the CA: %w", err)
	}
	if err := f.Close(); err != nil {
		os.Remove(f.Name())
		return "", fmt.Errorf("staging the CA: %w", err)
	}
	return f.Name(), nil
}

// shellQuote wraps one token so the DEVICE shell (adb re-parses `adb shell`
// args) sees it verbatim.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// androidProxyText bounds one step's error text.
func androidProxyText(err error) string {
	if err == nil {
		return ""
	}
	return truncateAndroidProxyText(err.Error())
}

func truncateAndroidProxyText(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= androidProxyTextLimit {
		return s
	}
	return s[:androidProxyTextLimit]
}

// proxyADB runs one host adb call under the per-call timeout.
type proxyADB struct {
	path    string
	run     android.Runner
	timeout time.Duration
}

func (a proxyADB) do(ctx context.Context, args ...string) ([]byte, error) {
	cctx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()
	out, err := a.run(cctx, a.path, args...)
	if err != nil {
		if errors.Is(cctx.Err(), context.DeadlineExceeded) {
			return out, fmt.Errorf("adb %s timed out after %s", strings.Join(args, " "), a.timeout)
		}
		return out, err
	}
	return out, nil
}
