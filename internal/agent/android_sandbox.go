package agent

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"time"

	"parrier/internal/android"
	"parrier/internal/events"
	"parrier/internal/sandbox"
	"parrier/internal/tools"
)

const (
	// androidSandboxImagePrefix names the lab image family: adb/frida/jadx/apktool.
	androidSandboxImagePrefix = "parrier-lab"
	// androidSandboxImage is the lab image. The stock image has none of those
	// tools. The operator builds it with `parrier.ps1 build-lab`; Parrier never
	// builds images itself.
	androidSandboxImage = androidSandboxImagePrefix + ":local"
	// stockSandboxImagePrefix matches every published sandbox tag, so a
	// version bump still counts as "stock" for the android swap.
	stockSandboxImagePrefix = sandbox.ImageRepo + ":"
	// parrierSandboxImage is the stock image plus extra wordlists
	// (containers/Dockerfile.sandbox), built by `parrier.ps1 build`. Non-android
	// runs on the stock image swap to it when present.
	parrierSandboxImage = "parrier-sandbox:local"
	// dockerProbeTimeout bounds the one-off image lookup so a wedged daemon
	// cannot stall the run.
	dockerProbeTimeout = 5 * time.Second
	// fridaPreflightTimeout bounds automatic frida-server provisioning: a cold
	// pinned download plus push and launch, without letting a wedged adb or a
	// dead device stall the run before the first model call.
	fridaPreflightTimeout = 90 * time.Second
	// androidProxyPreflightTimeout bounds the automatic proxy/CA wiring: the CA
	// fetch plus a system cert write on the device is slower than frida.
	androidProxyPreflightTimeout = 120 * time.Second
	// androidProxyTeardownTimeout bounds the end-of-run proxy unwiring: a
	// handful of adb calls plus, at most, one CA fetch.
	androidProxyTeardownTimeout = 30 * time.Second
)

// androidSandboxPlan is the sandbox image resolved for one run.
type androidSandboxPlan struct {
	Image   string
	Swapped bool
}

// isAndroidTarget reports whether the target runs against a device.
func isAndroidTarget(targetType string) bool {
	return targetType == "android_app" || targetType == "android_app_dynamic"
}

// isStockSandboxImage reports whether image is the published default. An empty
// image counts: sandbox.New substitutes the stock tag.
func isStockSandboxImage(image string) bool {
	image = strings.TrimSpace(image)
	return image == "" || strings.HasPrefix(image, stockSandboxImagePrefix)
}

// resolveAndroidSandbox decides the image for a run. Android targets swap the
// stock image for the lab image when the proxy lets Parrier inspect it (probe).
// An operator-named image always wins, and probe runs only when the swap is
// otherwise eligible, so non-android runs never pay for a docker inspect.
func resolveAndroidSandbox(image string, imageExplicit, androidTarget bool, probe func() bool) androidSandboxPlan {
	plan := androidSandboxPlan{Image: image}
	if !androidTarget || imageExplicit || !isStockSandboxImage(image) || probe == nil {
		return plan
	}
	if probe() {
		plan.Image = androidSandboxImage
		plan.Swapped = true
	}
	return plan
}

// resolveWordlistSandbox swaps a stock, operator-unnamed image for the
// SecLists sandbox when present. Runs after resolveAndroidSandbox: a lab swap
// already carries the lists, so a swapped plan is left alone.
func resolveWordlistSandbox(plan androidSandboxPlan, imageExplicit bool, probe func() bool) androidSandboxPlan {
	if plan.Swapped || imageExplicit || !isStockSandboxImage(plan.Image) || probe == nil || !probe() {
		return plan
	}
	plan.Image = parrierSandboxImage
	return plan
}

// androidSandboxEnv hands an android run's sandboxes the adb server the engine
// itself uses (ADB_SERVER_SOCKET, honoured by both adb and frida), so adb and the
// frida CLI in the lab image reach the operator's device. Other target types
// get no device access.
func androidSandboxEnv(targetType string, getenv func(string) string) []string {
	if !isAndroidTarget(targetType) {
		return nil
	}
	if sock := strings.TrimSpace(getenv("ADB_SERVER_SOCKET")); sock != "" {
		return []string{"ADB_SERVER_SOCKET=" + sock}
	}
	return nil
}

// androidSandboxNotice is the transcript line for a swap; empty when the run's
// image is unchanged so operators only see it when something happened.
func androidSandboxNotice(plan androidSandboxPlan) string {
	if !plan.Swapped {
		return ""
	}
	return "android run: sandbox image " + plan.Image
}

// androidSandboxMissingNotice is the transcript line for a probe-eligible
// android run whose lab image is absent: silent fallback to the stock image
// would otherwise surface later as "jadx: command not found". Empty for
// explicit image choices (the operator picked it) and non-android runs.
func androidSandboxMissingNotice(image string, imageExplicit, androidTarget bool) string {
	if !androidTarget || imageExplicit || !isStockSandboxImage(image) {
		return ""
	}
	return "android run: lab image " + androidSandboxImage + " not found — using stock sandbox (apk_inspect + apk_decompile/jadx/apktool + adb/radare2/objdump/readelf/strings + host-side pull_apk + frida_* + hermes_decompile are available; build optional lab extras like objection/apksigner/zipalign with parrier.ps1 / parrier.sh build-lab). do NOT apt/pip-install inside exec_command (stock sandbox has locked apt and a 64M /tmp)"
}

// androidTargetPackage extracts the package from an android:// target for
// device-state reconciliation (rig iptables redirects key on the app's uid);
// empty for every other target shape.
func androidTargetPackage(target string) string {
	t := strings.TrimSpace(target)
	if !strings.HasPrefix(t, "android://") {
		return ""
	}
	return strings.TrimPrefix(t, "android://")
}

// androidProxyPreflightNotice wires the device into Caido before the first
// model call and returns the transcript line. Fail-open: an error is reported,
// never fatal, because setup_android_proxy remains available mid-run.
func androidProxyPreflightNotice(ctx context.Context, setup func(context.Context) (*tools.AndroidProxyReport, error)) string {
	callCtx, cancel := context.WithTimeout(ctx, androidProxyPreflightTimeout)
	defer cancel()
	report, err := setup(callCtx)
	if err != nil {
		return "android proxy pre-flight failed: " + err.Error() + " — setup_android_proxy available"
	}
	if report == nil {
		return "android proxy pre-flight failed: no report — setup_android_proxy available"
	}
	return androidProxyPreflightNoticeText(report)
}

// androidProxyPreflightNoticeText renders the one-line outcome of a proxy
// setup report (shared by the pre-flight and any replay of its result).
func androidProxyPreflightNoticeText(report *tools.AndroidProxyReport) string {
	notice := ""
	// A missing system CA leaves HTTPS unreadable even when the reverse and the
	// global proxy are up, so it is reported as a failure, not a success.
	if report != nil && report.Success && report.CAInstalled {
		notice = fmt.Sprintf("android proxy pre-flight: reverse tcp:%d · ca %s installed · verify %s",
			report.ListenPort, report.CAHashName, report.Verify.Status)
	} else {
		notice = "android proxy pre-flight failed: " + report.FailureReason() + " — setup_android_proxy available"
	}
	// A CA whose identity changed is loud whatever else happened: the proxy the
	// device trusts is no longer the one recorded for this machine.
	if report.CAPinNotice != "" {
		notice += " · " + report.CAPinNotice
	}
	return notice
}

// androidProxyFinishTeardown unwires what a dynamic run wired: proxy settings
// (combined + legacy), the adb reverse socket, and best-effort the Caido CA.
// Best-effort by design — a dead device or sidecar must never fail the run's
// own result — and the outcome lands in the transcript as a control line.
func androidProxyFinishTeardown(ctx context.Context, opts Options, caidoURL string, setupReport *tools.AndroidProxyReport, emit func(*events.Event)) {
	if opts.ProxyTeardown != nil {
		opts.ProxyTeardown(setupReport)
		return
	}
	callCtx, cancel := context.WithTimeout(ctx, androidProxyTeardownTimeout)
	defer cancel()
	adbPath, err := android.LocateADB(nil, nil)
	if err != nil {
		emit(events.NewAgentMessage("control", "proxy teardown skipped: adb: "+err.Error()))
		return
	}
	teardownOpts := tools.AndroidProxyOptions{ADB: adbPath, Teardown: true}
	if setupReport != nil {
		teardownOpts.Device = setupReport.Device
		teardownOpts.ListenPort = setupReport.ListenPort
		teardownOpts.CaidoURL = caidoURL
	}
	report, err := tools.SetupAndroidProxy(callCtx, teardownOpts)
	if err != nil {
		emit(events.NewAgentMessage("control", "proxy teardown failed: "+err.Error()))
		return
	}
	if report.Success {
		emit(events.NewAgentMessage("control", "proxy teardown: device proxy cleared, reverse removed"))
	} else {
		emit(events.NewAgentMessage("control", "proxy teardown partial: "+report.FailureReason()))
	}
}

// proxyPreflightReady reports whether the dynamic-android proxy pre-flight came
// back green: the reverse socket and device proxy are up and the Caido CA is
// installed. This is the fail-closed gate — a verify that was skipped (no curl
// on the device) still leaves Success true, so a missing test binary does not
// block a correctly wired capture path.
func proxyPreflightReady(report *tools.AndroidProxyReport) bool {
	return report != nil && report.Success && report.CAInstalled
}

// fridaPreflightNotice provisions frida-server on the connected device before
// the first model call and returns the transcript line. Fail-open: an error is
// reported, never fatal, because ensure_frida is the agent's fallback.
func fridaPreflightNotice(ctx context.Context, ensure func(context.Context) (*android.FridaReport, error)) string {
	callCtx, cancel := context.WithTimeout(ctx, fridaPreflightTimeout)
	defer cancel()
	report, err := ensure(callCtx)
	if err == nil && report != nil {
		return "frida pre-flight: " + report.Action + " (" + report.Version + " on " + report.Serial + ")"
	}
	if err != nil {
		return "frida pre-flight failed: " + err.Error() + " — the ensure_frida tool remains available"
	}
	return "frida pre-flight failed: no report — the ensure_frida tool remains available"
}

// androidImagePresent reports whether the lab image exists and the proxy lets
// Parrier inspect it. Missing, unreachable, or not allowlisted is "not present":
// the run keeps the stock image. Parrier never builds the lab image itself.
var androidImagePresent = sync.OnceValue(func() bool {
	ctx, cancel := context.WithTimeout(context.Background(), dockerProbeTimeout)
	defer cancel()
	return dockerRunBundle.inspect(ctx) == nil
})

// wordlistImagePresent is androidImagePresent for parrierSandboxImage.
var wordlistImagePresent = sync.OnceValue(func() bool {
	ctx, cancel := context.WithTimeout(context.Background(), dockerProbeTimeout)
	defer cancel()
	return exec.CommandContext(ctx, "docker", "image", "inspect", parrierSandboxImage).Run() == nil
})

// dockerRunBundle is the seam tests replace: each func runs one docker
// invocation and returns its error.
var dockerRunBundle = struct {
	inspect func(ctx context.Context) error
}{
	inspect: func(ctx context.Context) error {
		return exec.CommandContext(ctx, "docker", "image", "inspect", androidSandboxImage).Run()
	},
}
