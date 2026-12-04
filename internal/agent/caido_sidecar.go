package agent

import (
	"context"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"parrier/internal/caido"
	"parrier/internal/events"
	"parrier/internal/sandbox"
	"parrier/internal/tools"
)

const (
	// caidoSidecarNamePrefix names the per-run Caido container. Docker names
	// allow only [a-zA-Z0-9][a-zA-Z0-9_.-]*, so the run name is slugged.
	caidoSidecarNamePrefix = "parrier-caido-"
	// caidoSidecarPortEnv overrides the host port the sidecar publishes.
	caidoSidecarPortEnv = "PARRIER_CAIDO_SIDECAR_PORT"
	// caidoSidecarHostEnv names how Parrier itself reaches the published port.
	// The container runtime sets host.docker.internal; a host-run Parrier keeps
	// the loopback default.
	caidoSidecarHostEnv = "PARRIER_CAIDO_SIDECAR_HOST"
	// caidoSidecarPortAttempts bounds the bind-race retry when the host port
	// was auto-allocated: another process can take it between probe and docker run.
	caidoSidecarPortAttempts = 3
	// caidoSidecarContainerPort is where caido-cli listens in the container.
	caidoSidecarContainerPort = 48080
	// caidoSidecarCAPath is the CA Caido serves on its listener.
	caidoSidecarCAPath = "/ca.crt"
	// caidoSidecarCA is the CA baked into the sandbox images. Importing it keeps
	// the CA the device trusts identical run to run with no persisted state.
	caidoSidecarCA = "/app/certs/ca.p12"
	// caidoSidecarReadyTimeout bounds the wait for the CA after the container
	// starts: caido-cli bootstraps its project before the endpoint answers.
	caidoSidecarReadyTimeout = 60 * time.Second
	// caidoSidecarPoll is the CA re-check interval.
	caidoSidecarPoll = time.Second
	// caidoSidecarCommandTimeout bounds one docker invocation so a wedged daemon
	// cannot stall the start-of-run pre-flight.
	caidoSidecarCommandTimeout = 30 * time.Second
	// caidoSidecarPullTimeout bounds a first pull of the ~3 GB sandbox image.
	caidoSidecarPullTimeout = 20 * time.Minute
	// caidoSidecarProbeTimeout bounds one CA probe.
	caidoSidecarProbeTimeout = 10 * time.Second
	// maxCaidoSidecarDetail caps a docker error quoted into a notice.
	maxCaidoSidecarDetail = 300
)

// caidoSidecar is the persistent Caido for one run: a container on the host
// loopback the device reaches through `adb reverse`, alive for the whole run
// instead of only inside an ephemeral exec container.
type caidoSidecar struct {
	Name  string
	Image string
	Port  int
	URL   string
	// remove is best-effort and captured at start so Close needs no docker
	// knowledge; tests replace it.
	remove func()
}

// Close removes the container. Idempotent and best-effort: a leaked sidecar is
// cleanup noise, never a run failure.
func (s *caidoSidecar) Close() {
	if s == nil || s.remove == nil {
		return
	}
	s.remove()
}

// caidoSidecarConfig is the docker/HTTP boundary for one sidecar. A zero field
// takes the production default, so tests inject only what they assert on.
type caidoSidecarConfig struct {
	// RunName names the container; unique per run directory.
	RunName string
	// Image is the sandbox image that already carries Caido.
	Image string
	// Port is the host port to publish 48080 on; zero means the default.
	Port int
	// Host is how Parrier reaches the published port; empty means 127.0.0.1.
	Host string
	// Network, Memory and PIDs mirror the sandbox limits, so the docker proxy
	// accepts the create. Empty network keeps Docker's default.
	Network string
	Memory  string
	PIDs    int
	// Docker runs one docker argv (without the "docker" program) and returns its
	// combined output.
	Docker func(ctx context.Context, args ...string) (string, error)
	// Pull makes the image local before the bounded start. Nil skips it;
	// production (Docker nil) sets dockerPullIfMissing, because an implicit pull
	// inside `docker run` outlasts caidoSidecarCommandTimeout and gets killed.
	Pull func(ctx context.Context, image string) error
	// Probe reports whether the CA endpoint answers yet.
	Probe func(ctx context.Context, url string) error
	// Bootstrap readies the started Caido to proxy (project + token). Nil skips
	// it; production sets caidoProjectBootstrap so a live sidecar never serves
	// the proxy with no current project.
	Bootstrap func(ctx context.Context, url string) error
	// Timeout bounds the CA wait; Poll is the re-check interval.
	Timeout time.Duration
	Poll    time.Duration
}

// ensureCaidoSidecar starts the run's Caido and waits for its CA. A stale
// container holding the name (a run killed before cleanup) is replaced: failing
// the pre-flight over a leftover would be worse than the restart's cost.
func ensureCaidoSidecar(ctx context.Context, cfg caidoSidecarConfig) (*caidoSidecar, error) {
	image := strings.TrimSpace(cfg.Image)
	if image == "" {
		return nil, fmt.Errorf("caido sidecar image is required")
	}
	if cfg.Docker == nil {
		cfg.Docker = dockerRunner
		if cfg.Pull == nil {
			cfg.Pull = dockerPullIfMissing
		}
	}
	if cfg.Pull != nil {
		if err := cfg.Pull(ctx, image); err != nil {
			return nil, fmt.Errorf("caido sidecar image: %w", err)
		}
	}
	if cfg.Probe == nil {
		cfg.Probe = caidoCAProbe
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = caidoSidecarReadyTimeout
	}
	if cfg.Poll <= 0 {
		cfg.Poll = caidoSidecarPoll
	}
	// Bound the whole start, not just the CA wait: a wedged daemon on the stale
	// remove or the `docker run` would otherwise stack extra timeouts on top.
	ctx, cancel := context.WithTimeout(ctx, cfg.Timeout+2*caidoSidecarCommandTimeout)
	defer cancel()
	host := strings.TrimSpace(cfg.Host)
	if host == "" {
		host = "127.0.0.1"
	}
	if cfg.PIDs <= 0 {
		cfg.PIDs = 512
	}
	if strings.TrimSpace(cfg.Memory) == "" {
		cfg.Memory = "1g"
	}
	sidecar := &caidoSidecar{
		Name:   caidoSidecarName(cfg.RunName),
		Image:  image,
		remove: func() { removeCaidoSidecar(cfg.Docker, caidoSidecarName(cfg.RunName)) },
	}
	_, _ = cfg.Docker(ctx, "rm", "-f", sidecar.Name)
	// Stale sidecars from crashed or force-killed runs still hold the host
	// port (their cleanup was a defer that never ran). Reap every parrier
	// sidecar that is not this one before racing for the bind.
	reapStaleCaidoSidecars(ctx, cfg.Docker, sidecar.Name)
	// Same hardened shape as a sandbox, so the docker proxy accepts it: caido-cli
	// runs directly instead of through the image's sudo-using entrypoint. The
	// port is published on the host loopback only, where `adb reverse` lands.
	// Each run gets its own host port unless the operator pinned one, so two
	// concurrent runs never race for the same bind. A port lost between probe
	// and docker run is retried with a fresh one; a pinned port fails at once.
	pinned := cfg.Port > 0
	for attempt := 1; ; attempt++ {
		port := cfg.Port
		if !pinned {
			free, err := freeLoopbackPort()
			if err != nil {
				return nil, fmt.Errorf("caido sidecar port: %w", err)
			}
			port = free
		}
		sidecar.Port = port
		sidecar.URL = fmt.Sprintf("http://%s:%d", host, port)
		out, err := cfg.Docker(ctx, caidoSidecarRunArgs(cfg, sidecar, host, image)...)
		if err == nil {
			break
		}
		if pinned || attempt >= caidoSidecarPortAttempts || !caidoPortBindLost(out) {
			return nil, fmt.Errorf("caido sidecar did not start: %w%s", err, caidoSidecarDetail(out))
		}
		_, _ = cfg.Docker(ctx, "rm", "-f", sidecar.Name)
	}
	if err := waitCaidoSidecar(ctx, cfg, sidecar); err != nil {
		sidecar.Close()
		return nil, err
	}
	if cfg.Bootstrap != nil {
		if err := cfg.Bootstrap(ctx, sidecar.URL); err != nil {
			sidecar.Close()
			return nil, fmt.Errorf("caido sidecar not ready to proxy: %w", err)
		}
	}
	return sidecar, nil
}

// caidoProjectBootstrap is the production Bootstrap: connect to the sidecar and
// create/select its project so the proxy can take traffic.
func caidoProjectBootstrap(ctx context.Context, url string) error {
	client, err := caido.New(caido.Config{URL: url})
	if err != nil {
		return err
	}
	return client.Bootstrap(ctx)
}

// caidoPortBindLost reports whether a failed `docker run` lost the host port
// race. Linux daemons say "port is already allocated"; Docker Desktop on
// Windows says "address already in use" or "Only one usage of each socket
// address" (WSAEADDRINUSE). Matching only one of them retries on the wrong error.
func caidoPortBindLost(out string) bool {
	lower := strings.ToLower(out)
	for _, marker := range []string{"port is already allocated", "address already in use", "only one usage of each socket address"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// caidoSidecarRunArgs is the `docker run` argv for one attempt at sidecar.Port.
// Same hardened shape as a sandbox, so the docker proxy accepts it: caido-cli
// runs directly instead of through the image's sudo-using entrypoint. The port
// is published on the host loopback only, where `adb reverse` lands.
func caidoSidecarRunArgs(cfg caidoSidecarConfig, sidecar *caidoSidecar, host, image string) []string {
	args := []string{
		"run", "-d", "--name", sidecar.Name,
		"--label", sandbox.LabelSandbox + "=1",
		"--label", sandbox.LabelRunID + "=" + cfg.RunName,
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--pids-limit", strconv.Itoa(cfg.PIDs),
		"--memory", cfg.Memory,
	}
	if n := strings.TrimSpace(cfg.Network); n != "" {
		args = append(args, "--network", n)
	}
	args = append(args,
		"-p", fmt.Sprintf("127.0.0.1:%d:%d", sidecar.Port, caidoSidecarContainerPort),
		"--entrypoint", "caido-cli",
		image,
		"--listen", fmt.Sprintf("0.0.0.0:%d", caidoSidecarContainerPort),
		"--allow-guests", "--no-logging", "--no-open",
		"--import-ca-cert", caidoSidecarCA, "--import-ca-cert-pass", "",
	)
	// Caido's DNS-rebinding guard answers 403 to a Host header it does not
	// know; IP literals and localhost need no allowance.
	if host != "localhost" && net.ParseIP(host) == nil {
		args = append(args, "--ui-domain", host)
	}
	return args
}

// reapStaleCaidoSidecars removes only STOPPED parrier caido sidecars. A live
// sidecar from another concurrent run must never be killed: `docker ps -aq`
// alone cannot distinguish stale from live, and doing so used to drop the
// other run's proxy. The same-name stale container is handled separately
// before this call; these filters keep cleanup to exited/dead/created ones.
func reapStaleCaidoSidecars(ctx context.Context, docker func(ctx context.Context, args ...string) (string, error), keep string) {
	out, err := docker(ctx, "ps", "-aq",
		"--filter", "name=^"+caidoSidecarNamePrefix,
		"--filter", "status=exited", "--filter", "status=dead", "--filter", "status=created")
	if err != nil {
		return
	}
	for _, name := range strings.Fields(out) {
		if name != keep {
			_, _ = docker(ctx, "rm", "-f", name)
		}
	}
}

// waitCaidoSidecar polls the CA endpoint until it answers or the timeout runs
// out. A container that is up but never serves its CA is a failure, not a slow
// start.
func waitCaidoSidecar(ctx context.Context, cfg caidoSidecarConfig, s *caidoSidecar) error {
	target := s.URL + caidoSidecarCAPath
	ctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	var last error
	for {
		probeCtx, probeCancel := context.WithTimeout(ctx, caidoSidecarProbeTimeout)
		last = cfg.Probe(probeCtx, target)
		probeCancel()
		if last == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("caido sidecar CA never answered at %s within %s: %v", target, cfg.Timeout, last)
		case <-time.After(cfg.Poll):
		}
	}
}

// removeCaidoSidecar drops the container, best-effort: the run is over and a
// failed docker call must not turn the outcome into an error.
func removeCaidoSidecar(docker func(context.Context, ...string) (string, error), name string) {
	ctx, cancel := context.WithTimeout(context.Background(), caidoSidecarCommandTimeout)
	defer cancel()
	_, _ = docker(ctx, "rm", "-f", name)
}

// caidoSidecarName is the container name for one run.
func caidoSidecarName(runName string) string {
	slug := regexp.MustCompile(`[^a-zA-Z0-9_.-]+`).ReplaceAllString(strings.TrimSpace(runName), "-")
	slug = strings.Trim(slug, "-.")
	if slug == "" {
		slug = "run"
	}
	if len(slug) > 32 {
		slug = slug[:32]
	}
	return caidoSidecarNamePrefix + slug
}

// caidoSidecarPortFromEnv parses the explicit port pin. Unset, unparseable or
// out-of-range returns 0: the port is then allocated per run, so concurrent runs
// never race for one fixed host port. An explicit pin is the operator's choice
// and stays fixed (two runs pinned to one port will still collide).
func caidoSidecarPortFromEnv(raw string) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n <= 0 || n > 65535 {
		return 0
	}
	return n
}

// freeLoopbackPort asks the kernel for an unused 127.0.0.1 port. The probe
// listener is closed before docker binds, so a rare race is retried by the caller.
func freeLoopbackPort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

// caidoSidecarDetail quotes docker's output in a notice, bounded.
func caidoSidecarDetail(out string) string {
	out = strings.TrimSpace(out)
	if out == "" {
		return ""
	}
	if len(out) > maxCaidoSidecarDetail {
		out = out[:maxCaidoSidecarDetail] + "..."
	}
	return ": " + out
}

// caidoCAProbe reports whether Caido answers its CA endpoint yet.
func caidoCAProbe(ctx context.Context, url string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d", url, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return err
	}
	if block, _ := pem.Decode(body); block == nil {
		return fmt.Errorf("%s: no PEM certificate in the response", url)
	}
	return nil
}

// dockerRunner is the production docker boundary: one bounded argv, output
// captured so a failure notice can quote docker's own message.
func dockerRunner(ctx context.Context, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, caidoSidecarCommandTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// dockerPullIfMissing pulls image unless it is already local. The installer
// pulls the sandbox image, but a dev build, a prune or a new release can leave
// it missing at run start.
func dockerPullIfMissing(ctx context.Context, image string) error {
	if _, err := dockerRunner(ctx, "image", "inspect", image); err == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, caidoSidecarPullTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", "pull", "-q", image).CombinedOutput()
	if err != nil {
		return fmt.Errorf("docker pull %s: %w%s", image, err, caidoSidecarDetail(strings.TrimSpace(string(out))))
	}
	return nil
}

// androidProxyPreflight starts the per-run Caido when the operator named no
// Caido URL, then wires the device into it. It returns the URL the proxy tools
// must use for this run and the cleanup for the sidecar (nil when nothing was
// started). Fail-open: a sidecar failure is a notice; the proxy tools stay
// disabled exactly as they were before the sidecar existed, and the run goes on.
func androidProxyPreflight(ctx context.Context, opts Options, image, runName string, emit func(*events.Event)) (string, func(), *tools.AndroidProxyReport) {
	caidoURL := strings.TrimSpace(opts.Settings.CaidoURL)
	if caidoURL != "" {
		// An operator-named Caido wins: no container, no port to guess.
		report, err := androidPreflightReportRetry(ctx, opts.proxySetup(caidoURL))
		emit(events.NewAgentMessage("control", androidProxyPreflightNoticeFromReport(report, err)))
		return caidoURL, nil, report
	}
	setup := opts.CaidoSidecar
	if setup == nil {
		setup = func(ctx context.Context, cfg caidoSidecarConfig) (*caidoSidecar, error) {
			cfg.Bootstrap = caidoProjectBootstrap
			return ensureCaidoSidecar(ctx, cfg)
		}
	}
	sidecar, err := setup(ctx, caidoSidecarConfig{
		RunName: runName, Image: image, Port: caidoSidecarPortFromEnv(opts.Env(caidoSidecarPortEnv)),
		Host:    opts.Env(caidoSidecarHostEnv),
		Network: opts.Settings.SandboxNetwork, Memory: opts.Settings.SandboxMemory, PIDs: opts.Settings.SandboxPIDs,
	})
	if err != nil {
		// No Caido means the reverse/CA/verify sequence has nothing to reach:
		// report it once and leave setup_android_proxy as the mid-run fallback
		// (the agent retries the wiring when docker recovers). Caido lives in
		// docker by design — the notice names the daemon/image, never a
		// native-Caido escape hatch.
		hint := "docker: is the daemon running and the sandbox image built?"
		emit(events.NewAgentMessage("control",
			"android proxy pre-flight failed: caido sidecar: "+err.Error()+
				" — setup_android_proxy available; "+hint))
		return "", nil, nil
	}
	emit(events.NewAgentMessage("control", "android run: caido sidecar "+sidecar.Name+" at "+sidecar.URL))
	report, err := androidPreflightReportRetry(ctx, opts.proxySetup(sidecar.URL))
	emit(events.NewAgentMessage("control", androidProxyPreflightNoticeFromReport(report, err)))
	return sidecar.URL, sidecar.Close, report
}

// androidPreflightReport runs one best-effort proxy setup call and keeps both
// the report and the call error: the report is what the end-of-run teardown
// replays against, the error is what the notice shows when there is no report.
func androidPreflightReport(ctx context.Context, setup func(context.Context) (*tools.AndroidProxyReport, error)) (*tools.AndroidProxyReport, error) {
	callCtx, cancel := context.WithTimeout(ctx, androidProxyPreflightTimeout)
	defer cancel()
	return setup(callCtx)
}

// Attempt bounds for the pre-flight wiring retry; tests shorten both so
// failure paths stay fast.
var (
	androidProxySetupAttempts = 3
	androidProxySetupBackoff  = 2 * time.Second
)

// androidPreflightReportRetry re-runs the wiring when a pass does not come
// back green: the most common benign cause is Caido answering 500 while it is
// still booting, and a short backoff converges without operator attention.
// Each attempt is a full idempotent wiring pass and a failed pass rolls its
// own wiring back, so retries never stack state.
func androidPreflightReportRetry(ctx context.Context, setup func(context.Context) (*tools.AndroidProxyReport, error)) (*tools.AndroidProxyReport, error) {
	var report *tools.AndroidProxyReport
	var err error
	for attempt := 1; attempt <= androidProxySetupAttempts; attempt++ {
		if attempt > 1 {
			timer := time.NewTimer(androidProxySetupBackoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return report, err
			case <-timer.C:
			}
		}
		report, err = androidPreflightReport(ctx, setup)
		if err == nil && report != nil && report.Success && report.CAInstalled {
			return report, nil
		}
	}
	return report, err
}

// androidProxyPreflightNoticeFromReport renders the pre-flight line from a
// captured result instead of a fresh call.
func androidProxyPreflightNoticeFromReport(report *tools.AndroidProxyReport, err error) string {
	if err != nil {
		return "android proxy pre-flight failed: " + err.Error() + " — setup_android_proxy available"
	}
	if report == nil {
		return "android proxy pre-flight failed: no report — setup_android_proxy available"
	}
	return androidProxyPreflightNoticeText(report)
}
