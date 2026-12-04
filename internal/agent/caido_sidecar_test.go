package agent

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"parrier/internal/tools"
)

// fakeSidecar is the Options.CaidoSidecar seam: it records the launch config and
// counts removals so a test can prove teardown ran.
func fakeSidecar(url string, start *caidoSidecarConfig, removals *int) func(context.Context, caidoSidecarConfig) (*caidoSidecar, error) {
	return func(_ context.Context, cfg caidoSidecarConfig) (*caidoSidecar, error) {
		if start != nil {
			*start = cfg
		}
		return &caidoSidecar{
			Name: caidoSidecarName(cfg.RunName), Image: cfg.Image, Port: 48081, URL: url,
			remove: func() { *removals = *removals + 1 },
		}, nil
	}
}

// A sidecar is started once, published on the host loopback, waited on until the
// CA answers, and removed on Close.
func TestEnsureCaidoSidecarLifecycle(t *testing.T) {
	var calls [][]string
	probes := 0
	cfg := caidoSidecarConfig{
		RunName: "tui-owasp-mstg-1",
		Image:   androidSandboxImage,
		Port:    48081,
		Docker: func(_ context.Context, args ...string) (string, error) {
			calls = append(calls, args)
			return "deadbeef", nil
		},
		Probe: func(_ context.Context, url string) error {
			probes++
			if url != "http://127.0.0.1:48081/ca.crt" {
				t.Errorf("probe url=%q", url)
			}
			if probes < 3 {
				return errors.New("connection refused")
			}
			return nil
		},
		Poll: time.Millisecond,
	}
	sidecar, err := ensureCaidoSidecar(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if sidecar.Name != "parrier-caido-tui-owasp-mstg-1" {
		t.Fatalf("name=%q", sidecar.Name)
	}
	if sidecar.URL != "http://127.0.0.1:48081" || sidecar.Port != 48081 {
		t.Fatalf("sidecar=%+v", sidecar)
	}
	if probes != 3 {
		t.Fatalf("probes=%d want 3 (two failures then the CA)", probes)
	}
	if len(calls) != 4 {
		t.Fatalf("docker calls=%v want own remove, the reap (ps+rm) and a run", calls)
	}
	if got := strings.Join(calls[0], " "); got != "rm -f parrier-caido-tui-owasp-mstg-1" {
		t.Fatalf("stale cleanup=%q", got)
	}
	// The reaper asks Docker only for stopped containers, so a concurrent
	// run's live Caido can never appear in this cleanup list.
	reapQuery := strings.Join(calls[1], " ")
	for _, status := range []string{"status=exited", "status=dead", "status=created"} {
		if !strings.Contains(reapQuery, status) {
			t.Fatalf("reap query must exclude live containers (%s): %s", status, reapQuery)
		}
	}
	if got := strings.Join(calls[2], " "); got != "rm -f deadbeef" {
		t.Fatalf("stale reap=%q", got)
	}
	// The docker proxy accepts only the hardened sandbox shape, so the sidecar
	// carries the same label, caps and limits, and runs caido-cli directly.
	run := strings.Join(calls[3], " ")
	for _, want := range []string{
		"run -d", "--name parrier-caido-tui-owasp-mstg-1",
		"--label parrier.sandbox=1", "--label parrier.run-id=tui-owasp-mstg-1",
		"--cap-drop ALL", "--security-opt no-new-privileges",
		"--pids-limit 512", "--memory 1g",
		"-p 127.0.0.1:48081:48080",
		"--entrypoint caido-cli " + androidSandboxImage,
		"--import-ca-cert /app/certs/ca.p12",
	} {
		if !strings.Contains(run, want) {
			t.Fatalf("docker run missing %q: %s", want, run)
		}
	}
	if strings.Contains(run, "--ui-domain") || strings.Contains(run, "--network") {
		t.Fatalf("loopback default needs no ui-domain and no network: %s", run)
	}

	sidecar.Close()
	if len(calls) != 5 {
		t.Fatalf("docker calls after Close=%v", calls)
	}
	if got := strings.Join(calls[4], " "); got != "rm -f parrier-caido-tui-owasp-mstg-1" {
		t.Fatalf("teardown=%q", got)
	}
}

// A container that starts but never serves its CA is a failure, and the
// half-started container is removed rather than left behind.
func TestEnsureCaidoSidecarCleansUpWhenCANeverAnswers(t *testing.T) {
	var calls [][]string
	cfg := caidoSidecarConfig{
		RunName: "run-x", Image: androidSandboxImage,
		Timeout: 20 * time.Millisecond, Poll: time.Millisecond,
		Docker: func(_ context.Context, args ...string) (string, error) {
			calls = append(calls, args)
			return "deadbeef", nil
		},
		Probe: func(context.Context, string) error { return errors.New("connection refused") },
	}
	if _, err := ensureCaidoSidecar(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "never answered") {
		t.Fatalf("err=%v want a CA timeout", err)
	}
	if len(calls) != 5 {
		t.Fatalf("docker calls=%v want own remove, reap, run and cleanup", calls)
	}
	if got := strings.Join(calls[len(calls)-1], " "); got != "rm -f parrier-caido-run-x" {
		t.Fatalf("cleanup=%q", got)
	}
}

// In the container runtime Parrier reaches the sidecar by hostname: the URL and
// probe use it, Caido is told to accept that Host, and the sandbox network and
// limits are passed through for the docker proxy.
func TestEnsureCaidoSidecarContainerRuntimeHost(t *testing.T) {
	var run string
	cfg := caidoSidecarConfig{
		RunName: "run-z", Image: androidSandboxImage, Host: "host.docker.internal", Port: 48081,
		Network: "parrier-sandbox-egress", Memory: "2g", PIDs: 256, Poll: time.Millisecond,
		Docker: func(_ context.Context, args ...string) (string, error) {
			if len(args) > 1 && args[0] == "run" {
				run = strings.Join(args, " ")
			}
			return "", nil
		},
		Probe: func(_ context.Context, url string) error {
			if url != "http://host.docker.internal:48081/ca.crt" {
				t.Errorf("probe url=%q", url)
			}
			return nil
		},
	}
	sidecar, err := ensureCaidoSidecar(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if sidecar.URL != "http://host.docker.internal:48081" {
		t.Fatalf("url=%q", sidecar.URL)
	}
	for _, want := range []string{"--network parrier-sandbox-egress", "--memory 2g", "--pids-limit 256",
		"-p 127.0.0.1:48081:48080", "--ui-domain host.docker.internal"} {
		if !strings.Contains(run, want) {
			t.Fatalf("docker run missing %q: %s", want, run)
		}
	}
}

// A dead docker daemon is reported with docker's own words, for the notice.
func TestEnsureCaidoSidecarReportsDockerFailure(t *testing.T) {
	cfg := caidoSidecarConfig{
		RunName: "run-y", Image: androidSandboxImage,
		Docker: func(context.Context, ...string) (string, error) {
			return "Cannot connect to the Docker daemon at unix:///var/run/docker.sock", errors.New("exit status 1")
		},
		Probe: func(context.Context, string) error { return errors.New("unreachable") },
	}
	_, err := ensureCaidoSidecar(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "Cannot connect to the Docker daemon") {
		t.Fatalf("err=%v want docker's message", err)
	}
}

func TestEnsureCaidoSidecarRequiresImage(t *testing.T) {
	if _, err := ensureCaidoSidecar(context.Background(), caidoSidecarConfig{RunName: "r"}); err == nil {
		t.Fatal("empty image accepted")
	}
}

// Names are per run (so two runs never share a container) and docker-legal.
func TestCaidoSidecarNameIsPerRun(t *testing.T) {
	if a, b := caidoSidecarName("run-a"), caidoSidecarName("run-b"); a == b {
		t.Fatalf("names collide: %q", a)
	}
	if got := caidoSidecarName("run-a"); got != "parrier-caido-run-a" {
		t.Fatalf("name=%q", got)
	}
	weird := caidoSidecarName("Run 42/app: ünïcode")
	for _, r := range strings.TrimPrefix(weird, caidoSidecarNamePrefix) {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '.' || r == '-') {
			t.Fatalf("name %q has a character docker rejects: %q", weird, r)
		}
	}
	if got := caidoSidecarName(strings.Repeat("x", 80)); len(got) != len(caidoSidecarNamePrefix)+32 {
		t.Fatalf("long name len=%d", len(got))
	}
	if got := caidoSidecarName("   "); got != "parrier-caido-run" {
		t.Fatalf("empty name=%q", got)
	}
}

func TestCaidoSidecarPortResolution(t *testing.T) {
	cases := map[string]int{
		// Unset, invalid or out of range: 0 = allocate a free port per run.
		"":        0,
		"nope":    0,
		"0":       0,
		"65536":   0,
		"8080":    8080,
		"49000":   49000,
		" 49001 ": 49001,
	}
	for raw, want := range cases {
		if got := caidoSidecarPortFromEnv(raw); got != want {
			t.Errorf("port(%q)=%d want %d", raw, got, want)
		}
	}
}

func TestCaidoPortBindLostMatchesEachDaemon(t *testing.T) {
	for _, out := range []string{
		"Bind for 127.0.0.1:48081 failed: port is already allocated",
		"listen tcp 127.0.0.1:48081: bind: address already in use",
		"listen tcp 127.0.0.1:48081: bind: Only one usage of each socket address is normally permitted",
	} {
		if !caidoPortBindLost(out) {
			t.Errorf("not recognised as bind loss: %q", out)
		}
	}
	if caidoPortBindLost("Cannot connect to the Docker daemon") {
		t.Error("daemon-down misread as port race")
	}
}

// An unpinned run must not default to the fixed 48081 that collided across runs.
func TestFreeLoopbackPortIsAllocated(t *testing.T) {
	p, err := freeLoopbackPort()
	if err != nil {
		t.Fatal(err)
	}
	if p <= 0 || p == 48081 {
		t.Fatalf("port=%d, want a kernel-allocated port", p)
	}
}

// A lost bind race ("port is already allocated") is retried on a new port, and
// the retried run publishes the new port, not the one that lost.
func TestEnsureCaidoSidecarRetriesLostPortRace(t *testing.T) {
	var published []string
	calls := 0
	docker := func(_ context.Context, args ...string) (string, error) {
		if len(args) > 0 && args[0] == "run" {
			calls++
			for i, a := range args {
				if a == "-p" && i+1 < len(args) {
					published = append(published, args[i+1])
				}
			}
			if calls == 1 {
				return "Bind for 127.0.0.1 failed: port is already allocated", errors.New("exit status 125")
			}
		}
		return "", nil
	}
	sidecar, err := ensureCaidoSidecar(context.Background(), caidoSidecarConfig{
		RunName: "race", Image: "img", Docker: docker,
		Probe:   func(context.Context, string) error { return nil },
		Timeout: time.Second, Poll: time.Millisecond,
	})
	if err != nil {
		t.Fatalf("ensure after race: %v", err)
	}
	defer sidecar.Close()
	if calls != 2 {
		t.Fatalf("docker run calls=%d want 2", calls)
	}
	if published[0] == published[1] {
		t.Fatalf("retry reused the lost port: %v", published)
	}
}

// A pre-flight pass that does not come back green is retried — the common
// benign cause is Caido answering 500 while still booting — and the last
// result is what reaches the notice.
func TestAndroidPreflightReportRetryRetriesThenReportsLastFailure(t *testing.T) {
	attempts, backoff := androidProxySetupAttempts, androidProxySetupBackoff
	androidProxySetupAttempts, androidProxySetupBackoff = 3, 0
	defer func() { androidProxySetupAttempts, androidProxySetupBackoff = attempts, backoff }()

	calls := 0
	setup := func(context.Context) (*tools.AndroidProxyReport, error) {
		calls++
		return &tools.AndroidProxyReport{Success: false, Verify: tools.AndroidProxyVerify{Status: "failed"}}, nil
	}
	report, err := androidPreflightReportRetry(context.Background(), setup)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 3 {
		t.Fatalf("calls=%d want 3", calls)
	}
	if report == nil || report.Success {
		t.Fatalf("report=%+v", report)
	}

	calls = 0
	setup = func(context.Context) (*tools.AndroidProxyReport, error) {
		calls++
		if calls < 3 {
			return &tools.AndroidProxyReport{Success: false}, nil
		}
		return &tools.AndroidProxyReport{Success: true, CAInstalled: true}, nil
	}
	report, err = androidPreflightReportRetry(context.Background(), setup)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 3 || report == nil || !report.Success {
		t.Fatalf("recovery case: calls=%d report=%+v", calls, report)
	}
}

// The image is made local before the bounded `docker run`: an implicit pull
// of the sandbox image outlasts the per-command timeout and was killed. A
// failed pull stops the start before any container is created.
func TestEnsureCaidoSidecarPullsBeforeRun(t *testing.T) {
	var order []string
	cfg := caidoSidecarConfig{
		RunName: "run-p", Image: androidSandboxImage, Port: 48082,
		Pull: func(_ context.Context, image string) error {
			order = append(order, "pull "+image)
			return nil
		},
		Docker: func(_ context.Context, args ...string) (string, error) {
			order = append(order, args[0])
			return "", nil
		},
		Probe: func(context.Context, string) error { return nil },
		Poll:  time.Millisecond,
	}
	if _, err := ensureCaidoSidecar(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if len(order) == 0 || order[0] != "pull "+androidSandboxImage {
		t.Fatalf("order=%v want the pull first", order)
	}

	ran := false
	cfg.Pull = func(context.Context, string) error { return errors.New("manifest unknown") }
	cfg.Docker = func(_ context.Context, args ...string) (string, error) {
		if args[0] == "run" {
			ran = true
		}
		return "", nil
	}
	_, err := ensureCaidoSidecar(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "manifest unknown") || ran {
		t.Fatalf("err=%v ran=%v want the pull error and no docker run", err, ran)
	}
}
