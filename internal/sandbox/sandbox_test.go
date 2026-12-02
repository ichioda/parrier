package sandbox

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// hostRuns is the runs directory as the Docker daemon sees it. Tests use a
// synthetic host path: the unit tests check arguments, they do not mount it.
const hostRuns = "/srv/host/parrier_runs"

// runsLayout returns a runs root and a run workspace inside it, the shape the
// engine uses: <runs>/<run>/workspace.
func runsLayout(t *testing.T) (runsDir, ws string) {
	t.Helper()
	runsDir = t.TempDir()
	return runsDir, filepath.Join(runsDir, "run-1", "workspace")
}

func testConfig(t *testing.T) Config {
	t.Helper()
	runsDir, ws := runsLayout(t)
	return Config{
		Image: "parrier-sandbox:test", Workspace: ws, RunID: "run-1",
		RunsDir: runsDir, HostRunsDir: hostRuns,
		Limits: Limits{CPUs: 1.5, Memory: "1g", PIDs: 64, Timeout: time.Minute, CapAdd: []string{"NET_RAW"}},
	}
}

func TestDockerArgsAreHardened(t *testing.T) {
	e, err := New(testConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(e.dockerArgs("parrier-run-1-1", "sh", "-c", "echo hi"), " ")
	for _, want := range []string{
		"run --rm", "--name parrier-run-1-1", "--label parrier.sandbox=1", "--label parrier.run-id=run-1",
		"--cap-drop ALL", "--security-opt no-new-privileges", "--pids-limit 64", "--memory 1g", "--cpus 1.5",
		"--network " + DefaultNetwork, "--cap-add NET_RAW", "--entrypoint",
		"-v " + hostRuns + "/run-1/workspace:/workspace", "-w /workspace",
		"parrier-sandbox:test sh -c echo hi",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("docker args missing %q:\n%s", want, joined)
		}
	}
	for _, banned := range []string{
		"--privileged", "--network host", "--network bridge", "--mount ", "--volume ",
		"docker.sock", "--pid host", "--ipc host", "--userns host", "-v /:", "--add-host",
	} {
		if strings.Contains(joined, banned) {
			t.Errorf("docker args contain forbidden %q:\n%s", banned, joined)
		}
	}
}

// A sandbox mounts its own run's target, read-only, at the path Parrier sees
// it — never the whole targets directory, and nothing for a remote target.
func TestTargetsMountIsOneTargetReadOnly(t *testing.T) {
	cfg := testConfig(t)
	cfg.HostTargetsDir = "/srv/host/targets/"
	cfg.TargetSub = sandboxTargetSub("/targets/acme/app")
	e, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(e.dockerArgs("c", "true"), " ")
	if !strings.Contains(joined, "-v /srv/host/targets/acme/app:/targets/acme/app:ro") {
		t.Fatalf("target mount missing or not read-only:\n%s", joined)
	}
	if strings.Contains(joined, "/srv/host/targets:") {
		t.Fatalf("whole targets directory mounted:\n%s", joined)
	}
	for _, sub := range []string{"", sandboxTargetSub("https://x.test"), sandboxTargetSub("/targets"), sandboxTargetSub("/runs/x")} {
		cfg.TargetSub = sub
		remote, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if joined := strings.Join(remote.dockerArgs("c", "true"), " "); strings.Contains(joined, "/targets") {
			t.Fatalf("sub %q mounted targets:\n%s", sub, joined)
		}
	}
	cfg.TargetSub = "../etc"
	if _, err := New(cfg); err == nil {
		t.Fatal("a target outside the targets directory was accepted")
	}
}

func sandboxTargetSub(p string) string { return TargetSub(p) }

func TestContainerNamesUniqueAndWellFormed(t *testing.T) {
	cfg := testConfig(t)
	cfg.RunID = "../weird name!!"
	e, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	valid := regexp.MustCompile(`^parrier-[A-Za-z0-9][A-Za-z0-9_.-]{0,126}$`)
	a, b := e.containerName(), e.containerName()
	if a == b {
		t.Fatalf("container names not unique: %q", a)
	}
	for _, n := range []string{a, b} {
		if !valid.MatchString(n) || !strings.HasPrefix(n, "parrier-weird-name-") {
			t.Fatalf("name %q does not match the proxy rule", n)
		}
	}
}

func TestHostPathMapping(t *testing.T) {
	runs := filepath.Join(t.TempDir(), "runs")
	cases := []struct {
		name    string
		ws      string
		wantErr bool
		want    string
	}{
		{"run workspace", filepath.Join(runs, "run-1", "workspace"), false, hostRuns + "/run-1/workspace"},
		{"outside runs", filepath.Join(t.TempDir(), "elsewhere", "workspace"), true, ""},
		{"runs root itself", runs, true, ""},
		{"run without workspace", filepath.Join(runs, "run-1"), true, ""},
		{"workspace at root", filepath.Join(runs, "workspace"), true, ""},
		{"too deep", filepath.Join(runs, "run-1", "x", "workspace"), true, ""},
	}
	for _, tc := range cases {
		got, err := hostPath(runs, hostRuns, tc.ws)
		if tc.wantErr {
			if err == nil {
				t.Errorf("%s: want error, got %q", tc.name, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("%s: got %q, %v; want %q", tc.name, got, err, tc.want)
		}
	}
	if got, err := hostPath(runs, `C:\parrier\runs`, filepath.Join(runs, "r", "workspace")); err != nil || got != "C:/parrier/runs/r/workspace" {
		t.Errorf("windows host root: got %q, %v", got, err)
	}
}

func TestNewRequiresHostRunsDir(t *testing.T) {
	cfg := testConfig(t)
	cfg.HostRunsDir = ""
	_, err := New(cfg)
	if err == nil || !strings.Contains(err.Error(), "PARRIER_HOST_RUNS_DIR") {
		t.Fatalf("want an error naming PARRIER_HOST_RUNS_DIR, got %v", err)
	}
}

func TestNewRejectsWorkspaceOutsideRuns(t *testing.T) {
	cfg := testConfig(t)
	cfg.Workspace = filepath.Join(t.TempDir(), "run-1", "workspace")
	if _, err := New(cfg); err == nil {
		t.Fatal("workspace outside the runs directory accepted")
	}
}

func TestBoundOutputSpillsWithPointer(t *testing.T) {
	ws := t.TempDir()
	full := strings.Repeat("0123456789abcdef\n", 3000)
	got := BoundOutput(ws, full)
	if len(got) >= len(full) {
		t.Fatalf("preview not bounded: %d >= %d", len(got), len(full))
	}
	if !strings.Contains(got, ".tool-output") {
		t.Fatalf("missing spill pointer: %s", got[:min(len(got), 400)])
	}
	idx := strings.Index(got, "full captured output: ")
	if idx < 0 {
		t.Fatal("spill marker missing")
	}
	rel := strings.TrimSpace(got[idx+len("full captured output: "):])
	if i := strings.IndexAny(rel, "]\n"); i >= 0 {
		rel = rel[:i]
	}
	data, err := os.ReadFile(filepath.Join(ws, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatalf("read spill: %v", err)
	}
	if !strings.Contains(string(data), full[:100]) {
		t.Fatal("spill does not contain captured output")
	}
}

func TestContainerGuardKillsOnlyWhenArmed(t *testing.T) {
	var killed []string
	g := &containerGuard{name: "c1", armed: true, kill: func(n string) { killed = append(killed, n) }}
	g.Disarm()
	g.Close()
	if len(killed) != 0 {
		t.Fatalf("disarmed guard killed: %v", killed)
	}
	g = &containerGuard{name: "c2", armed: true, kill: func(n string) { killed = append(killed, n) }}
	g.Close()
	if len(killed) != 1 || killed[0] != "c2" {
		t.Fatalf("armed guard did not kill: %v", killed)
	}
}

func TestDockerGuardKillsOnFailedRun(t *testing.T) {
	cfg := testConfig(t)
	cfg.RunID = "guard"
	e, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	killed := make(chan string, 1)
	e.killContainer = func(name string) { killed <- name }
	e.runProcess = func(context.Context, string, []string, string, time.Duration) (Result, error) {
		return Result{Output: "partial"}, context.DeadlineExceeded
	}
	if _, err := e.Exec(context.Background(), "sleep 99", time.Millisecond); err == nil {
		t.Fatal("want error")
	}
	select {
	case name := <-killed:
		if !strings.HasPrefix(name, "parrier-guard-") {
			t.Fatalf("killed name=%q", name)
		}
	case <-time.After(time.Second):
		t.Fatal("armed container guard did not kill the container")
	}
}

// TestProbeDetectsDeadDaemon: the preflight must report a stopped daemon (exit
// != 0, pipe error) as an error before any exec_command runs, and stay quiet
// when the daemon answers.
func TestProbeDetectsDeadDaemon(t *testing.T) {
	newExec := func(exit int) *Executor {
		e, err := New(testConfig(t))
		if err != nil {
			t.Fatal(err)
		}
		e.runProcess = func(_ context.Context, program string, args []string, _ string, _ time.Duration) (Result, error) {
			if program != "docker" || len(args) == 0 || args[0] != "version" {
				t.Fatalf("probe ran %s %v; want docker version", program, args)
			}
			if exit == -1 {
				return Result{}, errors.New("docker CLI unusable: not found")
			}
			return Result{ExitCode: exit, Output: "engine pipe missing"}, nil
		}
		return e
	}
	if err := newExec(1).Probe(context.Background()); err == nil {
		t.Fatal("dead daemon must be an error")
	}
	if err := newExec(-1).Probe(context.Background()); err == nil {
		t.Fatal("missing docker CLI must be an error")
	}
	if err := newExec(0).Probe(context.Background()); err != nil {
		t.Fatalf("answering daemon: %v", err)
	}
}

// TestDockerIntegrationSmoke runs real containers against the local daemon. On
// the developer machine the daemon sees the runs directory at the same path, so
// the host path is the test's own temp directory.
func TestDockerIntegrationSmoke(t *testing.T) {
	if os.Getenv("PARRIER_TEST_DOCKER") != "1" {
		t.Skip("set PARRIER_TEST_DOCKER=1 to run the Docker integration smoke")
	}
	if err := exec.Command("docker", "info").Run(); err != nil {
		t.Skipf("docker daemon unavailable: %v", err)
	}
	image := os.Getenv("PARRIER_TEST_SANDBOX_IMAGE")
	if image == "" {
		image = "alpine:3.20"
	}
	runsDir := t.TempDir()
	ws := filepath.Join(runsDir, "docker-smoke", "workspace")
	runID := "docker-smoke"
	e, err := New(Config{
		Image: image, Workspace: ws, RunID: runID, RunsDir: runsDir, HostRunsDir: runsDir,
		Limits: Limits{CPUs: 1, Memory: "256m", PIDs: 64, Timeout: 10 * time.Second, Network: "none", CapAdd: []string{"NET_RAW"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := e.Exec(context.Background(), "echo docker-smoke", 10*time.Second)
	if err != nil || res.ExitCode != 0 || !strings.Contains(res.Output, "docker-smoke") {
		t.Fatalf("docker exec: res=%+v err=%v", res, err)
	}
	res, err = e.Exec(context.Background(), "echo marker > /workspace/marker.txt", 10*time.Second)
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("write to /workspace: res=%+v err=%v", res, err)
	}
	if data, err := os.ReadFile(filepath.Join(ws, "marker.txt")); err != nil || !strings.Contains(string(data), "marker") {
		t.Fatalf("container write did not reach the host workspace: %q %v", data, err)
	}
	if _, err := e.Exec(context.Background(), "sleep 10", 250*time.Millisecond); err == nil {
		t.Fatal("docker timeout did not error")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		out, _ := exec.Command("docker", "ps", "-a", "--format", "{{.Names}}").Output()
		if !strings.Contains(string(out), "parrier-"+runID+"-") {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("stale container remains after timeout:\n%s", out)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// TestContainerRuntimeSmoke runs inside the parrier container, where the docker
// CLI reaches the daemon only through docker-proxy. The runs directory is at
// PARRIER_RUNS_DIR there, and the daemon sees it at PARRIER_HOST_RUNS_DIR.
func TestContainerRuntimeSmoke(t *testing.T) {
	if os.Getenv("PARRIER_TEST_RUNTIME") != "1" {
		t.Skip("set PARRIER_TEST_RUNTIME=1 inside the parrier container to run the proxy smoke")
	}
	runsDir := os.Getenv("PARRIER_RUNS_DIR")
	hostRuns := os.Getenv("PARRIER_HOST_RUNS_DIR")
	image := os.Getenv("PARRIER_TEST_SANDBOX_IMAGE")
	if runsDir == "" || hostRuns == "" || image == "" {
		t.Fatal("PARRIER_RUNS_DIR, PARRIER_HOST_RUNS_DIR and PARRIER_TEST_SANDBOX_IMAGE are required")
	}
	ws := filepath.Join(runsDir, "runtime-smoke", "workspace")
	e, err := New(Config{
		Image: image, Workspace: ws, RunID: "runtime-smoke", RunsDir: runsDir, HostRunsDir: hostRuns,
		Limits: Limits{CPUs: 1, Memory: "512m", PIDs: 64, Timeout: 30 * time.Second, Network: DefaultNetwork, CapAdd: []string{"NET_RAW", "DAC_OVERRIDE"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := e.Exec(context.Background(), "echo runtime-ok > /workspace/proof.txt && id -u", 30*time.Second)
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("exec through proxy: res=%+v err=%v", res, err)
	}
	if data, err := os.ReadFile(filepath.Join(ws, "proof.txt")); err != nil || !strings.Contains(string(data), "runtime-ok") {
		t.Fatalf("sandbox write did not reach the runs directory: %q %v", data, err)
	}
	if _, err := e.Exec(context.Background(), "sleep 60", 2*time.Second); err == nil {
		t.Fatal("timeout did not error")
	}
}

func TestDockerArgsPassEnv(t *testing.T) {
	cfg := testConfig(t)
	e, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if joined := strings.Join(e.dockerArgs("c", "true"), " "); strings.Contains(joined, " -e ") {
		t.Fatalf("no Env configured but docker args carry -e:\n%s", joined)
	}
	cfg.Env = []string{"ADB_SERVER_SOCKET=tcp:host.docker.internal:5037"}
	if e, err = New(cfg); err != nil {
		t.Fatal(err)
	}
	if joined := strings.Join(e.dockerArgs("c", "true"), " "); !strings.Contains(joined, "-e ADB_SERVER_SOCKET=tcp:host.docker.internal:5037 parrier-sandbox:test true") {
		t.Fatalf("Env not passed before the image:\n%s", joined)
	}
}
