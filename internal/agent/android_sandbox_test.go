package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"parrier/internal/android"
	"parrier/internal/tools"
)

func TestProxyPreflightReady(t *testing.T) {
	cases := []struct {
		name   string
		report *tools.AndroidProxyReport
		want   bool
	}{
		{"nil report", nil, false},
		{"green", &tools.AndroidProxyReport{Success: true, CAInstalled: true}, true},
		{"verify skipped still green", &tools.AndroidProxyReport{Success: true, CAInstalled: true,
			Verify: tools.AndroidProxyVerify{Status: "skipped"}}, true},
		{"not success", &tools.AndroidProxyReport{Success: false, CAInstalled: true}, false},
		{"ca not installed", &tools.AndroidProxyReport{Success: true, CAInstalled: false}, false},
	}
	for _, tc := range cases {
		if got := proxyPreflightReady(tc.report); got != tc.want {
			t.Errorf("%s: proxyPreflightReady = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestFridaPreflightNotice(t *testing.T) {
	cases := []struct {
		name   string
		report *android.FridaReport
		err    error
		want   string
	}{
		{
			name:   "success names the action, version and serial",
			report: &android.FridaReport{OK: true, Action: "installed-and-started", Version: "17.10.1", Serial: "emulator-5554"},
			want:   "frida pre-flight: installed-and-started (17.10.1 on emulator-5554)",
		},
		{
			name: "failure is a notice, not a stop",
			err:  errors.New("device emulator-5554 is not rooted"),
			want: "frida pre-flight failed: device emulator-5554 is not rooted — the ensure_frida tool remains available",
		},
		{
			name: "missing report is a failure too",
			want: "frida pre-flight failed: no report — the ensure_frida tool remains available",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			notice := fridaPreflightNotice(context.Background(), func(ctx context.Context) (*android.FridaReport, error) {
				if _, ok := ctx.Deadline(); !ok {
					t.Error("pre-flight ran without a deadline")
				}
				return tc.report, tc.err
			})
			if !strings.Contains(notice, tc.want) {
				t.Errorf("notice=%q want %q", notice, tc.want)
			}
		})
	}
}

// controlNotices returns the text of every control/system notice in the stream.
func controlNotices(evs []parsedEvent) []string {
	var out []string
	for _, env := range evs {
		var ev struct {
			Type  string `json:"type"`
			Agent string `json:"agent"`
			Text  string `json:"text"`
		}
		if err := json.Unmarshal(env.Event, &ev); err != nil {
			continue
		}
		if ev.Type == "agent_message" && ev.Agent == "control" {
			out = append(out, ev.Text)
		}
	}
	return out
}

func hasNotice(evs []parsedEvent, want string) bool {
	for _, text := range controlNotices(evs) {
		if strings.Contains(text, want) {
			return true
		}
	}
	return false
}

// A dynamic android run provisions frida-server itself, and a failed pre-flight
// never stops the run: the agent loop starts either way.
func TestFridaPreflightRunsForDynamicAndroid(t *testing.T) {
	cases := []struct {
		name   string
		report *android.FridaReport
		err    error
		want   string
	}{
		{
			name:   "success",
			report: &android.FridaReport{OK: true, Action: "already-running", Version: "17.10.1", Serial: "emulator-5554"},
			want:   "frida pre-flight: already-running (17.10.1 on emulator-5554)",
		},
		{
			name: "fail-open",
			err:  errors.New("adb: no devices/emulators found"),
			want: "frida pre-flight failed: adb: no devices/emulators found — the ensure_frida tool remains available",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := (&providerScript{replies: []scriptReply{{content: "nothing to instrument", prompt: 10, completion: 2}}}).server(t)
			defer server.Close()

			var out strings.Builder
			opts := pricedOptions(t, &out, server.URL, 0)
			opts.Target = "android://owasp.mstg.uncrackable1"
			calls := 0
			opts.FridaPreflight = func(context.Context) (*android.FridaReport, error) {
				calls++
				return tc.report, tc.err
			}
			// Stub the Caido sidecar and device teardown: unstubbed, the proxy
			// pre-flight starts a real docker container and drives adb with
			// 120s timeouts, which stalls the test for minutes.
			opts.CaidoSidecar = func(context.Context, caidoSidecarConfig) (*caidoSidecar, error) {
				return nil, errors.New("caido sidecar disabled in unit test")
			}
			opts.ProxyTeardown = func(*tools.AndroidProxyReport) {}

			if _, err := RunHeadless(context.Background(), opts); err != nil {
				t.Fatal(err)
			}
			if calls != 1 {
				t.Fatalf("pre-flight calls=%d want 1", calls)
			}
			evs := parseEvents(t, out.String())
			if !hasNotice(evs, tc.want) {
				t.Fatalf("notices=%v want %q", controlNotices(evs), tc.want)
			}
			started := decodeTyped[struct {
				Name string `json:"name"`
			}](t, evs, "agent_started")
			if len(started) == 0 || started[0].Name != "lead" {
				t.Fatalf("agent loop never started: %v", eventTypes(evs))
			}
		})
	}
}

func TestFridaPreflightSkipsNonDynamicTargets(t *testing.T) {
	apk := filepath.Join(t.TempDir(), "app.apk")
	if err := os.WriteFile(apk, []byte("PK\x03\x04"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"https://example.com/", apk} {
		t.Run(target, func(t *testing.T) {
			server := (&providerScript{replies: []scriptReply{{content: "nothing to do", prompt: 10, completion: 2}}}).server(t)
			defer server.Close()

			var out strings.Builder
			opts := pricedOptions(t, &out, server.URL, 0)
			opts.Target = target
			opts.FridaPreflight = func(context.Context) (*android.FridaReport, error) {
				t.Fatalf("pre-flight ran for %s", target)
				return nil, nil
			}

			if _, err := RunHeadless(context.Background(), opts); err != nil {
				t.Fatal(err)
			}
			evs := parseEvents(t, out.String())
			if hasNotice(evs, "frida pre-flight") {
				t.Fatalf("unexpected pre-flight notice for %s: %v", target, controlNotices(evs))
			}
			if len(decodeTyped[map[string]any](t, evs, "agent_started")) == 0 {
				t.Fatalf("agent loop never started: %v", eventTypes(evs))
			}
		})
	}
}

func TestAndroidProxyPreflightNotice(t *testing.T) {
	cases := []struct {
		name   string
		report *tools.AndroidProxyReport
		err    error
		want   string
	}{
		{
			name: "success names the reverse, the cert and the verify",
			report: &tools.AndroidProxyReport{
				Success: true, ListenPort: 8080, CAInstalled: true, CAHashName: "a1a0f989.0",
				Verify: tools.AndroidProxyVerify{Status: "ok"},
			},
			want: "android proxy pre-flight: reverse tcp:8080 · ca a1a0f989.0 installed · verify ok",
		},
		{
			name: "failure is a notice, not a stop",
			err:  errors.New("adb: no devices/emulators found"),
			want: "android proxy pre-flight failed: adb: no devices/emulators found — setup_android_proxy available",
		},
		{
			name: "missing report is a failure too",
			want: "android proxy pre-flight failed: no report — setup_android_proxy available",
		},
		{
			name: "caido unreachable is reported with the step error",
			report: &tools.AndroidProxyReport{
				ListenPort: 8080,
				Error:      "Caido is not reachable at http://127.0.0.1:48080 for its CA",
				Steps:      []tools.AndroidProxyStep{{Step: "reverse", OK: true}},
			},
			want: "android proxy pre-flight failed: Caido is not reachable at http://127.0.0.1:48080 for its CA — setup_android_proxy available",
		},
		{
			name: "a changed CA pin is loud even on success",
			report: &tools.AndroidProxyReport{
				Success: true, ListenPort: 8080, CAInstalled: true, CAHashName: "a1a0f989.0",
				Verify: tools.AndroidProxyVerify{Status: "ok"},
				CAPin:  "changed", CAPinNotice: "caido CA changed — proxy identity differs from the recorded pin",
			},
			want: "verify ok · caido CA changed — proxy identity differs from the recorded pin",
		},
		{
			name: "a failed verify wins over an optional ca_root failure",
			report: &tools.AndroidProxyReport{
				ListenPort: 8080, CAInstalled: true, CAHashName: "a1a0f989.0",
				Verify: tools.AndroidProxyVerify{Status: "failed", Reason: "000", HTTPCode: "000"},
				Steps: []tools.AndroidProxyStep{
					{Step: "reverse", OK: true},
					{Step: "ca_root", Detail: "adbd cannot run as root in production builds"},
					{Step: "ca_install", OK: true},
				},
			},
			want: "android proxy pre-flight failed: verify: 000 — setup_android_proxy available",
		},
		{
			name: "a missing system CA is not a success",
			report: &tools.AndroidProxyReport{
				Success: true, ListenPort: 8080, CAInstalled: false,
				Verify: tools.AndroidProxyVerify{Status: "ok"},
				Error:  "ca install: su: not found",
			},
			want: "android proxy pre-flight failed: ca install: su: not found — setup_android_proxy available",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			notice := androidProxyPreflightNotice(context.Background(), func(ctx context.Context) (*tools.AndroidProxyReport, error) {
				if _, ok := ctx.Deadline(); !ok {
					t.Error("pre-flight ran without a deadline")
				}
				return tc.report, tc.err
			})
			if !strings.Contains(notice, tc.want) {
				t.Errorf("notice=%q want %q", notice, tc.want)
			}
		})
	}
}

// TestResolveAndroidSandbox: android targets swap to the lab image only when the
// proxy lets Parrier inspect it; an operator-named image always wins; the probe
// never runs for anything else.
func TestResolveAndroidSandbox(t *testing.T) {
	const stock = "ichioda/parrier-sandbox:0.1.4"
	mustNotProbe := func() bool {
		t.Fatal("probe must not run")
		return false
	}
	cases := []struct {
		name     string
		image    string
		explicit bool
		android  bool
		probe    func() bool
		want     string
		swapped  bool
	}{
		{name: "non-android keeps stock image", image: stock, probe: mustNotProbe, want: stock},
		{name: "operator image wins", image: stock, explicit: true, android: true, probe: mustNotProbe, want: stock},
		{name: "custom image is kept", image: "my-audit:latest", android: true, probe: mustNotProbe, want: "my-audit:latest"},
		{name: "lab image absent keeps stock", image: stock, android: true, probe: func() bool { return false }, want: stock},
		{name: "lab image present swaps", image: stock, android: true, probe: func() bool { return true }, want: androidSandboxImage, swapped: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plan := resolveAndroidSandbox(tc.image, tc.explicit, tc.android, tc.probe)
			if plan.Image != tc.want || plan.Swapped != tc.swapped {
				t.Fatalf("plan=%+v want image %q swapped %v", plan, tc.want, tc.swapped)
			}
		})
	}
}

// TestAndroidSandboxMissingNotice: probe-eligible android runs without the lab
// image must say so; explicit image choices and non-android runs stay silent.
func TestAndroidSandboxMissingNotice(t *testing.T) {
	cases := []struct {
		name     string
		image    string
		explicit bool
		android  bool
		want     string
	}{
		{name: "stock android without lab image warns", image: stockSandboxImagePrefix + "1.3.0", android: true, want: "not found"},
		{name: "non-android stays silent", image: stockSandboxImagePrefix + "1.3.0"},
		{name: "explicit image stays silent", image: stockSandboxImagePrefix + "1.3.0", explicit: true, android: true},
		{name: "custom image stays silent", image: "my-audit:latest", android: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := androidSandboxMissingNotice(tc.image, tc.explicit, tc.android)
			if tc.want == "" {
				if got != "" {
					t.Fatalf("got %q, want empty", got)
				}
				return
			}
			if !strings.Contains(got, tc.want) || !strings.Contains(got, "build-lab") {
				t.Fatalf("got %q, want probe-failure line naming build-lab", got)
			}
			if !strings.Contains(got, "do NOT apt/pip-install") || !strings.Contains(got, "pull_apk + frida_*") {
				t.Fatalf("got %q, want host-side tool guidance", got)
			}
		})
	}
}

// TestComposeLeavesSandboxImageUnset: a compose default for PARRIER_SANDBOX_IMAGE
// marks the image explicit, so android runs never swap to the lab image.
func TestComposeLeavesSandboxImageUnset(t *testing.T) {
	data, err := os.ReadFile("../../docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	if want := "PARRIER_SANDBOX_IMAGE: ${PARRIER_SANDBOX_IMAGE:-}\n"; !strings.Contains(string(data), want) {
		t.Fatalf("docker-compose.yml must pass PARRIER_SANDBOX_IMAGE through without a default (%q)", want)
	}
}

func TestAndroidSandboxEnv(t *testing.T) {
	env := func(k string) string {
		if k == "ADB_SERVER_SOCKET" {
			return " tcp:host.docker.internal:5037 "
		}
		return ""
	}
	for _, typ := range []string{"android_app", "android_app_dynamic"} {
		got := androidSandboxEnv(typ, env)
		if len(got) != 1 || got[0] != "ADB_SERVER_SOCKET=tcp:host.docker.internal:5037" {
			t.Errorf("%s: got %q", typ, got)
		}
	}
	if got := androidSandboxEnv("web_application", env); got != nil {
		t.Errorf("non-android run got device access: %q", got)
	}
	if got := androidSandboxEnv("android_app_dynamic", func(string) string { return "" }); got != nil {
		t.Errorf("unset socket still produced env: %q", got)
	}
}

func TestResolveWordlistSandbox(t *testing.T) {
	present := func() bool { return true }
	absent := func() bool { return false }
	stock := androidSandboxPlan{Image: "ichioda/parrier-sandbox:0.1.4"}
	if got := resolveWordlistSandbox(stock, false, present); got.Image != parrierSandboxImage {
		t.Fatalf("stock image with SecLists built: got %q", got.Image)
	}
	if got := resolveWordlistSandbox(androidSandboxPlan{}, false, present); got.Image != parrierSandboxImage {
		t.Fatalf("empty (default) image must swap too: got %q", got.Image)
	}
	for name, c := range map[string]struct {
		plan     androidSandboxPlan
		explicit bool
		probe    func() bool
	}{
		"not built":      {stock, false, absent},
		"operator named": {stock, true, present},
		"custom image":   {androidSandboxPlan{Image: "my/tools:1"}, false, present},
		"lab swapped":    {androidSandboxPlan{Image: androidSandboxImage, Swapped: true}, false, present},
	} {
		if got := resolveWordlistSandbox(c.plan, c.explicit, c.probe); got.Image != c.plan.Image {
			t.Fatalf("%s: image changed to %q", name, got.Image)
		}
	}
}
