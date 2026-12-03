package tools

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/cloudwego/eino/components/tool"

	"parrier/internal/sandbox"
	"parrier/internal/sandbox/sandboxtest"
)

func TestNewAPKToolsDisabledAndEnabled(t *testing.T) {
	ws := newHermesWorkspace(t)
	off, err := newAPKTools(ws, sandboxtest.LocalRunner{Dir: ws.Root}, HermesConfig{})
	if err != nil || len(off) != 0 {
		t.Fatalf("disabled tools=%v err=%v", off, err)
	}
	on, err := newAPKTools(ws, sandboxtest.LocalRunner{Dir: ws.Root}, HermesConfig{Enabled: true})
	if err != nil || len(on) != 2 {
		t.Fatalf("enabled tools=%v err=%v", on, err)
	}

	buildSet := func(targetType string) map[string]bool {
		built, err := Build(Config{
			Workspace:  ws,
			Executor:   sandboxtest.LocalRunner{Dir: ws.Root},
			Hermes:     HermesConfig{Enabled: true},
			ToolMask:   true,
			TargetType: targetType,
		})
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]bool{}
		for _, tl := range built {
			info, _ := tl.Info(context.Background())
			m[info.Name] = true
		}
		return m
	}

	androidSet := buildSet("android_app")
	for _, name := range []string{"apk_inspect", "apk_decompile"} {
		if !androidSet[name] {
			t.Fatalf("android_app toolset missing %s", name)
		}
	}
	webSet := buildSet("web_application")
	for _, name := range []string{"apk_inspect", "apk_decompile"} {
		if webSet[name] {
			t.Fatalf("web_application toolset unexpectedly exposed %s", name)
		}
	}
}

func TestAPKInspectFlutterAndIncludeFiles(t *testing.T) {
	ws := newHermesWorkspace(t)
	apkPath := filepath.Join(ws.Root, "flutter.apk")

	entries := map[string][]byte{
		"AndroidManifest.xml":                 buildSampleAXML(t, true),
		"classes.dex":                         []byte("dex\n035\x00"),
		"classes2.dex":                        []byte("dex\n035\x00"),
		"lib/arm64-v8a/libflutter.so":         []byte("ELF"),
		"lib/arm64-v8a/libapp.so":             []byte("ELF"),
		"lib/armeabi-v7a/libflutter.so":       []byte("ELF"),
		"res/xml/network_security_config.xml": []byte("<network-security-config/>"),
		"res/xml/file_paths.xml":              []byte("<paths/>"),
		"assets/google-services.json":         []byte("{}"),
		"assets/ca.pem":                       []byte("PEM"),
		"assets/pin.jks":                      []byte("JKS"),
	}
	// Add >200 filler entries to verify entry_count vs 200-entry include_files cap.
	for i := 0; i < 205; i++ {
		entries[fmt.Sprintf("res/raw/item_%03d.txt", i)] = []byte("x")
	}
	writeHermesZip(t, apkPath, entries)

	doc := runAPKInspectJSON(t, ws, &APKInspectInput{Path: "/workspace/flutter.apk", IncludeFiles: true})
	if doc["success"] != true {
		t.Fatalf("inspect failed: %v", doc)
	}
	if doc["framework"] != "flutter" {
		t.Fatalf("framework = %v, want flutter", doc["framework"])
	}
	if doc["dex_count"] != float64(2) {
		t.Fatalf("dex_count = %v, want 2", doc["dex_count"])
	}
	if int(doc["entry_count"].(float64)) != len(entries) {
		t.Fatalf("entry_count = %v, want %d", doc["entry_count"], len(entries))
	}
	files, _ := doc["files"].([]any)
	if len(files) != apkMaxIncludeFiles {
		t.Fatalf("files len = %d, want %d", len(files), apkMaxIncludeFiles)
	}
	nativeLibs, _ := doc["native_libs"].(map[string]any)
	arm64, _ := nativeLibs["arm64-v8a"].([]any)
	if len(arm64) != 2 || arm64[0] != "libapp.so" || arm64[1] != "libflutter.so" {
		t.Fatalf("arm64-v8a libs = %v", nativeLibs)
	}
	interesting := toStringSet(doc["interesting_files"])
	for _, want := range []string{
		"res/xml/network_security_config.xml",
		"res/xml/file_paths.xml",
		"assets/google-services.json",
		"assets/ca.pem",
		"assets/pin.jks",
	} {
		if !interesting[want] {
			t.Fatalf("interesting_files missing %q (got %v)", want, doc["interesting_files"])
		}
	}
}

func TestAPKInspectFrameworks(t *testing.T) {
	cases := []struct {
		name    string
		entries map[string][]byte
		want    string
	}{
		{
			name: "react-native-hermes-magic",
			entries: map[string][]byte{
				"assets/index.android.bundle": hermesHeaderBytes(96),
			},
			want: "react-native-hermes",
		},
		{
			name: "react-native-hermes-lib",
			entries: map[string][]byte{
				"lib/arm64-v8a/libhermes.so": []byte("ELF"),
			},
			want: "react-native-hermes",
		},
		{
			name: "react-native-jsc",
			entries: map[string][]byte{
				"assets/index.android.bundle": []byte("var __BUNDLE_START_TIME__=Date.now();"),
			},
			want: "react-native-jsc",
		},
		{
			name: "xamarin",
			entries: map[string][]byte{
				"assemblies/Mono.Android.dll": []byte("MZ"),
			},
			want: "xamarin",
		},
		{
			name: "cordova",
			entries: map[string][]byte{
				"assets/www/index.html": []byte("<html></html>"),
			},
			want: "cordova",
		},
		{
			name: "native",
			entries: map[string][]byte{
				"classes.dex": []byte("dex"),
			},
			want: "native",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ws := newHermesWorkspace(t)
			apkPath := filepath.Join(ws.Root, tc.name+".apk")
			writeHermesZip(t, apkPath, tc.entries)
			doc := runAPKInspectJSON(t, ws, &APKInspectInput{Path: tc.name + ".apk"})
			if doc["success"] != true {
				t.Fatalf("inspect failed: %v", doc)
			}
			if doc["framework"] != tc.want {
				t.Fatalf("framework = %v, want %s", doc["framework"], tc.want)
			}
		})
	}
}

func TestAPKInspectNativeAXMLAndSigning(t *testing.T) {
	for _, utf8 := range []bool{true, false} {
		name := "utf16"
		if utf8 {
			name = "utf8"
		}
		t.Run(name, func(t *testing.T) {
			ws := newHermesWorkspace(t)
			apkPath := filepath.Join(ws.Root, "app.apk")

			rawZip := buildZipBytes(t, map[string][]byte{
				"AndroidManifest.xml": buildSampleAXML(t, utf8),
				"classes.dex":         []byte("dex"),
				"META-INF/CERT.RSA":   []byte("PKCS7"),
				"lib/x86_64/libn.so":  []byte("ELF"),
			})
			signedBytes := appendV2SigBlock(t, rawZip)
			if err := os.WriteFile(apkPath, signedBytes, 0o644); err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(signedBytes)
			wantSHA := hex.EncodeToString(sum[:])

			doc := runAPKInspectJSON(t, ws, &APKInspectInput{Path: "app.apk"})
			if doc["success"] != true {
				t.Fatalf("inspect failed: %v", doc)
			}
			if doc["sha256"] != wantSHA {
				t.Fatalf("sha256 = %v, want %s", doc["sha256"], wantSHA)
			}
			if doc["size_bytes"] != float64(len(signedBytes)) {
				t.Fatalf("size_bytes = %v, want %d", doc["size_bytes"], len(signedBytes))
			}
			if doc["framework"] != "native" {
				t.Fatalf("framework = %v", doc["framework"])
			}

			signing, _ := doc["signing"].(map[string]any)
			if signing["v1"] != true || signing["v2_v3"] != true {
				t.Fatalf("signing = %v, want v1=true and v2_v3=true", signing)
			}
			if doc["files"] != nil {
				t.Fatalf("files included when include_files=false: %v", doc["files"])
			}

			manifest, _ := doc["manifest"].(map[string]any)
			if manifest == nil {
				t.Fatalf("missing manifest: %v", doc)
			}
			if manifest["package"] != "com.example.vault" ||
				manifest["version_name"] != "1.2.3" ||
				manifest["version_code"] != float64(42) ||
				manifest["min_sdk"] != float64(24) ||
				manifest["target_sdk"] != float64(34) {
				t.Fatalf("manifest metadata = %v", manifest)
			}
			if manifest["debuggable"] != true || manifest["allow_backup"] != true || manifest["uses_cleartext_traffic"] != true {
				t.Fatalf("manifest flags = %v", manifest)
			}
			if manifest["network_security_config"] != "@0x7f120001" {
				t.Fatalf("network_security_config = %v", manifest["network_security_config"])
			}
			perms := toStringSet(manifest["permissions"])
			if !perms["android.permission.INTERNET"] || !perms["android.permission.CAMERA"] {
				t.Fatalf("permissions = %v", manifest["permissions"])
			}

			comps, _ := manifest["exported_components"].([]any)
			if len(comps) != 3 {
				t.Fatalf("exported_components len = %d, want 3: %v", len(comps), comps)
			}
			byName := map[string]map[string]any{}
			for _, raw := range comps {
				c := raw.(map[string]any)
				byName[c["name"].(string)] = c
			}
			if byName["com.example.vault.InternalService"] != nil || byName["com.example.vault.PrivateActivity"] != nil {
				t.Fatalf("non-exported component leaked: %v", comps)
			}
			dl := byName["com.example.vault.DeepLinkActivity"]
			if dl == nil || dl["type"] != "activity" || dl["exported"] != true || dl["permission"] != "com.example.PERM" {
				t.Fatalf("deep link activity = %v", dl)
			}
			filters, _ := dl["intent_filters"].([]any)
			if len(filters) != 1 {
				t.Fatalf("intent_filters = %v", dl["intent_filters"])
			}
			f0 := filters[0].(map[string]any)
			if !toStringSet(f0["actions"])["android.intent.action.VIEW"] ||
				!toStringSet(f0["schemes"])["myapp"] ||
				!toStringSet(f0["hosts"])["auth"] {
				t.Fatalf("deep link filter = %v", f0)
			}
			if r := byName["com.example.vault.BootReceiver"]; r == nil || r["type"] != "receiver" || r["exported"] != true {
				t.Fatalf("implicit exported receiver = %v", r)
			}
			if p := byName["com.example.vault.ShareProvider"]; p == nil || p["type"] != "provider" || p["exported"] != true {
				t.Fatalf("exported provider = %v", p)
			}
		})
	}
}

func TestAPKInspectTargetsPathAndSymlinkEscape(t *testing.T) {
	ws := newHermesWorkspace(t)
	targetsDir := t.TempDir()
	t.Setenv(apkTargetsEnv, targetsDir)

	outside := t.TempDir()
	outsideAPK := filepath.Join(outside, "secret.apk")
	writeHermesZip(t, outsideAPK, map[string][]byte{"classes.dex": []byte("dex")})

	targetAPK := filepath.Join(targetsDir, "acme", "app.apk")
	if err := os.MkdirAll(filepath.Dir(targetAPK), 0o755); err != nil {
		t.Fatal(err)
	}
	writeHermesZip(t, targetAPK, map[string][]byte{"classes.dex": []byte("dex")})

	doc := runAPKInspectJSON(t, ws, &APKInspectInput{Path: "/targets/acme/app.apk"})
	if doc["success"] != true || doc["path"] != "/targets/acme/app.apk" {
		t.Fatalf("/targets inspect = %v", doc)
	}

	wsEscape := filepath.Join(ws.Root, "escape.apk")
	if err := os.Symlink(outsideAPK, wsEscape); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	targetEscape := filepath.Join(targetsDir, "escape.apk")
	if err := os.Symlink(outsideAPK, targetEscape); err != nil {
		t.Fatal(err)
	}

	for _, bad := range []string{
		"escape.apk",
		"/workspace/escape.apk",
		"/targets/escape.apk",
		"/targets/../outside.apk",
		"/targets",
		"../outside.apk",
		"/etc/passwd",
	} {
		if _, err := runAPKInspect(ws, &APKInspectInput{Path: bad}); err == nil {
			t.Errorf("path %q unexpectedly accepted", bad)
		}
	}
}

func TestAPKInspectMalformedAndMissingManifestGraceful(t *testing.T) {
	cases := []struct {
		name    string
		entries map[string][]byte
	}{
		{
			name: "missing-manifest",
			entries: map[string][]byte{
				"lib/arm64-v8a/libflutter.so": []byte("ELF"),
				"META-INF/CERT.DSA":           []byte("sig"),
			},
		},
		{
			name: "plaintext-manifest",
			entries: map[string][]byte{
				"AndroidManifest.xml":         []byte("<manifest/>"),
				"lib/arm64-v8a/libflutter.so": []byte("ELF"),
			},
		},
		{
			name: "corrupt-axml-counts",
			entries: map[string][]byte{
				"AndroidManifest.xml":         {0x03, 0x00, 0x08, 0x00, 0x24, 0x00, 0x00, 0x00, 0x01, 0x00, 0x1c, 0x00, 0x1c, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0x7f, 0, 0, 0, 0, 0, 0, 0, 0, 0x1c, 0, 0, 0, 0, 0, 0, 0},
				"lib/arm64-v8a/libflutter.so": []byte("ELF"),
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ws := newHermesWorkspace(t)
			apkPath := filepath.Join(ws.Root, "app.apk")
			writeHermesZip(t, apkPath, tc.entries)

			doc := runAPKInspectJSON(t, ws, &APKInspectInput{Path: "app.apk"})
			if doc["success"] != true {
				t.Fatalf("inspection failed on %s: %v", tc.name, doc)
			}
			if msg, _ := doc["manifest_error"].(string); msg == "" {
				t.Fatalf("expected manifest_error for %s, got %v", tc.name, doc)
			}
			if doc["framework"] != "flutter" {
				t.Fatalf("framework lost on %s: %v", tc.name, doc["framework"])
			}
			if doc["manifest"] != nil {
				t.Fatalf("unexpected manifest on %s: %v", tc.name, doc["manifest"])
			}
		})
	}
}

type recordedExec struct {
	cmd     string
	timeout time.Duration
}

type fakeAPKRunner struct {
	calls   []recordedExec
	results []sandbox.Result
	errs    []error
}

func (f *fakeAPKRunner) ModeDescription() string { return "fake android lab runner" }

func (f *fakeAPKRunner) Exec(_ context.Context, command string, timeout time.Duration) (sandbox.Result, error) {
	idx := len(f.calls)
	f.calls = append(f.calls, recordedExec{cmd: command, timeout: timeout})
	var res sandbox.Result
	if idx < len(f.results) {
		res = f.results[idx]
	}
	var err error
	if idx < len(f.errs) {
		err = f.errs[idx]
	}
	return res, err
}

func (f *fakeAPKRunner) ExecArgv(context.Context, string, []string, time.Duration) (sandbox.Result, error) {
	return sandbox.Result{}, errors.New("unexpected ExecArgv")
}

func TestAPKDecompileModesTargetsAndErrors(t *testing.T) {
	ws := newHermesWorkspace(t)
	if err := os.WriteFile(filepath.Join(ws.Root, "app.apk"), []byte("PK"), 0o644); err != nil {
		t.Fatal(err)
	}
	targetsDir := t.TempDir()
	t.Setenv(apkTargetsEnv, targetsDir)
	targetAPK := filepath.Join(targetsDir, "client", "app.apk")
	if err := os.MkdirAll(filepath.Dir(targetAPK), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(targetAPK, []byte("PK"), 0o644); err != nil {
		t.Fatal(err)
	}

	t.Run("default-jadx", func(t *testing.T) {
		fr := &fakeAPKRunner{results: []sandbox.Result{{Output: "INFO - done"}}}
		doc := runAPKDecompileJSON(t, ws, fr, &APKDecompileInput{Path: "app.apk"})
		if doc["success"] != true || doc["tool"] != "jadx" || doc["java_dir"] != "/workspace/decompiled/java" || doc["smali_dir"] != nil {
			t.Fatalf("jadx result = %v", doc)
		}
		if len(fr.calls) != 1 {
			t.Fatalf("calls = %d", len(fr.calls))
		}
		want := `JAVA_OPTS="-Xmx2g" jadx --no-debug-info --show-bad-code -d '/workspace/decompiled/java' '/workspace/app.apk'`
		if fr.calls[0].cmd != want {
			t.Fatalf("cmd = %q, want %q", fr.calls[0].cmd, want)
		}
	})

	t.Run("apktool-custom-outdir", func(t *testing.T) {
		fr := &fakeAPKRunner{results: []sandbox.Result{{Output: "I: Baksmaling classes.dex..."}}}
		doc := runAPKDecompileJSON(t, ws, fr, &APKDecompileInput{Path: "/workspace/app.apk", Tool: "apktool", OutDir: "rev/out"})
		if doc["success"] != true || doc["tool"] != "apktool" || doc["smali_dir"] != "/workspace/rev/out/smali" || doc["java_dir"] != nil {
			t.Fatalf("apktool result = %v", doc)
		}
		want := `JAVA_OPTS="-Xmx2g" apktool d -f -o '/workspace/rev/out/smali' '/workspace/app.apk'`
		if fr.calls[0].cmd != want {
			t.Fatalf("cmd = %q, want %q", fr.calls[0].cmd, want)
		}
	})

	t.Run("both-from-targets-and-bounded-tail", func(t *testing.T) {
		noisy := strings.Repeat("INFO line\n", 800) + "FINAL MARKER"
		fr := &fakeAPKRunner{results: []sandbox.Result{
			{Output: noisy},
			{Output: "apktool finished"},
		}}
		doc := runAPKDecompileJSON(t, ws, fr, &APKDecompileInput{
			Path:        "/targets/client/app.apk",
			Tool:        "both",
			TimeoutSecs: 9999,
		})
		if doc["success"] != true || doc["apk"] != "/targets/client/app.apk" ||
			doc["java_dir"] != "/workspace/decompiled/java" ||
			doc["smali_dir"] != "/workspace/decompiled/smali" {
			t.Fatalf("both result = %v", doc)
		}
		if len(fr.calls) != 2 ||
			!strings.Contains(fr.calls[0].cmd, "'/targets/client/app.apk'") ||
			!strings.Contains(fr.calls[1].cmd, "'/targets/client/app.apk'") {
			t.Fatalf("calls = %+v", fr.calls)
		}
		if fr.calls[0].timeout > time.Duration(apkMaxTimeout)*time.Second || fr.calls[0].timeout <= time.Duration(apkMaxTimeout-5)*time.Second {
			t.Fatalf("timeout not clamped to %ds: %v", apkMaxTimeout, fr.calls[0].timeout)
		}
		tail, _ := doc["output_tail"].(string)
		if !strings.Contains(tail, "apktool finished") || len(tail) > apkMaxOutputTail+64 {
			t.Fatalf("output_tail unbounded or missing marker (len=%d): %q", len(tail), tail)
		}
	})

	t.Run("missing-lab-binary-hint", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			res  sandbox.Result
			err  error
		}{
			{"exit-127", sandbox.Result{ExitCode: 127, Output: "bash: jadx: command not found"}, nil},
			{"err-not-found", sandbox.Result{Output: "not found"}, exec.ErrNotFound},
		} {
			t.Run(tc.name, func(t *testing.T) {
				fr := &fakeAPKRunner{results: []sandbox.Result{tc.res}, errs: []error{tc.err}}
				doc := runAPKDecompileJSON(t, ws, fr, &APKDecompileInput{Path: "app.apk"})
				if doc["success"] != false {
					t.Fatalf("expected failure, got %v", doc)
				}
				hint, _ := doc["hint"].(string)
				if !strings.Contains(hint, "./parrier.sh build-lab") || !strings.Contains(hint, "apk_inspect") {
					t.Fatalf("missing build-lab hint: %v", doc)
				}
			})
		}
	})

	t.Run("nil-runner-honest-json", func(t *testing.T) {
		doc := runAPKDecompileJSON(t, ws, nil, &APKDecompileInput{Path: "app.apk"})
		if doc["success"] != false || doc["error"] == nil {
			t.Fatalf("nil runner result = %v", doc)
		}
	})

	t.Run("rejects-outdir-escape-and-bad-tool", func(t *testing.T) {
		fr := &fakeAPKRunner{}
		if _, err := runAPKDecompile(context.Background(), ws, fr, &APKDecompileInput{Path: "app.apk", OutDir: "/targets/out"}); err == nil {
			t.Fatal("out_dir under /targets accepted")
		}
		if _, err := runAPKDecompile(context.Background(), ws, fr, &APKDecompileInput{Path: "app.apk", OutDir: "../escape"}); err == nil {
			t.Fatal("out_dir traversal accepted")
		}
		if _, err := runAPKDecompile(context.Background(), ws, fr, &APKDecompileInput{Path: "app.apk", Tool: "ghidra"}); err == nil {
			t.Fatal("unknown tool accepted")
		}
		if len(fr.calls) != 0 {
			t.Fatalf("executor ran despite validation error: %+v", fr.calls)
		}
	})
}

// Verify invoke via tool.InvokableTool interface through Build.
func TestAPKToolsInvokableViaBuild(t *testing.T) {
	ws := newHermesWorkspace(t)
	writeHermesZip(t, filepath.Join(ws.Root, "demo.apk"), map[string][]byte{
		"AndroidManifest.xml": buildSampleAXML(t, true),
		"classes.dex":         []byte("dex"),
	})
	fr := &fakeAPKRunner{results: []sandbox.Result{{Output: "ok"}}}
	built, err := Build(Config{
		Workspace: ws,
		Executor:  fr,
		Hermes:    HermesConfig{Enabled: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]tool.InvokableTool{}
	for _, tl := range built {
		info, _ := tl.Info(context.Background())
		byName[info.Name] = tl
	}

	out, err := byName["apk_inspect"].InvokableRun(context.Background(), `{"path":"demo.apk"}`)
	if err != nil {
		t.Fatalf("apk_inspect: %v", err)
	}
	var insp map[string]any
	if err := json.Unmarshal([]byte(out), &insp); err != nil || insp["success"] != true {
		t.Fatalf("apk_inspect json=%s err=%v", out, err)
	}

	out, err = byName["apk_decompile"].InvokableRun(context.Background(), `{"path":"demo.apk"}`)
	if err != nil {
		t.Fatalf("apk_decompile: %v", err)
	}
	var dec map[string]any
	if err := json.Unmarshal([]byte(out), &dec); err != nil || dec["success"] != true {
		t.Fatalf("apk_decompile json=%s err=%v", out, err)
	}
}

func runAPKInspectJSON(t *testing.T, ws *Workspace, in *APKInspectInput) map[string]any {
	t.Helper()
	out, err := runAPKInspect(ws, in)
	if err != nil {
		t.Fatalf("runAPKInspect: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	return doc
}

func runAPKDecompileJSON(t *testing.T, ws *Workspace, runner sandbox.Runner, in *APKDecompileInput) map[string]any {
	t.Helper()
	out, err := runAPKDecompile(context.Background(), ws, runner, in)
	if err != nil {
		t.Fatalf("runAPKDecompile: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	return doc
}

func toStringSet(v any) map[string]bool {
	out := map[string]bool{}
	list, _ := v.([]any)
	for _, item := range list {
		if s, ok := item.(string); ok {
			out[s] = true
		}
	}
	return out
}

func buildZipBytes(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// appendV2SigBlock inserts a valid APK Signing Block v2/v3 immediately before
// the ZIP Central Directory and adjusts EOCD's central directory offset.
func appendV2SigBlock(t *testing.T, rawZip []byte) []byte {
	t.Helper()
	eocdPos := bytes.LastIndex(rawZip, []byte{0x50, 0x4b, 0x05, 0x06})
	if eocdPos < 0 || eocdPos+22 > len(rawZip) {
		t.Fatal("EOCD not found in synthetic zip")
	}
	cdOffset := int(binary.LittleEndian.Uint32(rawZip[eocdPos+16 : eocdPos+20]))

	// Minimal APK Signing Block: 8-byte size, 16-byte dummy ID-value, 8-byte size, 16-byte magic.
	block := make([]byte, 48)
	binary.LittleEndian.PutUint64(block[0:8], 40)
	binary.LittleEndian.PutUint64(block[24:32], 40)
	copy(block[32:48], apkSigBlockMagic)

	var out bytes.Buffer
	out.Write(rawZip[:cdOffset])
	out.Write(block)
	out.Write(rawZip[cdOffset:])

	res := out.Bytes()
	newEOCD := eocdPos + len(block)
	binary.LittleEndian.PutUint32(res[newEOCD+16:newEOCD+20], uint32(cdOffset+len(block)))
	return res
}

type testAXMLAttrSpec struct {
	ns       string
	name     string
	resID    uint32
	dataType uint8
	data     uint32
	strVal   string
	hasStr   bool
}

type testAXMLBuilder struct {
	strings []string
	index   map[string]uint32
	resIDs  map[string]uint32
	body    bytes.Buffer
}

func newTestAXMLBuilder() *testAXMLBuilder {
	return &testAXMLBuilder{
		index:  map[string]uint32{},
		resIDs: map[string]uint32{},
	}
}

func (b *testAXMLBuilder) intern(s string) uint32 {
	if idx, ok := b.index[s]; ok {
		return idx
	}
	idx := uint32(len(b.strings))
	b.strings = append(b.strings, s)
	b.index[s] = idx
	return idx
}

func (b *testAXMLBuilder) internAttr(name string, resID uint32) uint32 {
	idx := b.intern(name)
	if resID != 0 {
		b.resIDs[name] = resID
	}
	return idx
}

func (b *testAXMLBuilder) startElem(tag string, attrs ...testAXMLAttrSpec) {
	tagIdx := b.intern(tag)
	size := 16 + 20 + len(attrs)*20
	var buf bytes.Buffer
	writeU16(&buf, axmlChunkStartElem)
	writeU16(&buf, 16)
	writeU32(&buf, uint32(size))
	writeU32(&buf, 1)
	writeU32(&buf, 0xFFFFFFFF)
	writeU32(&buf, 0xFFFFFFFF)
	writeU32(&buf, tagIdx)
	writeU16(&buf, 20)
	writeU16(&buf, 20)
	writeU16(&buf, uint16(len(attrs)))
	writeU16(&buf, 0)
	writeU16(&buf, 0)
	writeU16(&buf, 0)
	for _, a := range attrs {
		nsIdx := uint32(0xFFFFFFFF)
		if a.ns != "" {
			nsIdx = b.intern(a.ns)
		}
		nameIdx := b.internAttr(a.name, a.resID)
		rawIdx := uint32(0xFFFFFFFF)
		data := a.data
		if a.hasStr {
			sIdx := b.intern(a.strVal)
			rawIdx = sIdx
			if a.dataType == axmlTypeString {
				data = sIdx
			}
		}
		writeU32(&buf, nsIdx)
		writeU32(&buf, nameIdx)
		writeU32(&buf, rawIdx)
		writeU16(&buf, 8)
		buf.WriteByte(0)
		buf.WriteByte(a.dataType)
		writeU32(&buf, data)
	}
	b.body.Write(buf.Bytes())
}

func (b *testAXMLBuilder) endElem(tag string) {
	tagIdx := b.intern(tag)
	var buf bytes.Buffer
	writeU16(&buf, axmlChunkEndElem)
	writeU16(&buf, 16)
	writeU32(&buf, 24)
	writeU32(&buf, 1)
	writeU32(&buf, 0xFFFFFFFF)
	writeU32(&buf, 0xFFFFFFFF)
	writeU32(&buf, tagIdx)
	b.body.Write(buf.Bytes())
}

func (b *testAXMLBuilder) bytes(utf8 bool) []byte {
	var poolData bytes.Buffer
	offsets := make([]uint32, len(b.strings))
	for i, s := range b.strings {
		offsets[i] = uint32(poolData.Len())
		if utf8 {
			u16 := utf16.Encode([]rune(s))
			writeAXMLUTF8Len(&poolData, len(u16))
			writeAXMLUTF8Len(&poolData, len(s))
			poolData.WriteString(s)
			poolData.WriteByte(0)
		} else {
			u16 := utf16.Encode([]rune(s))
			if len(u16) >= 0x8000 {
				writeU16(&poolData, uint16(0x8000|(len(u16)>>16)))
				writeU16(&poolData, uint16(len(u16)&0xffff))
			} else {
				writeU16(&poolData, uint16(len(u16)))
			}
			for _, c := range u16 {
				writeU16(&poolData, c)
			}
			writeU16(&poolData, 0)
		}
	}
	for poolData.Len()%4 != 0 {
		poolData.WriteByte(0)
	}

	stringsStart := 28 + len(b.strings)*4
	poolSize := stringsStart + poolData.Len()
	var pool bytes.Buffer
	writeU16(&pool, axmlChunkStringPool)
	writeU16(&pool, 28)
	writeU32(&pool, uint32(poolSize))
	writeU32(&pool, uint32(len(b.strings)))
	writeU32(&pool, 0)
	var flags uint32
	if utf8 {
		flags = axmlFlagUTF8
	}
	writeU32(&pool, flags)
	writeU32(&pool, uint32(stringsStart))
	writeU32(&pool, 0)
	for _, off := range offsets {
		writeU32(&pool, off)
	}
	pool.Write(poolData.Bytes())

	var resMap bytes.Buffer
	if len(b.resIDs) > 0 {
		mapSize := 8 + len(b.strings)*4
		writeU16(&resMap, axmlChunkResourceMap)
		writeU16(&resMap, 8)
		writeU32(&resMap, uint32(mapSize))
		for _, s := range b.strings {
			writeU32(&resMap, b.resIDs[s])
		}
	}

	totalSize := 8 + pool.Len() + resMap.Len() + b.body.Len()
	var doc bytes.Buffer
	writeU16(&doc, axmlChunkXML)
	writeU16(&doc, 8)
	writeU32(&doc, uint32(totalSize))
	doc.Write(pool.Bytes())
	doc.Write(resMap.Bytes())
	doc.Write(b.body.Bytes())
	return doc.Bytes()
}

func writeAXMLUTF8Len(buf *bytes.Buffer, n int) {
	if n >= 0x80 {
		buf.WriteByte(byte(0x80 | (n >> 8)))
		buf.WriteByte(byte(n & 0xff))
		return
	}
	buf.WriteByte(byte(n))
}

func writeU16(buf *bytes.Buffer, v uint16) {
	var b [2]byte
	binary.LittleEndian.PutUint16(b[:], v)
	buf.Write(b[:])
}

func writeU32(buf *bytes.Buffer, v uint32) {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	buf.Write(b[:])
}

func buildSampleAXML(t *testing.T, utf8 bool) []byte {
	t.Helper()
	b := newTestAXMLBuilder()
	ns := androidXMLNS
	strAttr := func(attrNS, name string, resID uint32, val string) testAXMLAttrSpec {
		return testAXMLAttrSpec{ns: attrNS, name: name, resID: resID, dataType: axmlTypeString, strVal: val, hasStr: true}
	}
	intAttr := func(name string, resID uint32, val uint32) testAXMLAttrSpec {
		return testAXMLAttrSpec{ns: ns, name: name, resID: resID, dataType: axmlTypeIntDec, data: val}
	}
	boolAttr := func(name string, resID uint32, val bool) testAXMLAttrSpec {
		var d uint32
		if val {
			d = 1
		}
		return testAXMLAttrSpec{ns: ns, name: name, resID: resID, dataType: axmlTypeIntBool, data: d}
	}

	b.startElem("manifest",
		strAttr("", "package", 0, "com.example.vault"),
		strAttr(ns, "versionName", attrIDVersionName, "1.2.3"),
		intAttr("versionCode", attrIDVersionCode, 42),
	)
	b.startElem("uses-sdk",
		intAttr("minSdkVersion", attrIDMinSDKVersion, 24),
		intAttr("targetSdkVersion", attrIDTargetSDKVersion, 34),
	)
	b.endElem("uses-sdk")

	b.startElem("uses-permission", strAttr(ns, "name", attrIDName, "android.permission.INTERNET"))
	b.endElem("uses-permission")
	b.startElem("uses-permission", strAttr(ns, "name", attrIDName, "android.permission.CAMERA"))
	b.endElem("uses-permission")

	b.startElem("application",
		boolAttr("debuggable", attrIDDebuggable, true),
		boolAttr("allowBackup", attrIDAllowBackup, true),
		boolAttr("usesCleartextTraffic", attrIDUsesCleartextTraffic, true),
		testAXMLAttrSpec{ns: ns, name: "networkSecurityConfig", resID: attrIDNetworkSecurityConfig, dataType: axmlTypeReference, data: 0x7f120001},
	)

	// Explicitly exported activity with deep-link intent-filter.
	b.startElem("activity",
		strAttr(ns, "name", attrIDName, "com.example.vault.DeepLinkActivity"),
		strAttr(ns, "permission", attrIDPermission, "com.example.PERM"),
		boolAttr("exported", attrIDExported, true),
	)
	b.startElem("intent-filter")
	b.startElem("action", strAttr(ns, "name", attrIDName, "android.intent.action.VIEW"))
	b.endElem("action")
	b.startElem("data", strAttr(ns, "scheme", attrIDScheme, "myapp"), strAttr(ns, "host", attrIDHost, "auth"))
	b.endElem("data")
	b.endElem("intent-filter")
	b.endElem("activity")

	// Implicitly exported receiver (exported unset + intent-filter).
	b.startElem("receiver", strAttr(ns, "name", attrIDName, "com.example.vault.BootReceiver"))
	b.startElem("intent-filter")
	b.startElem("action", strAttr(ns, "name", attrIDName, "android.intent.action.BOOT_COMPLETED"))
	b.endElem("action")
	b.endElem("intent-filter")
	b.endElem("receiver")

	// Explicitly non-exported service with intent-filter (must be excluded).
	b.startElem("service",
		strAttr(ns, "name", attrIDName, "com.example.vault.InternalService"),
		boolAttr("exported", attrIDExported, false),
	)
	b.startElem("intent-filter")
	b.startElem("action", strAttr(ns, "name", attrIDName, "com.example.INTERNAL"))
	b.endElem("action")
	b.endElem("intent-filter")
	b.endElem("service")

	// Unexported activity with no intent-filter (must be excluded).
	b.startElem("activity", strAttr(ns, "name", attrIDName, "com.example.vault.PrivateActivity"))
	b.endElem("activity")

	// Exported provider without intent-filter (must be included).
	b.startElem("provider",
		strAttr(ns, "name", attrIDName, "com.example.vault.ShareProvider"),
		boolAttr("exported", attrIDExported, true),
	)
	b.endElem("provider")

	b.endElem("application")
	b.endElem("manifest")
	return b.bytes(utf8)
}
