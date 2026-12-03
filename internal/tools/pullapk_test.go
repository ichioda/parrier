package tools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"parrier/internal/android"
)

const pullTestPkg = "com.example.app"

// fakeADB is one fake android.Runner: canned replies by joined argv, and pulls
// that write the local destination the way adb does.
type fakeADB struct {
	replies map[string]string
	errs    map[string]error
	pulls   map[string]string // remote path -> file body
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
	for i, arg := range args {
		if arg != "pull" || i+2 >= len(args) {
			continue
		}
		remote, dst := args[i+1], args[i+2]
		body, ok := f.pulls[remote]
		if !ok {
			return []byte("adb: error: failed to stat remote object 'invalid argument'"),
				fmt.Errorf("exit status 1: adb: error: remote object '%s' does not exist", remote)
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(dst, []byte(body), 0o644); err != nil {
			return nil, err
		}
		return []byte("1 file pulled."), nil
	}
	return nil, fmt.Errorf("fake adb: unexpected call %q", key)
}

func (f *fakeADB) called(substr string) bool {
	for _, call := range f.calls {
		if strings.Contains(call, substr) {
			return true
		}
	}
	return false
}

func newPullWorkspace(t *testing.T) *Workspace {
	t.Helper()
	ws, err := NewWorkspace(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return ws
}

func pullTestDoc(t *testing.T, result map[string]any) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal([]byte(pullAPKJSON(result)), &doc); err != nil {
		t.Fatalf("result is not JSON: %v", err)
	}
	return doc
}

func TestParsePMPaths(t *testing.T) {
	single := "package:/data/app/~~abc==/com.example.app-def==/base.apk\r\n"
	if got := parsePMPaths(single); len(got) != 1 || got[0] != "/data/app/~~abc==/com.example.app-def==/base.apk" {
		t.Fatalf("single: %v", got)
	}

	multi := "package:/data/app/~~abc==/com.example.app-def==/base.apk\n" +
		"package:/data/app/~~abc==/com.example.app-def==/split_config.arm64_v8a.apk\n" +
		"package:/data/app/~~abc==/com.example.app-def==/split_config.xxhdpi.apk\n" +
		"package:/data/app/~~abc==/com.example.app-def==/base.apk\n"
	got := parsePMPaths(multi)
	if len(got) != 3 {
		t.Fatalf("multi: want 3 (deduped), got %d: %v", len(got), got)
	}
	if !strings.HasSuffix(got[0], "base.apk") || !strings.HasSuffix(got[2], "split_config.xxhdpi.apk") {
		t.Fatalf("multi order: %v", got)
	}

	for _, junk := range []string{"", "\n", "Error: package com.nope not found\n", "package:\n"} {
		if got := parsePMPaths(junk); len(got) != 0 {
			t.Fatalf("want none for %q, got %v", junk, got)
		}
	}
}

func TestPullAPKSingleAPK(t *testing.T) {
	ws := newPullWorkspace(t)
	remote := "/data/app/~~abc==/" + pullTestPkg + "-def==/base.apk"
	const body = "PK\x03\x04 base apk bytes"
	fake := &fakeADB{
		replies: map[string]string{
			"-s emulator-5554 shell pm path " + pullTestPkg: "package:" + remote + "\n",
		},
		pulls: map[string]string{remote: body},
	}
	doc := pullTestDoc(t, pullAPKs(context.Background(), ws, pullAPKOptions{
		Package: pullTestPkg, Device: "emulator-5554", ADB: "/fake/adb", Runner: fake.run,
	}))

	if doc["success"] != true {
		t.Fatalf("want success, got %v", doc)
	}
	if doc["device"] != "emulator-5554" || doc["package"] != pullTestPkg {
		t.Fatalf("device/package: %v", doc)
	}
	if doc["note"] != nil {
		t.Fatalf("single apk must not carry a split note: %v", doc["note"])
	}
	if doc["primary"] != pullAPKDir+"/"+pullTestPkg+"/base.apk" {
		t.Fatalf("primary: %v", doc["primary"])
	}

	files, ok := doc["files"].([]any)
	if !ok || len(files) != 1 {
		t.Fatalf("files: %v", doc["files"])
	}
	file := files[0].(map[string]any)
	want := sha256.Sum256([]byte(body))
	if file["sha256"] != hex.EncodeToString(want[:]) {
		t.Fatalf("sha256: %v", file["sha256"])
	}
	if file["size_bytes"] != float64(len(body)) {
		t.Fatalf("size: %v", file["size_bytes"])
	}
	abs, _ := file["abs_path"].(string)
	if onDisk, err := os.ReadFile(abs); err != nil || string(onDisk) != body {
		t.Fatalf("pulled file at %q: %v", abs, err)
	}
	if !strings.HasPrefix(abs, ws.Root) {
		t.Fatalf("abs path escapes workspace: %q", abs)
	}
}

func TestPullAPKSplitAPKs(t *testing.T) {
	ws := newPullWorkspace(t)
	dir := "/data/app/~~abc==/" + pullTestPkg + "-def=="
	base, abi, dpi := dir+"/base.apk", dir+"/split_config.arm64_v8a.apk", dir+"/split_config.xxhdpi.apk"
	fake := &fakeADB{
		replies: map[string]string{
			"-s emulator-5554 shell pm path " + pullTestPkg: "package:" + base + "\npackage:" + abi + "\npackage:" + dpi + "\n",
		},
		pulls: map[string]string{base: "base", abi: "abi", dpi: "dpi"},
	}
	doc := pullTestDoc(t, pullAPKs(context.Background(), ws, pullAPKOptions{
		Package: pullTestPkg, Device: "emulator-5554", ADB: "/fake/adb", Runner: fake.run,
	}))

	if doc["success"] != true {
		t.Fatalf("want success, got %v", doc)
	}
	if files := doc["files"].([]any); len(files) != 3 {
		t.Fatalf("want 3 pulled files, got %d", len(files))
	}
	if doc["primary"] != pullAPKDir+"/"+pullTestPkg+"/base.apk" {
		t.Fatalf("primary must be the base apk: %v", doc["primary"])
	}
	note, _ := doc["note"].(string)
	if !strings.Contains(note, "split APK") || !strings.Contains(note, "hermes_decompile") {
		t.Fatalf("split note: %q", note)
	}
}

func TestPullAPKNotInstalled(t *testing.T) {
	ws := newPullWorkspace(t)
	fake := &fakeADB{replies: map[string]string{"-s emulator-5554 shell pm path com.nope": ""}}
	doc := pullTestDoc(t, pullAPKs(context.Background(), ws, pullAPKOptions{
		Package: "com.nope", Device: "emulator-5554", ADB: "/fake/adb", Runner: fake.run,
	}))
	if doc["success"] != false {
		t.Fatalf("want failure, got %v", doc)
	}
	errText, _ := doc["error"].(string)
	if !strings.Contains(errText, "com.nope is not installed") {
		t.Fatalf("error: %q", errText)
	}
	if fake.called("pull") {
		t.Fatalf("must not pull when pm path is empty: %v", fake.calls)
	}
}

func TestPullAPKPartialPullFailure(t *testing.T) {
	ws := newPullWorkspace(t)
	dir := "/data/app/~~abc==/" + pullTestPkg + "-def=="
	base, abi := dir+"/base.apk", dir+"/split_config.arm64_v8a.apk"
	fake := &fakeADB{
		replies: map[string]string{
			"-s emulator-5554 shell pm path " + pullTestPkg: "package:" + base + "\npackage:" + abi + "\n",
		},
		// The split is missing from the pull map, so adb fails on it.
		pulls: map[string]string{base: "base"},
	}
	doc := pullTestDoc(t, pullAPKs(context.Background(), ws, pullAPKOptions{
		Package: pullTestPkg, Device: "emulator-5554", ADB: "/fake/adb", Runner: fake.run,
	}))

	if doc["success"] != false {
		t.Fatalf("partial pull must not report success: %v", doc)
	}
	files := doc["files"].([]any)
	if len(files) != 1 || files[0].(map[string]any)["name"] != "base.apk" {
		t.Fatalf("partial list not kept: %v", files)
	}
	failed, ok := doc["failed"].([]any)
	if !ok || len(failed) != 1 {
		t.Fatalf("failed list: %v", doc["failed"])
	}
	entry := failed[0].(map[string]any)
	if !strings.Contains(entry["error"].(string), "split_config.arm64_v8a.apk") {
		t.Fatalf("failed error must name the adb failure: %v", entry)
	}
	if doc["primary"] != pullAPKDir+"/"+pullTestPkg+"/base.apk" {
		t.Fatalf("primary: %v", doc["primary"])
	}
}

func TestPullAPKDeviceDefaultsToAdbSerial(t *testing.T) {
	ws := newPullWorkspace(t)
	remote := "/data/app/~~abc==/" + pullTestPkg + "-def==/base.apk"
	fake := &fakeADB{
		replies: map[string]string{
			"get-serialno": "R58M12345\n",
			"-s R58M12345 shell pm path " + pullTestPkg: "package:" + remote + "\n",
		},
		pulls: map[string]string{remote: "base"},
	}
	doc := pullTestDoc(t, pullAPKs(context.Background(), ws, pullAPKOptions{
		Package: pullTestPkg, ADB: "/fake/adb", Runner: fake.run,
	}))
	if doc["success"] != true || doc["device"] != "R58M12345" {
		t.Fatalf("device: %v", doc)
	}
	if !fake.called("-s R58M12345 pull " + remote) {
		t.Fatalf("pull did not target the resolved serial: %v", fake.calls)
	}
}

func TestPullAPKDeviceFallsBackToEnv(t *testing.T) {
	ws := newPullWorkspace(t)
	remote := "/data/app/~~abc==/" + pullTestPkg + "-def==/base.apk"
	t.Setenv("PARRIER_ANDROID_DEVICE", "emulator-5556")

	fake := &fakeADB{
		replies: map[string]string{
			"-s emulator-5556 shell pm path " + pullTestPkg: "package:" + remote + "\n",
		},
		pulls: map[string]string{remote: "base"},
	}
	doc := pullTestDoc(t, pullAPKs(context.Background(), ws, pullAPKOptions{
		Package: pullTestPkg, ADB: "/fake/adb", Runner: fake.run,
	}))
	if doc["success"] != true || doc["device"] != "emulator-5556" {
		t.Fatalf("device: %v", doc)
	}
	if fake.called("get-serialno") {
		t.Fatalf("must not probe get-serialno when PARRIER_ANDROID_DEVICE is set: %v", fake.calls)
	}
	if !fake.called("-s emulator-5556 pull " + remote) {
		t.Fatalf("pull did not target PARRIER_ANDROID_DEVICE: %v", fake.calls)
	}

	// Explicit device always wins over PARRIER_ANDROID_DEVICE.
	explicitFake := &fakeADB{
		replies: map[string]string{
			"-s emulator-5554 shell pm path " + pullTestPkg: "package:" + remote + "\n",
		},
		pulls: map[string]string{remote: "base"},
	}
	doc = pullTestDoc(t, pullAPKs(context.Background(), ws, pullAPKOptions{
		Package: pullTestPkg, Device: "emulator-5554", ADB: "/fake/adb", Runner: explicitFake.run,
	}))
	if doc["success"] != true || doc["device"] != "emulator-5554" {
		t.Fatalf("explicit device should override env: %v", doc)
	}
}

func TestPullAPKADBMissing(t *testing.T) {
	ws := newPullWorkspace(t)
	doc := pullTestDoc(t, pullAPKs(context.Background(), ws, pullAPKOptions{Package: pullTestPkg}))
	if doc["success"] != false || doc["error"] != android.ErrADBNotFound.Error() {
		t.Fatalf("want the adb-not-found error verbatim, got %v", doc)
	}
}

func TestPullAPKRequiresPackage(t *testing.T) {
	ws := newPullWorkspace(t)
	out := runPullAPK(context.Background(), ws, &PullAPKInput{}, "")
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	if doc["success"] != false || doc["error"] != "package is required" {
		t.Fatalf("package guard: %v", doc)
	}
}

func TestPullAPKWorkspaceEscape(t *testing.T) {
	ws := newPullWorkspace(t)
	remote := "/data/app/x/base.apk"
	fake := &fakeADB{
		replies: map[string]string{"shell pm path ../../etc": "package:" + remote + "\n"},
		pulls:   map[string]string{remote: "base"},
	}
	doc := pullTestDoc(t, pullAPKs(context.Background(), ws, pullAPKOptions{
		Package: "../../etc", ADB: "/fake/adb", Runner: fake.run,
	}))
	if doc["success"] != false {
		t.Fatalf("escaping package must fail: %v", doc)
	}
	if fake.called("pull") {
		t.Fatalf("must not pull on a path escape: %v", fake.calls)
	}
}

func TestNewPullAPKToolsGated(t *testing.T) {
	ws := newPullWorkspace(t)
	disabled, err := newPullAPKTools(ws, FridaConfig{Enabled: false, Package: pullTestPkg})
	if err != nil || disabled != nil {
		t.Fatalf("disabled must yield no tools: %v %v", disabled, err)
	}
	enabled, err := newPullAPKTools(ws, FridaConfig{Enabled: true, Package: pullTestPkg})
	if err != nil {
		t.Fatal(err)
	}
	if len(enabled) != 1 {
		t.Fatalf("want 1 tool, got %d", len(enabled))
	}
	info, err := enabled[0].Info(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if info.Name != "pull_apk" {
		t.Fatalf("tool name: %q", info.Name)
	}
}
