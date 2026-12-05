package frida

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDriverFileEmbedded(t *testing.T) {
	path, err := driverPath()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	script := string(data)
	if !strings.Contains(script, "get_usb_device") || !strings.Contains(script, "--spawn") {
		t.Fatalf("driver.py is missing its control flow: %d bytes", len(script))
	}
}

func TestDecodeResultFlattensMessages(t *testing.T) {
	res, err := decode([]byte(`{"ok":true,"messages":[{"message":{"type":"send","payload":{"k":"v"}},"data_base64":"AA=="}]}`), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	msgs := res.DecodeMessages()
	if len(msgs) != 1 {
		t.Fatalf("messages=%+v", msgs)
	}
	if msgs[0].Type != "send" || string(msgs[0].Payload) != `{"k":"v"}` || msgs[0].DataBase64 != "AA==" {
		t.Fatalf("message=%+v", msgs[0])
	}
}

func TestDecodeFailureFallsBackToStderr(t *testing.T) {
	_, err := decode(nil, []byte("Traceback (most recent call last):\n  boom\n"), errors.New("exit status 1"))
	if err == nil || !strings.Contains(err.Error(), "Traceback") {
		t.Fatalf("err=%v", err)
	}
}

// Frida's error envelope is camelCase (fileName/lineNumber/columnNumber), not
// the snake_case the Message tags used to claim.
func TestDecodeErrorEnvelopeCamelCase(t *testing.T) {
	raw := `{"ok":true,"messages":[{"message":{"type":"error",` +
		`"description":"ReferenceError: 'Java' is not defined",` +
		`"stack":"at <anonymous>","fileName":"/agent/x.js","lineNumber":3,"columnNumber":7}}]}`
	res, err := decode([]byte(raw), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	msgs := res.DecodeMessages()
	if len(msgs) != 1 {
		t.Fatalf("messages=%+v", msgs)
	}
	m := msgs[0]
	if m.Type != "error" || m.FileName != "/agent/x.js" || m.LineNumber != 3 || m.ColumnNumber != 7 {
		t.Fatalf("error message did not populate file/line/column: %+v", m)
	}
}

// The driver now adds session/timing/counts and a diagnosis alongside the
// unchanged {ok,messages,truncated} shape.
func TestDecodeSessionMetadata(t *testing.T) {
	raw := `{"ok":true,"messages":[],"truncated":false,"message_count":3,"error_count":1,` +
		`"error_class":"process_died","hint":"process died in-window",` +
		`"prelude":{"installed":["install.root.file"],"skipped":["skip.rootbeer"],` +
		`"fired":{"bypass.File.exists":{"count":11,"first":{"tag":"bypass.File.exists","path":"/system/bin/su"}}},` +
		`"detector_candidates":["a.RootCheck"]},` +
		`"session":{"spawned":true,"pid":1234,"resumed":true,"detached_reason":"process-terminated"},` +
		`"timing":{"window_s":8,"elapsed_s":2.5,"first_msg_s":0.1,"last_msg_s":1.2,"ended_early":true}}`
	res, err := decode([]byte(raw), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.MessageCount != 3 || res.ErrorCount != 1 {
		t.Fatalf("counts: msg=%d err=%d", res.MessageCount, res.ErrorCount)
	}
	if res.ErrorClass != "process_died" || res.Hint == "" {
		t.Fatalf("diagnosis: class=%q hint=%q", res.ErrorClass, res.Hint)
	}
	if res.Prelude == nil || len(res.Prelude.Installed) != 1 || res.Prelude.Installed[0] != "install.root.file" ||
		len(res.Prelude.Skipped) != 1 || res.Prelude.Skipped[0] != "skip.rootbeer" {
		t.Fatalf("prelude=%+v", res.Prelude)
	}
	if f := res.Prelude.Fired["bypass.File.exists"]; f.Count != 11 || !strings.Contains(string(f.First), "/system/bin/su") ||
		len(res.Prelude.DetectorCandidates) != 1 {
		t.Fatalf("prelude fired/candidates=%+v", res.Prelude)
	}
	if res.Session == nil || !res.Session.Spawned || res.Session.Pid != 1234 || !res.Session.Resumed ||
		res.Session.DetachedReason != "process-terminated" {
		t.Fatalf("session=%+v", res.Session)
	}
	if res.Timing == nil || res.Timing.WindowS != 8 || res.Timing.ElapsedS != 2.5 || !res.Timing.EndedEarly {
		t.Fatalf("timing=%+v", res.Timing)
	}
}

// classifyCase exercises the driver's Python mapping on fixed strings, offline
// (import driver; frida is only imported inside main()). Skips without python.
func TestDriverErrorClassMapping(t *testing.T) {
	python, err := LocatePython(nil, nil)
	if err != nil {
		t.Skipf("no python: %v", err)
	}
	driver, err := driverPath()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(driver)
	script := `import sys; sys.path.insert(0, sys.argv[1]); import driver as d; print(
  d.classify_failure("no USB device reachable through frida: x"),
  d.classify_failure("%s: boom" % "ProcessNotFoundError", "ProcessNotFoundError"),
  d.classify_failure("TransportError: timeout was reached", "TransportError"),
  d.classify_failure("Error: unable to find application with identifier 'x'"),
  d.classify_failure("compile failed: SyntaxError"),
  d.classify_session(["com.x.ClassNotFoundException: y"], None, 5),
  d.classify_session(["ReferenceError: 'Java' is not defined"], None, 5),
  d.classify_session(["TypeError: not a function"], None, 0),
  d.classify_session([], "process-terminated", 0),
  d.classify_session([], None, 0),
  d.classify_session([], None, 4),
)`
	out, err := exec.Command(python, "-c", script, dir).CombinedOutput()
	if err != nil {
		t.Fatalf("python classify run failed: %v\n%s", err, out)
	}
	got := strings.Fields(strings.TrimSpace(string(out)))
	want := []string{
		"device_unreachable", "process_not_running", "session_timeout", "package_not_found", "compile_error",
		"class_not_loaded", "missing_bridge_import", "script_error", "process_died", "no_messages", "None",
	}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("case %d: got %q want %q", i, got[i], want[i])
		}
	}
}

func TestDriverAttachResolvePreludeAndDoneSentinel(t *testing.T) {
	python, err := LocatePython(nil, nil)
	if err != nil {
		t.Skipf("no python: %v", err)
	}
	driver, err := driverPath()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(driver)
	script := `import sys
sys.path.insert(0, sys.argv[1])
import driver as d

class FakeApp:
    def __init__(self, identifier, name, pid):
        self.identifier = identifier
        self.name = name
        self.pid = pid

class FakeDevice:
    def enumerate_applications(self):
        return [
            FakeApp("owasp.mstg.uncrackable3", "Uncrackable Level 3", 4242),
            FakeApp("com.stopped.app", "Stopped", 0),
        ]

    def enumerate_processes(self):
        return [
            type("Proc", (), {"pid": 4242, "name": "Uncrackable Level 3"})(),
            type("Proc", (), {"pid": 4243, "name": "owasp.mstg.uncrackable3"})(),
        ]

dev = FakeDevice()
assert d.resolve_attach_target(dev, "owasp.mstg.uncrackable3") == 4242
assert d.resolve_attach_target(dev, "9999") == 9999
assert d.resolve_attach_target(dev, "com.stopped.app") == "com.stopped.app"
assert d.resolve_attach_target(dev, "Uncrackable Level 3") == "Uncrackable Level 3"

assert d.find_running_target(dev, "owasp.mstg.uncrackable3") == 4242
assert d.find_running_target(dev, "4242") == 4242
assert d.find_running_target(dev, "4243") == 4243
assert d.find_running_target(dev, "com.stopped.app") == 0
assert d.find_running_target(dev, "99999") == 0

assert d.classify_prelude_payload({"tag": "install.root.file", "layer": "root"}) == ("installed", "install.root.file")
assert d.classify_prelude_payload({"tag": "skip.rootbeer", "error": "x"}) == ("skipped", "skip.rootbeer")
assert d.classify_prelude_payload({"tag": "miss.root_classes", "classes": []}) == ("skipped", "miss.root_classes")
assert d.classify_prelude_payload({"hook": "unpin", "done": True}) == ("installed", "hook.unpin")
assert d.classify_prelude_payload({"hook": "check_code_test", "done": True}) == (None, None)
assert d.classify_prelude_payload({"tag": "bypass.okhttp3"}) == ("fired", "bypass.okhttp3")
assert d.classify_prelude_payload({"tag": "bypass.File.exists", "path": "/system/bin/su"}) == ("fired", "bypass.File.exists")
assert d.classify_prelude_payload({"secret": "flag"}) == (None, None)
assert d.classify_prelude_payload({"hook": "bypass", "detector_candidates": ["a.Root"]}) == ("candidates", "bypass")

assert d.is_done_sentinel({"done": True}) is True
assert d.is_done_sentinel({"secret": "flag", "done": True}) is True
assert d.is_done_sentinel({"hook": "check_code_test", "ok": False, "done": True}) is True
assert d.is_done_sentinel({"hook": "check_code_test", "done": True}) is True
assert d.is_done_sentinel({"__parrier_done": True}) is True
assert d.is_done_sentinel({"hook": "unpin", "done": True}) is False
assert d.is_done_sentinel({"tag": "install.x", "done": True}) is False
assert d.is_done_sentinel({"secret": "flag"}) is False
print("ok")
`
	out, err := exec.Command(python, "-c", script, dir).CombinedOutput()
	if err != nil {
		t.Fatalf("python helper test failed: %v\n%s", err, out)
	}
	if strings.TrimSpace(string(out)) != "ok" {
		t.Fatalf("unexpected output: %q", string(out))
	}
}

func TestClampWindow(t *testing.T) {
	if got := clampWindow(0); got != DefaultTimeout {
		t.Fatalf("window=%v", got)
	}
	if got := clampWindow(time.Hour); got != MaxTimeout {
		t.Fatalf("window=%v", got)
	}
}

// The images pip-install the host frida module; it must be the exact version
// of the frida-server EnsureFridaServer installs, or every spawn aborts.
func TestDockerfilesPinServerVersion(t *testing.T) {
	for _, path := range []string{"../../docker/Dockerfile", "../../containers/Dockerfile.lab"} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if want := "ARG FRIDA_VERSION=" + ServerVersion; !strings.Contains(string(data), want) {
			t.Errorf("%s does not pin %q", path, want)
		}
	}
}
