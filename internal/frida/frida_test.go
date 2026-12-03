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
		"device_unreachable", "process_not_running", "package_not_found", "compile_error",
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
