package tools

import (
	"encoding/json"
	"strings"
	"testing"

	"parrier/internal/frida"
)

func TestNewFridaToolsDisabledAndEnabled(t *testing.T) {
	off, err := newFridaTools(FridaConfig{})
	if err != nil || len(off) != 0 {
		t.Fatalf("disabled tools=%v err=%v", off, err)
	}
	on, err := newFridaTools(FridaConfig{Enabled: true, Package: "owasp.mstg.uncrackable1"})
	if err != nil || len(on) != 7 {
		t.Fatalf("enabled tools=%v err=%v", on, err)
	}
}

func TestFridaEnumerateModulesKind(t *testing.T) {
	script, kind, err := fridaEnumerateScript("modules", "libfoo")
	if err != nil || kind != "modules" || !strings.Contains(script, "enumerateModules") || !strings.Contains(script, "getModuleByName") {
		t.Fatalf("modules kind=%q err=%v script=%q", kind, err, script)
	}
	// Empty pattern still compiles to a module listing.
	if s, _, err := fridaEnumerateScript("modules", ""); err != nil || !strings.Contains(s, "enumerateModules") {
		t.Fatalf("modules empty pattern: err=%v", err)
	}
}

func TestFridaCannedScript(t *testing.T) {
	for _, m := range []string{"unpin", "bypass", "http_capture"} {
		s, err := fridaCannedScript(m, "")
		if err != nil || !strings.Contains(s, "import Java from 'frida-java-bridge'") {
			t.Fatalf("mode %s: err=%v", m, err)
		}
	}
	// Native modes are pure-native: no Java bridge, but must compile to a hook.
	if s, err := fridaCannedScript("native_unpin", ""); err != nil || !strings.Contains(s, "libssl.so") || !strings.Contains(s, "set_custom_verify") {
		t.Fatalf("native_unpin: err=%v", err)
	}
	// flutter_unpin: empty pattern leaves the signature disabled; a pattern is injected as a JS string literal.
	if s, err := fridaCannedScript("flutter_unpin", ""); err != nil || !strings.Contains(s, "libflutter.so") || !strings.Contains(s, `FLUTTER_VERIFY_PATTERN = ""`) {
		t.Fatalf("flutter_unpin empty: err=%v", err)
	}
	if s, err := fridaCannedScript("flutter_unpin", "FF 20 03 D5"); err != nil || !strings.Contains(s, `FLUTTER_VERIFY_PATTERN = "FF 20 03 D5"`) {
		t.Fatalf("flutter_unpin pattern: err=%v script=%q", err, s)
	}
	if s, err := fridaCannedScript("trace", "*Main!verify*"); err != nil || !strings.Contains(s, "enumerateMethods") || !strings.Contains(s, "near_miss") {
		t.Fatalf("trace: err=%v script=%q", err, s)
	}
	if _, err := fridaCannedScript("trace", ""); err == nil {
		t.Fatal("trace without a glob must be rejected")
	}
	if _, err := fridaCannedScript("bogus", ""); err == nil {
		t.Fatal("unknown mode must be rejected")
	}
}

func TestFridaEnumerateScripts(t *testing.T) {
	script, kind, err := fridaEnumerateScript("", "com.example")
	if err != nil || kind != "classes" || !strings.Contains(script, "enumerateLoadedClassesSync") {
		t.Fatalf("classes kind=%q script=%q err=%v", kind, script, err)
	}
	script, kind, err = fridaEnumerateScript("methods", "*uncrackable*!verify*")
	if err != nil || kind != "methods" || !strings.Contains(script, "enumerateMethods") {
		t.Fatalf("methods kind=%q script=%q err=%v", kind, script, err)
	}
	if _, _, err := fridaEnumerateScript("methods", ""); err == nil {
		t.Fatal("methods without a glob must be rejected")
	}
	if _, _, err := fridaEnumerateScript("bogus", "x"); err == nil {
		t.Fatal("unknown kind must be rejected")
	}
}

func TestFridaSessionResultSurfacesScriptErrors(t *testing.T) {
	res := &frida.Result{OK: true, Messages: []json.RawMessage{
		json.RawMessage(`{"message":{"type":"send","payload":{"key":"abc"}}}`),
		json.RawMessage(`{"message":{"type":"error","description":"ReferenceError: nope","stack":"at <anonymous>"}}`),
	}}
	out := fridaSessionResult("spawn", "owasp.mstg.uncrackable1", res)
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("result is not JSON: %v\n%s", err, out)
	}
	if doc["success"] != true || doc["message_count"] != float64(2) {
		t.Fatalf("result=%s", out)
	}
	if !strings.Contains(out, "ReferenceError: nope") {
		t.Fatalf("script error not surfaced: %s", out)
	}
}
