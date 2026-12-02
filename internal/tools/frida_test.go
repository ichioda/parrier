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
	if err != nil || len(on) != 6 {
		t.Fatalf("enabled tools=%v err=%v", on, err)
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
