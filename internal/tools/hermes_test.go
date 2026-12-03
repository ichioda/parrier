package tools

import (
	"archive/zip"
	"context"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestHermesSniffBytes(t *testing.T) {
	head := []byte{0xC6, 0x1F, 0xBC, 0x03, 0xC1, 0x03, 0x19, 0x1F, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(head[8:], 96)
	if kind := hermesSniffBytes(head); kind != hermesKindBytecode {
		t.Fatalf("hermes header: kind=%q", kind)
	}
	if kind := hermesSniffBytes(head[:3]); kind != hermesKindBytecode {
		t.Fatalf("magic only: kind=%q", kind)
	}
	if kind := hermesSniffBytes([]byte("var app = require('./App');\n")); kind != hermesKindPlainJS {
		t.Fatalf("plain js: kind=%q", kind)
	}
	// NUL bytes rule out JavaScript; this is neither format.
	if kind := hermesSniffBytes([]byte{0x7f, 'E', 'L', 'F', 0x00, 0x01}); kind != hermesKindUnknown {
		t.Fatalf("binary: kind=%q", kind)
	}
	if kind := hermesSniffBytes(nil); kind != hermesKindUnknown {
		t.Fatalf("empty: kind=%q", kind)
	}
}

func TestHermesVersionFrom(t *testing.T) {
	header := "+-------------------------------------------------------------------------+\n" +
		"| Version                      | 94                                       |\n" +
		"+-------------------------------------------------------------------------+\n"
	if got := hermesVersionFrom(header); got != 94 {
		t.Fatalf("version=%d", got)
	}
	if got := hermesVersionFrom("no table here"); got != 0 {
		t.Fatalf("unparsable header version=%d", got)
	}
}

func TestHermesModeValidation(t *testing.T) {
	for _, ok := range []string{"", "both", "disasm", "decompile", " DISASM "} {
		if _, err := hermesMode(ok); err != nil {
			t.Fatalf("mode %q rejected: %v", ok, err)
		}
	}
	if _, err := hermesMode("everything"); err == nil {
		t.Fatal("unknown mode must be rejected")
	}
}

func TestNewHermesToolsDisabledAndEnabled(t *testing.T) {
	ws := newHermesWorkspace(t)
	off, err := newHermesTools(ws, HermesConfig{})
	if err != nil || len(off) != 0 {
		t.Fatalf("disabled tools=%v err=%v", off, err)
	}
	on, err := newHermesTools(ws, HermesConfig{Enabled: true})
	if err != nil || len(on) != 1 {
		t.Fatalf("enabled tools=%v err=%v", on, err)
	}
}

func TestHermesPlainJSBundle(t *testing.T) {
	ws := newHermesWorkspace(t)
	apk := filepath.Join(ws.Root, "app.apk")
	writeHermesZip(t, apk, map[string][]byte{"assets/index.android.bundle": []byte("var login = '/api/v1/login';\n")})

	doc := runHermesJSON(t, ws, &HermesDecompileInput{Path: "app.apk"})
	if doc["success"] != true || doc["kind"] != hermesKindPlainJS || doc["readable"] != true {
		t.Fatalf("plain js result=%v", doc)
	}
	if got := doc["apk_entry"]; got != "assets/index.android.bundle" {
		t.Fatalf("apk_entry=%v", got)
	}
	bundle, err := os.ReadFile(filepath.Join(ws.Root, "hermes", "index.android.bundle"))
	if err != nil || !strings.Contains(string(bundle), "/api/v1/login") {
		t.Fatalf("extracted bundle=%q err=%v", bundle, err)
	}
}

func TestHermesBytecodeModes(t *testing.T) {
	ws := newHermesWorkspace(t)
	apk := filepath.Join(ws.Root, "app.apk")
	writeHermesZip(t, apk, map[string][]byte{"res/raw/index.android.bundle": hermesHeaderBytes(96)})
	t.Setenv("PARRIER_HBC_BIN", writeHermesStub(t, hermesStubOK))

	doc := runHermesJSON(t, ws, &HermesDecompileInput{Path: "app.apk"})
	if doc["success"] != true || doc["kind"] != hermesKindBytecode || doc["bytecode_version"] != float64(96) {
		t.Fatalf("bytecode result=%v", doc)
	}
	if doc["hasm_path"] != "hermes/index.android.bundle.hasm" || doc["decompiled_path"] != "hermes/index.android.bundle.js" {
		t.Fatalf("outputs=%v / %v", doc["hasm_path"], doc["decompiled_path"])
	}
	sizes, _ := doc["sizes"].(map[string]any)
	if sizes["bundle"] == float64(0) || sizes["hasm"] == float64(0) || sizes["decompiled"] == float64(0) {
		t.Fatalf("sizes=%v", doc["sizes"])
	}
	hasm, err := os.ReadFile(filepath.Join(ws.Root, "hermes", "index.android.bundle.hasm"))
	if err != nil || !strings.Contains(string(hasm), "hasm") {
		t.Fatalf("hasm=%q err=%v", hasm, err)
	}

	// disasm-only must not invoke the decompiler.
	doc = runHermesJSON(t, ws, &HermesDecompileInput{Path: "app.apk", Mode: "disasm", OutDir: "d"})
	if doc["success"] != true || doc["hasm_path"] == nil || doc["decompiled_path"] != nil {
		t.Fatalf("disasm-only result=%v", doc)
	}

	// decompile-only must not invoke the disassembler.
	doc = runHermesJSON(t, ws, &HermesDecompileInput{Path: "app.apk", Mode: "decompile", OutDir: "c"})
	if doc["success"] != true || doc["decompiled_path"] == nil || doc["hasm_path"] != nil {
		t.Fatalf("decompile-only result=%v", doc)
	}
}

func TestHermesStderrPassthrough(t *testing.T) {
	ws := newHermesWorkspace(t)
	bundle := filepath.Join(ws.Root, "index.android.bundle")
	if err := os.WriteFile(bundle, hermesHeaderBytes(98), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PARRIER_HBC_BIN", writeHermesStub(t, hermesStubFailsDisasm))

	doc := runHermesJSON(t, ws, &HermesDecompileInput{Path: "index.android.bundle"})
	if doc["success"] != false || doc["kind"] != hermesKindBytecode {
		t.Fatalf("failed disasm result=%v", doc)
	}
	errText, _ := doc["error"].(string)
	if !strings.Contains(errText, "unsupported HBC version 98") {
		t.Fatalf("stderr not passed through: %v", doc["error"])
	}
	if !strings.Contains(errText, "disassembler") {
		t.Fatalf("failing command not named: %v", doc["error"])
	}
}

func TestHermesMissingBundle(t *testing.T) {
	ws := newHermesWorkspace(t)
	apk := filepath.Join(ws.Root, "empty.apk")
	writeHermesZip(t, apk, map[string][]byte{"AndroidManifest.xml": []byte("<manifest/>")})

	doc := runHermesJSON(t, ws, &HermesDecompileInput{Path: "empty.apk"})
	if doc["success"] != false {
		t.Fatalf("missing bundle result=%v", doc)
	}
	errText, _ := doc["error"].(string)
	if !strings.Contains(errText, "no React Native bundle") || !strings.Contains(errText, "assets/index.android.bundle") {
		t.Fatalf("error=%q", errText)
	}
}

func TestHermesTargetsInputReadOnly(t *testing.T) {
	ws := newHermesWorkspace(t)
	targetsDir := t.TempDir()
	t.Setenv("PARRIER_TARGETS_DIR", targetsDir)
	t.Setenv("PARRIER_HBC_BIN", writeHermesStub(t, hermesStubOK))

	apk := filepath.Join(targetsDir, "app.apk")
	writeHermesZip(t, apk, map[string][]byte{"assets/index.android.bundle": hermesHeaderBytes(96)})

	doc := runHermesJSON(t, ws, &HermesDecompileInput{Path: "/targets/app.apk"})
	if doc["success"] != true || doc["kind"] != hermesKindBytecode || doc["apk_entry"] != "assets/index.android.bundle" {
		t.Fatalf("targets input result=%v", doc)
	}
	if doc["hasm_path"] != "hermes/index.android.bundle.hasm" || doc["decompiled_path"] != "hermes/index.android.bundle.js" {
		t.Fatalf("outputs must stay inside workspace: %v / %v", doc["hasm_path"], doc["decompiled_path"])
	}
	// Nothing may be written back into the read-only targets directory.
	entries, err := os.ReadDir(targetsDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "app.apk" {
		t.Fatalf("unexpected writes to targets dir: %v", entries)
	}
	// out_dir must never write into /targets.
	if _, err := runHermesDecompile(context.Background(), ws, &HermesDecompileInput{
		Path:   "/targets/app.apk",
		OutDir: "/targets/out",
	}); err == nil {
		t.Fatal("out_dir under /targets must be rejected")
	}
	// Direct path under PARRIER_TARGETS_DIR is also accepted.
	doc = runHermesJSON(t, ws, &HermesDecompileInput{Path: apk, OutDir: "direct"})
	if doc["success"] != true || doc["hasm_path"] != "direct/index.android.bundle.hasm" {
		t.Fatalf("direct targets path result=%v", doc)
	}
}

func TestHermesTargetsRejectsSymlinkEscape(t *testing.T) {
	ws := newHermesWorkspace(t)
	targetsDir := t.TempDir()
	outsideDir := t.TempDir()
	t.Setenv("PARRIER_TARGETS_DIR", targetsDir)

	outsideAPK := filepath.Join(outsideDir, "secret.apk")
	writeHermesZip(t, outsideAPK, map[string][]byte{"assets/index.android.bundle": []byte("var secret = 1;\n")})

	fileLink := filepath.Join(targetsDir, "escape.apk")
	if err := os.Symlink(outsideAPK, fileLink); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	dirLink := filepath.Join(targetsDir, "dirlink")
	if err := os.Symlink(outsideDir, dirLink); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	danglingLink := filepath.Join(targetsDir, "dangling.apk")
	if err := os.Symlink(filepath.Join(outsideDir, "missing.apk"), danglingLink); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	for _, bad := range []string{
		"/targets/escape.apk",
		"/targets/dirlink/secret.apk",
		"/targets/dangling.apk",
		"/targets/../" + filepath.Base(outsideDir) + "/secret.apk",
		"/targets",
		outsideAPK,
	} {
		if _, err := resolveHermesInput(ws, bad); err == nil {
			t.Errorf("resolveHermesInput(%q) should fail", bad)
		}
		if _, err := runHermesDecompile(context.Background(), ws, &HermesDecompileInput{Path: bad}); err == nil {
			t.Errorf("runHermesDecompile(%q) should fail", bad)
		}
	}
}

func newHermesWorkspace(t *testing.T) *Workspace {
	t.Helper()
	ws, err := NewWorkspace(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return ws
}

func runHermesJSON(t *testing.T, ws *Workspace, in *HermesDecompileInput) map[string]any {
	t.Helper()
	out, err := runHermesDecompile(context.Background(), ws, in)
	if err != nil {
		t.Fatalf("runHermesDecompile: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("result is not JSON: %v\n%s", err, out)
	}
	return doc
}

// hermesHeaderBytes is a Hermes BytecodeFileHeader with the real magic and the
// given version.
func hermesHeaderBytes(version uint32) []byte {
	head := []byte{0xC6, 0x1F, 0xBC, 0x03, 0xC1, 0x03, 0x19, 0x1F, 0, 0, 0, 0, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(head[8:], version)
	return head
}

func writeHermesZip(t *testing.T, dst string, entries map[string][]byte) {
	t.Helper()
	out, err := os.Create(dst)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(out)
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
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
}

// Stub failure selectors for writeHermesStub.
const (
	hermesStubOK          = iota // all three subcommands succeed
	hermesStubFailsDisasm        // hbc-disassembler exits 1 with stderr
)

// writeHermesStub writes a fake hermes-dec: it dispatches on the subcommand
// argument and either produces the expected output file or fails the way a
// real unsupported-version run does (nonzero exit, message on stderr).
func writeHermesStub(t *testing.T, failMode int) string {
	t.Helper()
	dir := t.TempDir()
	fail := "disassembler"
	if failMode == hermesStubOK {
		fail = ""
	}
	t.Setenv("PARRIER_HBC_FAIL_ON", fail)
	if runtime.GOOS == "windows" {
		stub := filepath.Join(dir, "hermes-dec-stub.bat")
		// Labels, not parenthesised if-blocks: cmd.exe loses the exit status of
		// `exit /b 1` inside `( ... & ... )`.
		body := "@echo off\r\n" +
			"if \"%1\"==\"file-parser\" goto fileparser\r\n" +
			"if \"%1\"==\"disassembler\" goto disassembler\r\n" +
			"if \"%1\"==\"decompiler\" goto decompiler\r\n" +
			"echo unknown subcommand %1 1>&2\r\n" +
			"exit /b 2\r\n" +
			":fileparser\r\n" +
			"echo ^| Version                      ^| 96                                       ^|\r\n" +
			"exit /b 0\r\n" +
			":disassembler\r\n" +
			"if \"%PARRIER_HBC_FAIL_ON%\"==\"disassembler\" goto fail\r\n" +
			"echo hasm > \"%3\"\r\n" +
			"exit /b 0\r\n" +
			":decompiler\r\n" +
			"if \"%PARRIER_HBC_FAIL_ON%\"==\"decompiler\" goto fail\r\n" +
			"echo hdec > \"%3\"\r\n" +
			"exit /b 0\r\n" +
			":fail\r\n" +
			"echo hermes-dec: unsupported HBC version 98 1>&2\r\n" +
			"exit /b 1\r\n"
		if err := os.WriteFile(stub, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
		return stub
	}
	stub := filepath.Join(dir, "hermes-dec-stub.sh")
	body := "#!/bin/sh\ncase \"$1\" in\n" +
		"  file-parser) echo '| Version                      | 96                                       |' ;;\n" +
		"  disassembler) if [ \"$PARRIER_HBC_FAIL_ON\" = disassembler ]; then echo 'hermes-dec: unsupported HBC version 98' 1>&2; exit 1; fi; echo hasm > \"$3\" ;;\n" +
		"  decompiler) if [ \"$PARRIER_HBC_FAIL_ON\" = decompiler ]; then echo 'hermes-dec: decompiler exploded' 1>&2; exit 1; fi; echo hdec > \"$3\" ;;\n" +
		"  *) echo \"unknown subcommand $1\" 1>&2; exit 2 ;;\n" +
		"esac\n" +
		"exit 0\n"
	if err := os.WriteFile(stub, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return stub
}
