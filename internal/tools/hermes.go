package tools

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"

	"parrier/internal/frida"
	"parrier/internal/sandbox"
)

// HermesConfig gates the hermes_decompile tool. It is enabled for dynamic
// android runs (a bundle pulled off the device) and for local-APK runs (the
// bundle packed inside the APK).
type HermesConfig struct {
	Enabled bool
}

// HermesDecompileInput is the hermes_decompile schema.
type HermesDecompileInput struct {
	Path   string `json:"path" jsonschema:"description=React Native APK/zip, or an already extracted assets/index.android.bundle inside the workspace"`
	OutDir string `json:"out_dir,omitempty" jsonschema:"description=Workspace directory for the extracted bundle and its disassembly (default hermes)"`
	Mode   string `json:"mode,omitempty" jsonschema:"description=both (default): header + disassembly + pseudo-JS; disasm: header + disassembly only; decompile: header + pseudo-JS only"`
}

const (
	hermesDefaultOutDir = "hermes"
	// hermesTimeout bounds one hermes-dec invocation.
	hermesTimeout = 180 * time.Second
	// hermesHeadBytes is magic (3 bytes) plus padding to the version field.
	hermesHeadBytes = 12
	// hermesBundleMaxBytes bounds one extracted bundle.
	hermesBundleMaxBytes = 256 << 20
	// hermesDetailLimit bounds verbatim tool output pasted into a result.
	hermesDetailLimit = 4000
)

// Bundle kinds reported by hermes_decompile.
const (
	hermesKindBytecode = "hermes-bytecode"
	hermesKindPlainJS  = "plain-js"
	hermesKindUnknown  = "unknown"
)

// Modes accepted by hermes_decompile.
const (
	hermesModeBoth      = "both"
	hermesModeDisasm    = "disasm"
	hermesModeDecompile = "decompile"
)

// hermesMagic is the first three bytes of the Hermes bytecode file header
// (0x1F1903C103BC1FC6 little endian).
var hermesMagic = []byte{0xC6, 0x1F, 0xBC}

// hermesBundleNames are the paths a React Native bundle takes inside an APK,
// most common first.
var hermesBundleNames = []string{
	"assets/index.android.bundle",
	"assets/index.bundle",
	"res/raw/index.android.bundle",
}

// hermesVersionRe picks the version row out of hbc-file-parser's ASCII table.
var hermesVersionRe = regexp.MustCompile(`(?mi)^\|\s*Version\s*\|\s*(\d+)`)

func newHermesTools(ws *Workspace, cfg HermesConfig) ([]tool.InvokableTool, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	decompileTool, err := utils.InferTool("hermes_decompile",
		"Decompile a React Native bundle with hermes-dec (P1sec). Give it an APK/zip (assets/index.android.bundle is extracted into out_dir) or an already extracted .bundle — on an android:// run pull the APK with pull_apk first and pass its primary. The bundle is sniffed first: plain JavaScript is returned readable in place, Hermes bytecode is run through hbc-file-parser (header incl. bytecode version), hbc-disassembler (<name>.hasm) and hbc-decompiler (<name>.js, pseudo-code: readable but not valid JavaScript). Read the outputs with read_file. On failure the hermes-dec stderr is returned verbatim with the command that produced it.",
		func(ctx context.Context, in *HermesDecompileInput) (string, error) {
			return runHermesDecompile(ctx, ws, in)
		})
	if err != nil {
		return nil, err
	}
	return []tool.InvokableTool{decompileTool}, nil
}

// runHermesDecompile extracts, sniffs, and (for bytecode) disassembles and
// decompiles one bundle. Every outcome, including failure, is a JSON result:
// the agent reads it instead of guessing.
func runHermesDecompile(ctx context.Context, ws *Workspace, in *HermesDecompileInput) (string, error) {
	if ws == nil {
		return "", fmt.Errorf("no workspace configured")
	}
	mode, err := hermesMode(in.Mode)
	if err != nil {
		return "", err
	}
	src, err := resolveHermesInput(ws, in.Path)
	if err != nil {
		return "", err
	}
	outDir, err := ws.resolve(firstNonEmpty(in.OutDir, hermesDefaultOutDir))
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return "", err
	}

	result := map[string]any{"success": false, "mode": mode}
	bundle, entry, err := hermesBundle(src, outDir)
	if err != nil {
		result["error"] = err.Error()
		return hermesJSON(result), nil
	}
	result["bundle_path"] = hermesRel(ws.Root, bundle)
	if entry != "" {
		result["apk_entry"] = entry
	}

	kind, err := hermesSniffFile(bundle)
	result["kind"] = kind
	if err != nil {
		result["error"] = err.Error()
		return hermesJSON(result), nil
	}
	sizes := map[string]int64{"bundle": hermesSize(bundle)}
	result["sizes"] = sizes
	if kind == hermesKindPlainJS {
		result["success"] = true
		result["readable"] = true
		result["hint"] = "plain JavaScript bundle: read bundle_path directly with read_file, no disassembly needed"
		return hermesJSON(result), nil
	}

	if err := hermesParseHeader(ctx, bundle, result); err != nil {
		result["error"] = err.Error()
		return hermesJSON(result), nil
	}
	if mode == hermesModeBoth || mode == hermesModeDisasm {
		hasm := filepath.Join(outDir, filepath.Base(bundle)+".hasm")
		if detail, err := hermesRun(ctx, "disassembler", bundle, hasm); err != nil {
			result["error"] = detail
			result["hint"] = "hermes-dec supports bytecode versions 51-99; check bytecode_version above against the p1sec opcode table, then fall back to runtime bridge/network hooks (android_dynamic_frida skill)."
			return hermesJSON(result), nil
		}
		result["hasm_path"] = hermesRel(ws.Root, hasm)
		sizes["hasm"] = hermesSize(hasm)
	}
	if mode == hermesModeBoth || mode == hermesModeDecompile {
		js := filepath.Join(outDir, filepath.Base(bundle)+".js")
		if detail, err := hermesRun(ctx, "decompiler", bundle, js); err != nil {
			result["error"] = detail
			result["hint"] = "decompilation failed; a disasm-only run (mode=\"disasm\") usually still works"
			return hermesJSON(result), nil
		}
		result["decompiled_path"] = hermesRel(ws.Root, js)
		sizes["decompiled"] = hermesSize(js)
		result["hint"] = "decompiled_path is pseudo-code: readable but not valid JavaScript. Grep both files for login/auth/token/fetch(/https:// hosts with exec_command."
	}
	result["success"] = true
	return hermesJSON(result), nil
}

// resolveHermesInput resolves a read-only input APK or bundle path. It tries the
// workspace jail first, then allows read-only paths strictly inside the targets
// root ($PARRIER_TARGETS_DIR or /targets) after resolving symlinks.
func resolveHermesInput(ws *Workspace, raw string) (string, error) {
	if ws == nil {
		return "", fmt.Errorf("no workspace configured")
	}
	resolved, wsErr := ws.resolve(raw)
	if wsErr == nil {
		return resolved, nil
	}
	targetsRoot := strings.TrimSpace(os.Getenv("PARRIER_TARGETS_DIR"))
	if targetsRoot == "" {
		targetsRoot = sandbox.TargetsMount
	}
	targetsRoot = filepath.Clean(targetsRoot)

	p := strings.TrimSpace(raw)
	var candidate string
	switch {
	case hasAliasPrefix(p, sandbox.TargetsMount), hasAliasPrefix(p, `\targets`):
		tail := strings.TrimPrefix(p, sandbox.TargetsMount)
		tail = strings.TrimPrefix(tail, `\targets`)
		tail = strings.TrimLeft(tail, "\\/")
		candidate = filepath.Join(targetsRoot, filepath.FromSlash(tail))
	case filepath.IsAbs(p) || (len(p) > 1 && p[1] == ':'):
		clean := filepath.Clean(p)
		realRoot, _ := filepath.EvalSymlinks(targetsRoot)
		if !pathWithin(targetsRoot, clean) && (realRoot == "" || !pathWithin(realRoot, clean)) {
			return "", wsErr
		}
		candidate = clean
	default:
		return "", wsErr
	}

	st, err := os.Stat(targetsRoot)
	if err != nil {
		return "", fmt.Errorf("targets directory %q unavailable: %w", targetsRoot, err)
	}
	if !st.IsDir() {
		return "", fmt.Errorf("targets root %q is not a directory", targetsRoot)
	}
	realRoot, err := filepath.EvalSymlinks(targetsRoot)
	if err != nil {
		return "", err
	}
	if !pathWithin(targetsRoot, candidate) && !pathWithin(realRoot, candidate) {
		return "", wsErr
	}
	realPath, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", err
	}
	if !pathWithin(realRoot, realPath) || filepath.Clean(realPath) == filepath.Clean(realRoot) {
		return "", fmt.Errorf("path escapes targets directory: %s", raw)
	}
	return realPath, nil
}

func hermesMode(mode string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", hermesModeBoth:
		return hermesModeBoth, nil
	case hermesModeDisasm:
		return hermesModeDisasm, nil
	case hermesModeDecompile:
		return hermesModeDecompile, nil
	}
	return "", fmt.Errorf(`mode must be "both", "disasm" or "decompile", got %q`, mode)
}

// hermesBundle returns the bundle file: the APK/zip entry extracted into
// outDir, or src itself when it is not a zip (an already extracted bundle).
func hermesBundle(src, outDir string) (bundle, entry string, err error) {
	st, err := os.Stat(src)
	if err != nil {
		return "", "", err
	}
	if st.IsDir() {
		return "", "", fmt.Errorf("%s is a directory; pass an APK/zip or the extracted .bundle file", filepath.Base(src))
	}
	zr, err := zip.OpenReader(src)
	if err != nil {
		// Not a zip: the caller already pulled the bundle off the APK.
		return src, "", nil
	}
	defer func() { _ = zr.Close() }()

	for _, f := range zr.File {
		name := path.Clean(strings.TrimPrefix(filepath.ToSlash(f.Name), "/"))
		for _, candidate := range hermesBundleNames {
			if !strings.EqualFold(name, candidate) {
				continue
			}
			if f.UncompressedSize64 > hermesBundleMaxBytes {
				return "", "", fmt.Errorf("%s in %s is %d bytes, larger than the %d byte extraction limit", candidate, filepath.Base(src), f.UncompressedSize64, hermesBundleMaxBytes)
			}
			dst := filepath.Join(outDir, filepath.Base(name))
			if err := hermesExtract(f, dst); err != nil {
				return "", "", err
			}
			return dst, candidate, nil
		}
	}
	return "", "", fmt.Errorf("no React Native bundle in %s (looked for %s)", filepath.Base(src), strings.Join(hermesBundleNames, ", "))
}

func hermesExtract(f *zip.File, dst string) error {
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	written, copyErr := io.Copy(out, io.LimitReader(rc, hermesBundleMaxBytes))
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if written == 0 {
		return fmt.Errorf("%s is empty inside the archive", filepath.Base(dst))
	}
	return nil
}

// hermesSniffFile classifies a bundle by its header bytes.
func hermesSniffFile(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return hermesKindUnknown, err
	}
	defer func() { _ = f.Close() }()
	head := make([]byte, hermesHeadBytes)
	n, err := io.ReadFull(f, head)
	if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
		return hermesKindUnknown, err
	}
	kind := hermesSniffBytes(head[:n])
	if kind == hermesKindUnknown {
		return kind, fmt.Errorf("not a React Native bundle: no Hermes magic (% X) and not plain text JavaScript", hermesMagic)
	}
	return kind, nil
}

// hermesSniffBytes classifies the first bytes of a bundle: Hermes bytecode
// magic, or printable text (plain JS). A NUL byte rules out plain JavaScript.
func hermesSniffBytes(head []byte) string {
	if len(head) >= len(hermesMagic) && bytes.Equal(head[:len(hermesMagic)], hermesMagic) {
		return hermesKindBytecode
	}
	if len(head) == 0 {
		return hermesKindUnknown
	}
	for _, b := range head {
		if b == 0 {
			return hermesKindUnknown
		}
	}
	return hermesKindPlainJS
}

// hermesVersionFrom extracts the bytecode version from hbc-file-parser output.
func hermesVersionFrom(header string) int {
	m := hermesVersionRe.FindStringSubmatch(header)
	if len(m) != 2 {
		return 0
	}
	version, err := strconv.Atoi(m[1])
	if err != nil {
		return 0
	}
	return version
}

// hermesModules maps a subcommand to the hermes_dec module that implements it.
// The pip package ships console scripts only, but every entry module keeps an
// `if __name__ == '__main__'` guard, so `python -m <module>` runs the same main
// without depending on the interpreter's Scripts directory being on PATH.
var hermesModules = map[string]string{
	"file-parser":  "hermes_dec.parsers.hbc_file_parser",
	"disassembler": "hermes_dec.disassembly.hbc_disassembler",
	"decompiler":   "hermes_dec.decompilation.hbc_decompiler",
}

// hermesCommand builds the argv prefix for one hermes-dec subcommand.
// $PARRIER_HBC_BIN replaces the binary: it is invoked as `<bin> <subcommand>
// args...`, which is also how tests inject a stub.
// hermesCommand builds the argv prefix for one hermes-dec subcommand. The
// sandbox image pins hermes-dec at build time; nothing is installed at run time.
// $PARRIER_HBC_BIN replaces the binary: it is invoked as `<bin> <subcommand>
// args...`, which is also how tests inject a stub.
func hermesCommand(getenv func(string) string, lookPath func(string) (string, error), sub string) ([]string, error) {
	module, ok := hermesModules[sub]
	if !ok {
		return nil, fmt.Errorf("unknown hermes-dec subcommand %q", sub)
	}
	if bin := strings.TrimSpace(getenv("PARRIER_HBC_BIN")); bin != "" {
		return []string{bin, sub}, nil
	}
	python, err := frida.LocatePython(getenv, lookPath)
	if err != nil {
		return nil, err
	}
	return []string{python, "-m", module}, nil
}

// hermesParseHeader runs hbc-file-parser and stores the bytecode version in
// result. Its stdout is the full header table; only the version row is kept.
func hermesParseHeader(ctx context.Context, bundle string, result map[string]any) error {
	argv, err := hermesCommand(os.Getenv, exec.LookPath, "file-parser")
	if err != nil {
		return err
	}
	stdout, stderr, err := hermesExec(ctx, argv, bundle)
	detail := hermesTruncate(firstNonEmpty(strings.TrimSpace(stderr), strings.TrimSpace(stdout)), hermesDetailLimit)
	if err != nil {
		return fmt.Errorf("%s failed on %s: %w\n%s", strings.Join(argv, " "), filepath.Base(bundle), err, detail)
	}
	version := hermesVersionFrom(stdout)
	result["bytecode_version"] = version
	if version > 0 && (version < 51 || version > 99) {
		result["hint"] = fmt.Sprintf("bytecode version %d is outside the 51-99 range hermes-dec documents; expect opcode gaps", version)
	}
	return nil
}

// hermesRun runs hbc-disassembler or hbc-decompiler into outPath and returns
// the verbatim stderr (plus the command name) when it fails.
func hermesRun(ctx context.Context, sub, bundle, outPath string) (string, error) {
	argv, err := hermesCommand(os.Getenv, exec.LookPath, sub)
	if err != nil {
		return "", err
	}
	_, stderr, err := hermesExec(ctx, argv, bundle, outPath)
	if err == nil {
		return "", nil
	}
	detail := strings.TrimSpace(stderr)
	if detail == "" {
		detail = strings.TrimSpace(err.Error())
	}
	return fmt.Sprintf("%s exited with %v: %s", strings.Join(argv, " "), err, hermesTruncate(detail, hermesDetailLimit)), err
}

// hermesExec runs one bounded hermes-dec command.
func hermesExec(ctx context.Context, argv []string, args ...string) (stdout, stderr string, err error) {
	if len(argv) == 0 {
		return "", "", fmt.Errorf("empty hermes-dec command")
	}
	callCtx, cancel := context.WithTimeout(ctx, hermesTimeout)
	defer cancel()
	cmd := exec.CommandContext(callCtx, argv[0], append(append([]string{}, argv[1:]...), args...)...)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	cmd.WaitDelay = 5 * time.Second
	err = cmd.Run()
	return out.String(), errOut.String(), err
}

func hermesSize(p string) int64 {
	st, err := os.Stat(p)
	if err != nil {
		return 0
	}
	return st.Size()
}

func hermesRel(root, target string) string {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return target
	}
	return filepath.ToSlash(rel)
}

func hermesTruncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + fmt.Sprintf("\n[truncated at %d bytes]", max)
}

func hermesJSON(v any) string {
	data, _ := json.MarshalIndent(v, "", "  ")
	return string(data)
}
