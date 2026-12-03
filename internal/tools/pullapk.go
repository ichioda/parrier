package tools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"

	"parrier/internal/android"
)

// PullAPKInput is the pull_apk schema.
type PullAPKInput struct {
	Package string `json:"package,omitempty" jsonschema:"description=Android package id whose installed APKs are pulled (defaults to the run target package)"`
	Device  string `json:"device,omitempty" jsonschema:"description=Target device serial (default: the only connected adb device)"`
}

const (
	// pullAPKDir is the workspace directory the APKs land in.
	pullAPKDir = "apk"
	// pullAPKTimeout bounds one adb call. A base APK pull can be tens of MB.
	pullAPKTimeout = 3 * time.Minute
	// pullAPKOutputLimit bounds verbatim adb output pasted into a result.
	pullAPKOutputLimit = 400
)

// pullAPKOptions is the seam: the tool fills it from the host, tests inject a
// fake android.Runner (the same transport internal/android fakes).
type pullAPKOptions struct {
	Package string
	Device  string
	ADB     string         // resolved adb path (see android.LocateADB)
	Runner  android.Runner // nil uses android.ExecRunner
	Timeout time.Duration  // per adb call; <=0 uses pullAPKTimeout
}

func newPullAPKTools(ws *Workspace, cfg FridaConfig) ([]tool.InvokableTool, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	pullTool, err := utils.InferTool("pull_apk",
		"Pull the installed APKs of an Android package off the USB device into the workspace using host adb (`shell pm path <pkg>` then `adb pull`). Use it before a static pass on an android:// run, where the target is a package id and exec_command's sandbox has no adb nor the APK file. Every APK pulled is listed with size and sha256; split APKs are all pulled and the base APK is named as `primary` (pass it to hermes_decompile). Nothing is merged, installed, or run.",
		func(ctx context.Context, in *PullAPKInput) (string, error) {
			return runPullAPK(ctx, ws, in, cfg.Package), nil
		})
	if err != nil {
		return nil, err
	}
	return []tool.InvokableTool{pullTool}, nil
}

// runPullAPK resolves the host adb, then pulls. Every outcome is a JSON result
// the agent reads, including the adb-not-found error verbatim.
func runPullAPK(ctx context.Context, ws *Workspace, in *PullAPKInput, defaultPkg string) string {
	if ws == nil {
		return pullAPKJSON(map[string]any{"success": false, "error": "no workspace configured"})
	}
	pkg := firstNonEmpty(in.Package, defaultPkg)
	if pkg == "" {
		return pullAPKJSON(map[string]any{"success": false, "error": "package is required"})
	}
	adbPath, err := android.LocateADB(nil, nil)
	if err != nil {
		return pullAPKJSON(map[string]any{"success": false, "package": pkg, "error": err.Error()})
	}
	return pullAPKJSON(pullAPKs(ctx, ws, pullAPKOptions{Package: pkg, Device: in.Device, ADB: adbPath}))
}

// pullAPKs runs pm path, pulls every apk it names, and digests each file.
func pullAPKs(ctx context.Context, ws *Workspace, opts pullAPKOptions) map[string]any {
	result := map[string]any{"success": false, "package": opts.Package}
	if strings.TrimSpace(opts.ADB) == "" {
		result["error"] = android.ErrADBNotFound.Error()
		return result
	}
	if opts.Runner == nil {
		opts.Runner = android.ExecRunner
	}
	if opts.Timeout <= 0 {
		opts.Timeout = pullAPKTimeout
	}
	result["adb"] = opts.ADB

	dev := firstNonEmpty(opts.Device, os.Getenv("PARRIER_ANDROID_DEVICE"))
	if dev == "" {
		// adb picks the only connected device; name it so the result is honest.
		if out, err := adbDo(ctx, opts, adbArgs("", "get-serialno")...); err == nil {
			if serial := strings.TrimSpace(string(out)); serial != "" && serial != "unknown" {
				dev = serial
			}
		}
	}
	result["device"] = dev

	out, err := adbDo(ctx, opts, adbArgs(dev, "shell", "pm", "path", opts.Package)...)
	if err != nil {
		result["error"] = "pm path failed: " + err.Error()
		return result
	}
	remotes := parsePMPaths(string(out))
	if len(remotes) == 0 {
		result["error"] = fmt.Sprintf("package %s is not installed on %s (`pm path` returned no apk path)",
			opts.Package, firstNonEmpty(dev, "the device"))
		result["pm_path_output"] = pullAPKTruncate(strings.TrimSpace(string(out)))
		return result
	}

	dir, err := ws.resolve(path.Join(pullAPKDir, opts.Package))
	if err != nil {
		result["error"] = err.Error()
		return result
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		result["error"] = err.Error()
		return result
	}

	files := make([]map[string]any, 0, len(remotes))
	failed := make([]map[string]any, 0)
	for _, remote := range remotes {
		name := path.Base(remote)
		dst := filepath.Join(dir, name)
		if out, err := adbDo(ctx, opts, adbArgs(dev, "pull", remote, dst)...); err != nil {
			entry := map[string]any{"name": name, "remote_path": remote, "error": err.Error()}
			if msg := strings.TrimSpace(string(out)); msg != "" {
				entry["output"] = pullAPKTruncate(msg)
			}
			failed = append(failed, entry)
			continue
		}
		sum, size, err := pullAPKDigest(dst)
		if err != nil {
			failed = append(failed, map[string]any{"name": name, "remote_path": remote, "error": "pulled but unreadable: " + err.Error()})
			continue
		}
		files = append(files, map[string]any{
			"name":       name,
			"path":       hermesRel(ws.Root, dst),
			"abs_path":   dst,
			"size_bytes": size,
			"sha256":     sum,
		})
	}

	result["files"] = files
	if len(failed) > 0 {
		result["failed"] = failed
	}
	if len(files) == 0 {
		result["error"] = "no apk could be pulled"
		return result
	}
	primary := ""
	for _, f := range files {
		if f["name"] == "base.apk" {
			primary = f["path"].(string)
			break
		}
	}
	if primary == "" {
		primary = files[0]["path"].(string)
	}
	result["primary"] = primary
	result["success"] = len(failed) == 0
	if len(remotes) > 1 {
		result["note"] = fmt.Sprintf("%d split APKs pulled (base + %d splits). Static analysis uses the base only: pass primary (%s) to hermes_decompile. Splits carry native libs and resources and are listed, not merged — unzip one if a missing .so or asset matters.",
			len(remotes), len(remotes)-1, primary)
	}
	return result
}

// parsePMPaths extracts the apk paths from `pm path <pkg>` output: one
// "package:/data/app/.../base.apk" line per installed apk, several when the app
// ships split APKs. Duplicates are dropped, order is preserved.
func parsePMPaths(out string) []string {
	var paths []string
	seen := make(map[string]bool)
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "package:") {
			continue
		}
		p := strings.TrimSpace(strings.TrimPrefix(line, "package:"))
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		paths = append(paths, p)
	}
	return paths
}

// adbArgs prefixes a serial unless the caller has none (single device).
func adbArgs(serial string, tail ...string) []string {
	if strings.TrimSpace(serial) == "" {
		return tail
	}
	return append([]string{"-s", serial}, tail...)
}

// adbDo runs one adb call under the per-call timeout.
func adbDo(ctx context.Context, opts pullAPKOptions, args ...string) ([]byte, error) {
	cctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	out, err := opts.Runner(cctx, opts.ADB, args...)
	if err != nil {
		if errors.Is(cctx.Err(), context.DeadlineExceeded) {
			return out, fmt.Errorf("adb %s timed out after %s", strings.Join(args, " "), opts.Timeout)
		}
		return out, err
	}
	return out, nil
}

// pullAPKDigest returns the sha256 and byte size of a pulled file.
func pullAPKDigest(p string) (string, int64, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func pullAPKTruncate(s string) string {
	if len(s) <= pullAPKOutputLimit {
		return s
	}
	return s[:pullAPKOutputLimit] + fmt.Sprintf("\n[truncated at %d bytes]", pullAPKOutputLimit)
}

func pullAPKJSON(v any) string {
	data, _ := json.MarshalIndent(v, "", "  ")
	return string(data)
}
