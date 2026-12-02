package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"

	"parrier/internal/android"
	"parrier/internal/frida"
)

// FridaConfig enables the dynamic instrumentation tools. Package is the
// default spawn/attach target: the android:// package under test.
type FridaConfig struct {
	Enabled bool
	Package string
}

// FridaSpawnInput is the frida_spawn_hook schema.
type FridaSpawnInput struct {
	Package string `json:"package,omitempty" jsonschema:"description=Android package id to spawn (defaults to the run target package)"`
	Script  string `json:"script" jsonschema:"description=JavaScript source loaded before the app main thread resumes"`
	Timeout int    `json:"timeout,omitempty" jsonschema:"description=Seconds to collect send() messages (default 8, max 120)"`
}

// FridaAttachInput is the frida_attach schema.
type FridaAttachInput struct {
	Target  string `json:"target,omitempty" jsonschema:"description=Running package id or numeric pid (defaults to the run target package)"`
	Script  string `json:"script" jsonschema:"description=JavaScript source to load into the running app"`
	Timeout int    `json:"timeout,omitempty" jsonschema:"description=Seconds to collect send() messages (default 8, max 120)"`
}

// FridaEnumerateInput is the frida_enumerate schema.
type FridaEnumerateInput struct {
	Pattern string `json:"pattern,omitempty" jsonschema:"description=classes: substring of the Java class name (empty lists everything). methods: glob 'class!method', e.g. '*uncrackable*!verify*'"`
	Kind    string `json:"kind,omitempty" jsonschema:"description=classes (default) or methods"`
	Target  string `json:"target,omitempty" jsonschema:"description=Package id or pid to inspect (defaults to the run target package)"`
	Spawn   bool   `json:"spawn,omitempty" jsonschema:"description=Spawn the target first instead of attaching to a running app"`
	Timeout int    `json:"timeout,omitempty" jsonschema:"description=Seconds to collect messages (default 8, max 120)"`
}

// FridaAppListInput is the frida_list_apps schema.
type FridaAppListInput struct {
	Filter string `json:"filter,omitempty" jsonschema:"description=Case-insensitive substring on package id or app name"`
}

// FridaProcessListInput is the frida_list_procs schema.
type FridaProcessListInput struct {
	Filter string `json:"filter,omitempty" jsonschema:"description=Case-insensitive substring on process name"`
}

// EnsureFridaInput is the ensure_frida schema.
type EnsureFridaInput struct {
	Device string `json:"device,omitempty" jsonschema:"description=Target device serial (default: first online adb device)"`
}

const (
	// fridaMessageLimit bounds one tool result; the driver already caps at 1000.
	fridaMessageLimit = 200
	// fridaListLimit bounds list_apps/list_procs rows.
	fridaListLimit = 200
	// fridaScriptErrorLimit bounds surfaced script exceptions.
	fridaScriptErrorLimit = 5
)

func newFridaTools(cfg FridaConfig) ([]tool.InvokableTool, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	ensureTool, err := utils.InferTool("ensure_frida",
		"Install and start the pinned frida-server ("+frida.ServerVersion+") on the USB Android device. Idempotent: an already-running matching server is left alone; a download happens only when the server is missing or mismatched, and its pinned sha256 is verified before pushing. Root is required. Call this once before the other frida_* tools, and again after an adb/frida connection failure: it first attempts a bounded non-destructive adb reconnect and waits for Android boot (never adb kill-server), then repairs only a missing/stale frida-server. Retry spawn/attach yourself after recovery; they are not auto-replayed.",
		func(ctx context.Context, in *EnsureFridaInput) (string, error) {
			adbPath, err := android.LocateADB(nil, nil)
			if err != nil {
				return fridaJSON(map[string]any{"success": false, "error": err.Error()}), nil
			}
			report, err := android.EnsureFridaServer(ctx, android.FridaOptions{ADB: adbPath, Device: in.Device})
			if err != nil {
				return fridaJSON(map[string]any{"success": false, "error": err.Error()}), nil
			}
			return fridaJSON(map[string]any{
				"success": true, "serial": report.Serial, "arch": report.Arch,
				"version": report.Version, "path": report.Path, "action": report.Action,
			}), nil
		})
	if err != nil {
		return nil, err
	}
	spawnTool, err := utils.InferTool("frida_spawn_hook",
		"Spawn an Android app with JavaScript already loaded, before the app's main thread runs. Use it to defeat startup root/emulator checks or to read crypto initialized at startup. The script's send() payloads come back as JSON messages; script exceptions are reported separately.",
		func(ctx context.Context, in *FridaSpawnInput) (string, error) {
			pkg := firstNonEmpty(in.Package, cfg.Package)
			if strings.TrimSpace(pkg) == "" {
				return "", fmt.Errorf("package is required")
			}
			res, err := frida.RunSpawn(ctx, pkg, in.Script, secondsToWindow(in.Timeout))
			if err != nil {
				return fridaJSON(map[string]any{"success": false, "error": err.Error()}), nil
			}
			return fridaSessionResult("spawn", pkg, res), nil
		})
	if err != nil {
		return nil, err
	}
	attachTool, err := utils.InferTool("frida_attach",
		"Attach to an already running Android app and load JavaScript into it. Use for hooks that act on user/UI activity after the app is up. The script's send() payloads come back as JSON messages; script exceptions are reported separately.",
		func(ctx context.Context, in *FridaAttachInput) (string, error) {
			target := firstNonEmpty(in.Target, cfg.Package)
			if strings.TrimSpace(target) == "" {
				return "", fmt.Errorf("attach target is required")
			}
			res, err := frida.RunAttach(ctx, target, in.Script, secondsToWindow(in.Timeout))
			if err != nil {
				return fridaJSON(map[string]any{"success": false, "error": err.Error()}), nil
			}
			return fridaSessionResult("attach", target, res), nil
		})
	if err != nil {
		return nil, err
	}
	enumerateTool, err := utils.InferTool("frida_enumerate",
		"Enumerate loaded Java classes or methods in an Android app process. kind=classes filters Java.enumerateLoadedClasses by class-name substring; kind=methods runs Java.enumerateMethods with a 'class!method' glob and returns flat class/method rows. Spawns the target when spawn=true, otherwise attaches to the running app.",
		func(ctx context.Context, in *FridaEnumerateInput) (string, error) {
			script, kind, err := fridaEnumerateScript(in.Kind, in.Pattern)
			if err != nil {
				return "", err
			}
			target := firstNonEmpty(in.Target, cfg.Package)
			if strings.TrimSpace(target) == "" {
				return "", fmt.Errorf("target is required")
			}
			window := secondsToWindow(in.Timeout)
			var res *frida.Result
			if in.Spawn {
				res, err = frida.RunSpawn(ctx, target, script, window)
			} else {
				res, err = frida.RunAttach(ctx, target, script, window)
			}
			if err != nil {
				return fridaJSON(map[string]any{"success": false, "kind": kind, "error": err.Error()}), nil
			}
			out := map[string]any{"success": true, "kind": kind, "target": target, "spawned": in.Spawn}
			if !res.OK {
				out["success"] = false
				out["error"] = res.Error
				return fridaJSON(out), nil
			}
			payload, errs := fridaEnumeration(res.DecodeMessages())
			if payload != nil {
				out["result"] = payload
			}
			if len(errs) > 0 {
				out["script_errors"] = errs
			}
			out["message_count"] = len(res.Messages)
			return fridaJSON(out), nil
		})
	if err != nil {
		return nil, err
	}
	appsTool, err := utils.InferTool("frida_list_apps",
		"List installed applications on the USB Android device with their package ids, names and running pids. Use it to confirm the package id to spawn.",
		func(ctx context.Context, in *FridaAppListInput) (string, error) {
			apps, err := frida.ListApps(ctx)
			if err != nil {
				return fridaJSON(map[string]any{"success": false, "error": err.Error()}), nil
			}
			filter := strings.ToLower(strings.TrimSpace(in.Filter))
			items := make([]frida.App, 0, len(apps))
			for _, app := range apps {
				if filter != "" && !strings.Contains(strings.ToLower(app.Identifier), filter) && !strings.Contains(strings.ToLower(app.Name), filter) {
					continue
				}
				items = append(items, app)
			}
			sort.Slice(items, func(i, j int) bool { return items[i].Identifier < items[j].Identifier })
			capped, more := fridaCap(items)
			return fridaJSON(fridaListResult("apps", len(items), capped, more)), nil
		})
	if err != nil {
		return nil, err
	}
	procsTool, err := utils.InferTool("frida_list_procs",
		"List running processes on the USB Android device with their pids. Use it to find a pid to attach to or to confirm an app is running.",
		func(ctx context.Context, in *FridaProcessListInput) (string, error) {
			procs, err := frida.ListProcesses(ctx)
			if err != nil {
				return fridaJSON(map[string]any{"success": false, "error": err.Error()}), nil
			}
			filter := strings.ToLower(strings.TrimSpace(in.Filter))
			items := make([]frida.Process, 0, len(procs))
			for _, proc := range procs {
				if filter != "" && !strings.Contains(strings.ToLower(proc.Name), filter) {
					continue
				}
				items = append(items, proc)
			}
			sort.Slice(items, func(i, j int) bool { return items[i].Name < items[j].Name })
			capped, more := fridaCap(items)
			return fridaJSON(fridaListResult("procs", len(items), capped, more)), nil
		})
	if err != nil {
		return nil, err
	}
	return []tool.InvokableTool{ensureTool, spawnTool, attachTool, enumerateTool, appsTool, procsTool}, nil
}

// fridaEnumerateScript returns the canned, self-contained script for one
// enumeration kind.
func fridaEnumerateScript(kind, pattern string) (string, string, error) {
	kind = strings.ToLower(strings.TrimSpace(kind))
	if kind == "" {
		kind = "classes"
	}
	pattern = strings.TrimSpace(pattern)
	literal, err := json.Marshal(pattern)
	if err != nil {
		return "", "", err
	}
	switch kind {
	case "classes":
		return `import Java from 'frida-java-bridge';
Java.perform(function () {
  var pattern = ` + string(literal) + `;
  var all = Java.enumerateLoadedClassesSync();
  var matched = [];
  for (var i = 0; i < all.length; i++) {
    if (!pattern || all[i].indexOf(pattern) !== -1) matched.push(all[i]);
  }
  send({kind: "classes", pattern: pattern, matched: matched.length, total_loaded: all.length,
        items: matched.slice(0, 2000)});
});`, kind, nil
	case "methods":
		if pattern == "" {
			return "", kind, fmt.Errorf("methods needs a glob pattern such as '*uncrackable*!verify*'")
		}
		return `import Java from 'frida-java-bridge';
Java.perform(function () {
  var pattern = ` + string(literal) + `;
  var groups = Java.enumerateMethods(pattern);
  var items = [];
  for (var i = 0; i < groups.length; i++) {
    var group = groups[i];
    var classes = group.classes || [];
    for (var j = 0; j < classes.length; j++) {
      var cls = classes[j];
      var methods = cls.methods || [];
      for (var k = 0; k < methods.length; k++) {
        items.push({class: cls.name, method: methods[k]});
      }
    }
  }
  send({kind: "methods", pattern: pattern, matched: items.length, items: items.slice(0, 2000)});
});`, kind, nil
	default:
		return "", kind, fmt.Errorf("kind must be classes or methods")
	}
}

// fridaSessionResult renders one spawn/attach result: messages, script
// exceptions, and honest truncation markers.
func fridaSessionResult(mode, target string, res *frida.Result) string {
	out := map[string]any{"success": res.OK, "mode": mode, "target": target}
	if !res.OK {
		out["error"] = res.Error
		return fridaJSON(out)
	}
	messages := res.DecodeMessages()
	shown := messages
	omitted := 0
	if len(shown) > fridaMessageLimit {
		omitted = len(shown) - fridaMessageLimit
		shown = shown[:fridaMessageLimit]
	}
	out["message_count"] = len(messages)
	out["messages"] = shown
	if omitted > 0 {
		out["messages_omitted"] = omitted
	}
	if res.Truncated {
		out["driver_truncated"] = true
	}
	if errs := fridaScriptErrors(messages); len(errs) > 0 {
		out["script_errors"] = errs
	}
	return fridaJSON(out)
}

// fridaEnumeration extracts the payload of the canned send() call, or reports
// the scripts errors when no payload arrived.
func fridaEnumeration(messages []frida.Message) (any, []map[string]any) {
	errs := fridaScriptErrors(messages)
	for _, msg := range messages {
		if msg.Type != "send" || len(msg.Payload) == 0 {
			continue
		}
		var payload any
		if err := json.Unmarshal(msg.Payload, &payload); err != nil {
			continue
		}
		return payload, errs
	}
	return nil, errs
}

func fridaScriptErrors(messages []frida.Message) []map[string]any {
	var out []map[string]any
	for _, msg := range messages {
		if msg.Type != "error" {
			continue
		}
		entry := map[string]any{"error": firstNonEmpty(msg.Description, "script error")}
		if msg.Stack != "" {
			entry["stack"] = msg.Stack
		}
		if msg.FileName != "" {
			entry["file"] = msg.FileName
			entry["line"] = msg.LineNumber
		}
		out = append(out, entry)
		if len(out) >= fridaScriptErrorLimit {
			break
		}
	}
	return out
}

func fridaListResult(kind string, total int, items any, omitted int) map[string]any {
	out := map[string]any{"success": true, "kind": kind, "total": total, "items": items}
	if omitted > 0 {
		out["truncated"] = omitted
	}
	return out
}

func fridaCap[T any](items []T) ([]T, int) {
	if len(items) > fridaListLimit {
		return items[:fridaListLimit], len(items) - fridaListLimit
	}
	return items, 0
}

func fridaJSON(v any) string {
	data, _ := json.MarshalIndent(v, "", "  ")
	return string(data)
}

func secondsToWindow(seconds int) time.Duration {
	if seconds <= 0 {
		return frida.DefaultTimeout
	}
	return time.Duration(seconds) * time.Second
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
