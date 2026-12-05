package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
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
	Modes   string `json:"modes,omitempty" jsonschema:"description=Optional comma-separated canned prelude modes to compose before script (e.g. 'bypass' or 'bypass,unpin') so custom hooks inherit anti-root/anti-Frida/unpin protection in one session"`
	Script  string `json:"script" jsonschema:"description=JavaScript source loaded before the app main thread resumes"`
	Timeout int    `json:"timeout,omitempty" jsonschema:"description=Seconds to collect send() messages (default 8, max 60; keep 8-15 unless waiting on slow UI/network)"`
}

// FridaAttachInput is the frida_attach schema.
type FridaAttachInput struct {
	Target  string `json:"target,omitempty" jsonschema:"description=Running package id or numeric pid (defaults to the run target package)"`
	Modes   string `json:"modes,omitempty" jsonschema:"description=Optional comma-separated canned prelude modes to compose before script (e.g. 'bypass' or 'bypass,unpin')"`
	Script  string `json:"script" jsonschema:"description=JavaScript source to load into the running app"`
	Timeout int    `json:"timeout,omitempty" jsonschema:"description=Seconds to collect send() messages (default 8, max 60; keep 8-15 unless waiting on slow UI/network)"`
}

// FridaEnumerateInput is the frida_enumerate schema.
type FridaEnumerateInput struct {
	Pattern string `json:"pattern,omitempty" jsonschema:"description=classes: substring of the Java class name (empty lists everything). methods: glob 'class!method', e.g. '*uncrackable*!verify*'"`
	Kind    string `json:"kind,omitempty" jsonschema:"description=classes (default), methods, or modules (native .so modules; with a pattern also lists that module's exports)"`
	Target  string `json:"target,omitempty" jsonschema:"description=Package id or pid to inspect (defaults to the run target package)"`
	Modes   string `json:"modes,omitempty" jsonschema:"description=Optional comma-separated canned prelude modes to compose before enumeration (e.g. 'bypass') so anti-Frida/root-protected apps survive spawn enumeration"`
	Spawn   bool   `json:"spawn,omitempty" jsonschema:"description=Spawn the target first instead of attaching to a running app"`
	Timeout int    `json:"timeout,omitempty" jsonschema:"description=Seconds to collect messages (default 8, max 60; keep 8-15 unless waiting on slow UI/network)"`
}

// FridaScriptInput is the frida_script schema: run one or more canned hooking
// modes without writing JS.
type FridaScriptInput struct {
	Mode    string `json:"mode" jsonschema_description:"Canned mode or comma-separated modes (e.g. bypass,unpin): unpin (Java SSL unpin: OkHttp/Conscrypt/TrustManager/NetworkSecurityConfig/TrustKit/Appmattus CT + fallback) | native_unpin (BoringSSL/Cronet libssl.so custom-verify) | flutter_unpin (libflutter.so; pattern = operator-supplied Memory.scan signature) | bypass (root-check + System.exit/Runtime no-op + libc) | trace (log calls for a class!method glob) | http_capture (OkHttp request/response) | crypto (Cipher/SecretKeySpec/IvParameterSpec/Mac/MessageDigest) | storage (SharedPreferences/SQLite/SQLCipher/Keystore/Clipboard) | biometric (BiometricPrompt audit + event-only bypass) | webview (WebView/WebSettings/shouldOverrideUrlLoading) | ipc (Activity/ContextWrapper/Intent.parseUri/ContentResolver)"`
	Pattern string `json:"pattern,omitempty" jsonschema_description:"trace: 'class!method' glob, e.g. '*MainActivity!verify*'. flutter_unpin: a Memory.scan byte signature for the target's libflutter.so verify function (version/arch specific)"`
	Target  string `json:"target,omitempty" jsonschema_description:"Package id or pid (defaults to the run target package)"`
	Spawn   bool   `json:"spawn,omitempty" jsonschema_description:"Spawn the target first instead of attaching to a running app"`
	Timeout int    `json:"timeout,omitempty" jsonschema_description:"Seconds to collect messages (default 8, max 60; keep 8-15 unless waiting on slow UI/network)"`
	Script  string `json:"script,omitempty" jsonschema_description:"Do not pass custom JS here; use frida_spawn_hook or frida_attach (with modes='bypass') instead"`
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

var (
	fridaLocksMu sync.Mutex
	fridaLocks   = map[string]chan struct{}{}
)

// acquireFridaLock serializes Frida/ensure_frida operations per Android device
// across both parallel tool calls within one worker and concurrent workers.
// Waiting respects ctx.Done so pause/seize never blocks, and tool timeouts
// start only after the lock is acquired.
func acquireFridaLock(ctx context.Context, device string) (func(), error) {
	key := strings.TrimSpace(device)
	if key == "" {
		key = strings.TrimSpace(os.Getenv("PARRIER_ANDROID_DEVICE"))
	}
	if key == "" {
		key = "default"
	}
	fridaLocksMu.Lock()
	sem, ok := fridaLocks[key]
	if !ok {
		sem = make(chan struct{}, 1)
		fridaLocks[key] = sem
	}
	fridaLocksMu.Unlock()

	select {
	case sem <- struct{}{}:
		return func() { <-sem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func newFridaTools(cfg FridaConfig) ([]tool.InvokableTool, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	gate := &fridaLookupGate{}
	ensureTool, err := utils.InferTool("ensure_frida",
		"Install and start the pinned frida-server ("+frida.ServerVersion+") on the USB Android device. Idempotent: an already-running matching server is left alone; a download happens only when the server is missing or mismatched, and its pinned sha256 is verified before pushing. Root is required. Call this once before the other frida_* tools, and again after an adb/frida connection failure: it first attempts a bounded non-destructive adb reconnect and waits for Android boot (never adb kill-server), then repairs only a missing/stale frida-server. Retry spawn/attach yourself after recovery; they are not auto-replayed.",
		func(ctx context.Context, in *EnsureFridaInput) (string, error) {
			release, err := acquireFridaLock(ctx, in.Device)
			if err != nil {
				return "", err
			}
			defer release()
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
		"Spawn an Android app with JavaScript already loaded, before the app's main thread runs. Use it to defeat startup root/emulator checks or to read crypto initialized at startup. A custom script is refused until you have called frida_search (e.g. source='codeshare') / frida_get_script to reuse a proven hook or frida_api_doc to verify a Frida 17 API, and again after a custom script throws or never fires. Pass modes (e.g. modes=\"bypass\" or \"bypass,unpin\") to automatically prepend Parrier's canned anti-root/anti-Frida/unpin prelude before your custom script in one session. The call blocks for the whole window, so trigger the code you are observing from the script itself: Java.choose a live instance (poll with setInterval until one exists) or Java.use(...).$new(), call the method, send() its arguments and return value, and send({done: true}) to end the window early. Do not drive the app with adb input taps alongside it. The script's send() payloads come back as JSON messages; prelude bypass fires are summarized under prelude.fired; script exceptions are reported separately.",
		func(ctx context.Context, in *FridaSpawnInput) (string, error) {
			pkg := firstNonEmpty(in.Package, cfg.Package)
			if strings.TrimSpace(pkg) == "" {
				return "", fmt.Errorf("package is required")
			}
			custom := strings.TrimSpace(in.Script) != ""
			if custom {
				if err := gate.check(); err != nil {
					return "", err
				}
			}
			script, err := lintAndPrepareFridaScript(in.Modes, in.Script)
			if err != nil {
				if custom {
					gate.scriptFailed()
				}
				return "", err
			}
			release, err := acquireFridaLock(ctx, "")
			if err != nil {
				return "", err
			}
			defer release()
			res, err := frida.RunSpawn(ctx, pkg, script, secondsToWindow(in.Timeout))
			if err != nil {
				return fridaJSON(map[string]any{"success": false, "error": err.Error()}), nil
			}
			if custom && fridaCustomScriptFailed(res) {
				gate.scriptFailed()
			}
			return fridaSessionResult("spawn", pkg, res), nil
		})
	if err != nil {
		return nil, err
	}
	attachTool, err := utils.InferTool("frida_attach",
		"Attach to an already running Android app and load JavaScript into it. Use for hooks that act on user/UI activity after the app is up. A custom script is refused until you have called frida_search (e.g. source='codeshare') / frida_get_script to reuse a proven hook or frida_api_doc to verify a Frida 17 API, and again after a custom script throws or never fires. Pass modes (e.g. modes=\"bypass\" or \"unpin\") to prepend Parrier's canned prelude before your custom script. The script's send() payloads come back as JSON messages; script exceptions are reported separately.",
		func(ctx context.Context, in *FridaAttachInput) (string, error) {
			target := firstNonEmpty(in.Target, cfg.Package)
			if strings.TrimSpace(target) == "" {
				return "", fmt.Errorf("attach target is required")
			}
			custom := strings.TrimSpace(in.Script) != ""
			if custom {
				if err := gate.check(); err != nil {
					return "", err
				}
			}
			script, err := lintAndPrepareFridaScript(in.Modes, in.Script)
			if err != nil {
				if custom {
					gate.scriptFailed()
				}
				return "", err
			}
			release, err := acquireFridaLock(ctx, "")
			if err != nil {
				return "", err
			}
			defer release()
			res, err := frida.RunAttach(ctx, target, script, secondsToWindow(in.Timeout))
			if err != nil {
				return fridaJSON(map[string]any{"success": false, "error": err.Error()}), nil
			}
			if custom && fridaCustomScriptFailed(res) {
				gate.scriptFailed()
			}
			return fridaSessionResult("attach", target, res), nil
		})
	if err != nil {
		return nil, err
	}
	enumerateTool, err := utils.InferTool("frida_enumerate",
		"Enumerate loaded Java classes or methods, or native modules, in an Android app process. kind=classes filters Java.enumerateLoadedClasses by class-name substring; kind=methods runs Java.enumerateMethods with a 'class!method' glob and returns flat class/method rows; kind=modules lists native .so modules (name/base/size/path), and with a pattern also enumerates the matching module's exports. Spawns the target when spawn=true, otherwise attaches to the running app. Pass modes='bypass' when the app terminates on Frida detection.",
		func(ctx context.Context, in *FridaEnumerateInput) (string, error) {
			script, kind, err := fridaEnumerateScript(in.Kind, in.Pattern)
			if err != nil {
				return "", err
			}
			if strings.TrimSpace(in.Modes) != "" {
				script, err = composeFridaScriptWithModes(in.Modes, script)
				if err != nil {
					return "", err
				}
			}
			target := firstNonEmpty(in.Target, cfg.Package)
			if strings.TrimSpace(target) == "" {
				return "", fmt.Errorf("target is required")
			}
			release, err := acquireFridaLock(ctx, "")
			if err != nil {
				return "", err
			}
			defer release()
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
			fridaClassify(out, res)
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
			fridaMeta(out, res)
			return fridaJSON(out), nil
		})
	if err != nil {
		return nil, err
	}
	scriptTool, err := utils.InferTool("frida_script",
		"Run one or more canned frida hooking scripts without writing JS. Pass a single mode or comma-separated modes (e.g. mode=\"bypass,unpin\" or mode=\"bypass,unpin,http_capture\") to compose them in one session with a single Java bridge import and isolated scopes. Modes: unpin removes Java-layer SSL pinning (OkHttp3 + legacy, Conscrypt TrustManagerImpl, a forced-permissive X509TrustManager, Android NetworkSecurityConfig, TrustKit, Appmattus CT, and a generic checkServerTrusted fallback) so the proxy sees plaintext; native_unpin swaps the BoringSSL custom-verify callback in libssl.so (and Cronet when loaded) for an always-OK one — use it when unpin leaves traffic encrypted (native/Xamarin/Cronet stacks); flutter_unpin targets libflutter.so's statically-linked BoringSSL (scans exports, then an operator-supplied Memory.scan signature passed as pattern); bypass no-ops System.exit/Runtime.exit/halt, neutralizes RootBeer, lies from File.exists and libc fopen/access/stat for suspect paths only, and returns a near-miss list of root/emulator classes; trace takes a 'class!method' glob and logs each call's args/retval/this (deduped so a looping method does not flood the window); http_capture logs OkHttp requests and responses; crypto logs Cipher.init/doFinal (with hex I/O capped at 256 bytes), SecretKeySpec, IvParameterSpec, Mac.doFinal, and MessageDigest.digest; storage logs SharedPreferences, SQLiteDatabase, SQLCipher openDatabase passphrases, KeyGenParameterSpec.Builder, and ClipboardManager; biometric logs BiometricPrompt authenticate hasCryptoObject and invokes onAuthenticationSucceeded when CryptoObject is null (tagged bypass.biometric.event_only); webview logs WebView loadUrl/loadDataWithBaseURL/addJavascriptInterface/evaluateJavascript, WebSettings flags, and WebViewClient.shouldOverrideUrlLoading; ipc logs Activity startActivity/startActivityForResult, ContextWrapper sendBroadcast/startService, Intent.parseUri, and ContentResolver query/openInputStream (action, URI, component, flags, bounded extras). Spawns when spawn=true, otherwise attaches. send() output and script exceptions come back like frida_spawn_hook.",
		func(ctx context.Context, in *FridaScriptInput) (string, error) {
			if strings.TrimSpace(in.Script) != "" {
				return "", fmt.Errorf("frida_script runs canned modes only and does not accept custom JS; use frida_spawn_hook or frida_attach with modes=%q instead", in.Mode)
			}
			script, err := fridaCannedScript(in.Mode, in.Pattern)
			if err != nil {
				return "", err
			}
			target := firstNonEmpty(in.Target, cfg.Package)
			if strings.TrimSpace(target) == "" {
				return "", fmt.Errorf("target is required")
			}
			release, err := acquireFridaLock(ctx, "")
			if err != nil {
				return "", err
			}
			defer release()
			window := secondsToWindow(in.Timeout)
			var res *frida.Result
			if in.Spawn {
				res, err = frida.RunSpawn(ctx, target, script, window)
			} else {
				res, err = frida.RunAttach(ctx, target, script, window)
			}
			if err != nil {
				return fridaJSON(map[string]any{"success": false, "mode": in.Mode, "error": err.Error()}), nil
			}
			modes, err := parseFridaModes(in.Mode)
			if err != nil {
				return "", err
			}
			mode := strings.Join(modes, ",")
			if in.Spawn {
				mode += " (spawn)"
			}
			return fridaSessionResult(mode, target, res), nil
		})
	if err != nil {
		return nil, err
	}
	appsTool, err := utils.InferTool("frida_list_apps",
		"List installed applications on the USB Android device with their package ids, names and running pids. Use it to confirm the package id to spawn.",
		func(ctx context.Context, in *FridaAppListInput) (string, error) {
			release, err := acquireFridaLock(ctx, "")
			if err != nil {
				return "", err
			}
			defer release()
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
			release, err := acquireFridaLock(ctx, "")
			if err != nil {
				return "", err
			}
			defer release()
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
	frodoTools, err := newFrodoTools(defaultFrodoManager, gate)
	if err != nil {
		return nil, err
	}
	out := []tool.InvokableTool{ensureTool, spawnTool, attachTool, enumerateTool, scriptTool, appsTool, procsTool}
	return append(out, frodoTools...), nil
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
// A just-spawned app has not resumed when this runs, so its app classes are
// not loaded yet. Re-read until the loaded-class count is stable (or ~3s).
Java.perform(function () {
  var pattern = ` + string(literal) + `;
  var last = -1, tries = 0;
  function scan() {
    var all = Java.enumerateLoadedClassesSync();
    if (all.length !== last && ++tries < 10) { last = all.length; setTimeout(scan, 300); return; }
    var matched = [];
    for (var i = 0; i < all.length; i++) {
      if (!pattern || all[i].indexOf(pattern) !== -1) matched.push(all[i]);
    }
    send({kind: "classes", pattern: pattern, matched: matched.length, total_loaded: all.length,
          items: matched.slice(0, 2000), done: true});
  }
  scan();
});`, kind, nil
	case "modules":
		// Pure-native: Process is a frida global, so no Java bridge import.
		// On spawn=true, script.load() runs before device.resume(), so app .so
		// libraries are not loaded yet. Poll briefly until the module count
		// stabilizes (or a requested pattern appears), matching kind=classes.
		// Per-symbol lookup is Process.getModuleByName(n).getExportByName(e).
		return `var pattern = ` + string(literal) + `;
var last = -1, tries = 0;
function scan() {
  var mods = Process.enumerateModules();
  var items = [];
  for (var i = 0; i < mods.length; i++) {
    var m = mods[i];
    if (pattern && m.name.toLowerCase().indexOf(pattern.toLowerCase()) === -1) continue;
    var entry = {name: m.name, base: m.base.toString(), size: m.size, path: m.path};
    if (pattern) {
      try {
        entry.exports = Process.getModuleByName(m.name).enumerateExports()
          .slice(0, 200).map(function (e) { return {name: e.name, address: e.address.toString()}; });
      } catch (e) { entry.exports_error = String(e); }
    }
    items.push(entry);
  }
  if (((pattern && items.length === 0) || mods.length !== last) && ++tries < 10) {
    last = mods.length;
    setTimeout(scan, 300);
    return;
  }
  send({kind: "modules", pattern: pattern, matched: items.length, items: items.slice(0, 500), done: true});
}
scan();`, kind, nil
	case "methods":
		if pattern == "" {
			return "", kind, fmt.Errorf("methods needs a glob pattern such as '*uncrackable*!verify*'")
		}
		return `import Java from 'frida-java-bridge';
// On spawn=true, app classes are not loaded when Java.perform first runs;
// retry briefly until at least one method matches (or ~3s).
Java.perform(function () {
  var pattern = ` + string(literal) + `;
  var tries = 0;
  function scan() {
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
    if (items.length === 0 && ++tries < 10) {
      setTimeout(scan, 300);
      return;
    }
    send({kind: "methods", pattern: pattern, matched: items.length, items: items.slice(0, 2000), done: true});
  }
  scan();
});`, kind, nil
	default:
		return "", kind, fmt.Errorf("kind must be classes, methods or modules")
	}
}

const fridaJavaImport = "import Java from 'frida-java-bridge';"

var (
	fridaJavaRefRe     = regexp.MustCompile(`\bJava\.(perform|use|choose|enumerate\w*|cast|array|registerClass|available|vm)\b`)
	fridaJavaImportRe  = regexp.MustCompile(`(?m)\bimport\b[^;\n]*['"]frida-java-bridge['"]`)
	fridaBacktraceRe   = regexp.MustCompile(`\bBacktrace\s*\.\s*(ACCURATE|FUZZY)\b`)
	fridaLibcDlopenRe  = regexp.MustCompile(`(?:\blibc\s*(?:\?\s*)?\.\s*(?:find|get)ExportByName|(?:get|find)ModuleByName\s*\(\s*["']libc(?:\.so)?["']\s*\)\s*(?:\?\s*)?\.\s*(?:find|get)ExportByName)\s*\(\s*["']android_dlopen_ext["']\s*\)`)
	fridaNewNativeCBRe = regexp.MustCompile(`\bnew\s+NativeCallback\s*\(`)
	fridaThisContextRe = regexp.MustCompile(`\bthis\s*\.\s*context\b`)
)

// lintAndPrepareFridaScript performs 0ms pre-flight Frida 17 checks on a custom
// JS script (auto-injecting the frida-java-bridge ESM import when Java.* is
// used, and rejecting common Frida 17/NativeCallback pitfalls) before composing
// any requested canned prelude modes.
func lintAndPrepareFridaScript(modes, script string) (string, error) {
	cleaned := stripFridaJSComments(script)
	if fridaBacktraceRe.MatchString(cleaned) {
		return "", errors.New("Frida JS lint error: use Backtracer.ACCURATE / Backtracer.FUZZY (not Backtrace.*). Check frida_api_doc('Backtracer') if unsure.")
	}
	if fridaLibcDlopenRe.MatchString(cleaned) {
		return "", errors.New("Frida JS lint error: android_dlopen_ext is exported by libdl.so (or Module.findGlobalExportByName('android_dlopen_ext')), not libc.so.")
	}
	if hasThisContextInNativeCallback(cleaned) {
		return "", errors.New("Frida JS lint error: NativeCallback has no this.context (and typed 'int' args are JS numbers, not NativePointers). Use Interceptor.attach for backtraces/this.context, or check frida_api_doc('NativeCallback').")
	}
	if fridaJavaRefRe.MatchString(cleaned) && !fridaJavaImportRe.MatchString(cleaned) {
		script = fridaJavaImport + "\n" + script
	}
	return composeFridaScriptWithModes(modes, script)
}

func stripFridaJSComments(src string) string {
	out := []byte(src)
	n := len(out)
	var quote byte
	for i := 0; i < n; i++ {
		c := out[i]
		if quote != 0 {
			if c == '\\' {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"', '`':
			quote = c
		case '/':
			if i+1 < n && out[i+1] == '/' {
				out[i] = ' '
				out[i+1] = ' '
				for i += 2; i < n && out[i] != '\n'; i++ {
					out[i] = ' '
				}
			} else if i+1 < n && out[i+1] == '*' {
				out[i] = ' '
				out[i+1] = ' '
				for i += 2; i < n; i++ {
					if out[i] == '*' && i+1 < n && out[i+1] == '/' {
						out[i] = ' '
						out[i+1] = ' '
						i++
						break
					}
					if out[i] != '\n' {
						out[i] = ' '
					}
				}
			}
		}
	}
	return string(out)
}

func hasThisContextInNativeCallback(cleaned string) bool {
	locs := fridaNewNativeCBRe.FindAllStringIndex(cleaned, -1)
	for _, loc := range locs {
		parenDepth := 1
		braceDepth := 0
		var quote byte
		var body strings.Builder
		for i := loc[1]; i < len(cleaned) && parenDepth > 0; i++ {
			c := cleaned[i]
			if quote != 0 {
				if c == '\\' {
					i++
					continue
				}
				if c == quote {
					quote = 0
				}
				continue
			}
			switch c {
			case '\'', '"', '`':
				quote = c
				body.WriteByte(' ')
			case '(':
				parenDepth++
				body.WriteByte(c)
			case ')':
				parenDepth--
				if parenDepth > 0 {
					body.WriteByte(c)
				}
			case '{':
				braceDepth++
				body.WriteByte(c)
			case '}':
				if braceDepth > 0 {
					braceDepth--
				}
				body.WriteByte(c)
			default:
				body.WriteByte(c)
			}
		}
		if fridaThisContextRe.MatchString(body.String()) {
			return true
		}
	}
	return false
}

// parseFridaModes splits a comma-separated mode list, normalizes case/whitespace,
// drops empty segments, and deduplicates while preserving order.
func parseFridaModes(raw string) ([]string, error) {
	parts := strings.Split(raw, ",")
	seen := make(map[string]bool, len(parts))
	var modes []string
	for _, p := range parts {
		m := strings.ToLower(strings.TrimSpace(p))
		if m == "" || seen[m] {
			continue
		}
		seen[m] = true
		modes = append(modes, m)
	}
	if len(modes) == 0 {
		return nil, fmt.Errorf("mode must be unpin, native_unpin, flutter_unpin, bypass, trace, http_capture, crypto, storage, biometric, webview or ipc")
	}
	return modes, nil
}

func stripFridaJavaImport(script string) (string, bool) {
	lines := strings.Split(script, "\n")
	kept := make([]string, 0, len(lines))
	found := false
	for _, line := range lines {
		t := strings.TrimSpace(line)
		if t == fridaJavaImport ||
			t == `import Java from "frida-java-bridge";` ||
			t == `import Java from 'frida-java-bridge'` ||
			t == `import Java from "frida-java-bridge"` {
			found = true
			continue
		}
		kept = append(kept, line)
	}
	return strings.TrimSpace(strings.Join(kept, "\n")), found
}

// composeFridaScriptWithModes prepends one or more canned hooking modes (e.g.
// "bypass" or "bypass,unpin") before a custom user script, hoisting a single
// top-level frida-java-bridge import and isolating the prelude in an IIFE so
// its helper names never collide with the custom script.
func composeFridaScriptWithModes(modes, customScript string) (string, error) {
	if strings.TrimSpace(modes) == "" {
		return customScript, nil
	}
	prelude, err := fridaCannedScript(modes, "")
	if err != nil {
		return "", err
	}
	preludeBody, preludeJava := stripFridaJavaImport(prelude)
	customBody, customJava := stripFridaJavaImport(customScript)
	var out strings.Builder
	if preludeJava || customJava {
		out.WriteString(fridaJavaImport)
		out.WriteString("\n\n")
	}
	out.WriteString("(function () {\n")
	out.WriteString(preludeBody)
	out.WriteString("\n})();\n\n")
	out.WriteString(customBody)
	return out.String(), nil
}

// fridaCannedScript returns the self-contained JS for one or more canned hooking
// modes (comma-separated). Single modes are returned verbatim; composed modes
// hoist one top-level frida-java-bridge import (when any mode needs Java) and
// wrap each mode in its own IIFE so top-level helpers never collide.
func fridaCannedScript(mode, pattern string) (string, error) {
	modes, err := parseFridaModes(mode)
	if err != nil {
		return "", err
	}
	scripts := make([]string, 0, len(modes))
	for _, m := range modes {
		s, err := fridaSingleCannedScript(m, pattern)
		if err != nil {
			return "", err
		}
		scripts = append(scripts, s)
	}
	if len(scripts) == 1 {
		return scripts[0], nil
	}
	var needsJava bool
	blocks := make([]string, 0, len(scripts))
	for _, s := range scripts {
		body, hasJava := stripFridaJavaImport(s)
		if hasJava {
			needsJava = true
		}
		blocks = append(blocks, "(function () {\n"+body+"\n})();")
	}
	var out strings.Builder
	if needsJava {
		out.WriteString(fridaJavaImport)
		out.WriteString("\n\n")
	}
	out.WriteString(strings.Join(blocks, "\n\n"))
	return out.String(), nil
}

// fridaSingleCannedScript returns the self-contained JS for one canned hooking
// mode. These stream send() output, so callers shape them with fridaSessionResult.
func fridaSingleCannedScript(mode, pattern string) (string, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	switch mode {
	case "unpin":
		// Clean-room Java-layer TLS unpinning, each technique isolated so a library
		// missing on the target never aborts the rest: OkHttp3 + legacy OkHttp +
		// OkHostnameVerifier, Conscrypt TrustManagerImpl (AOSP + GMS + standalone),
		// a forced-permissive X509TrustManager (unique class name per attach),
		// Android NetworkSecurityConfig, WebViewClient.onReceivedSslError, TrustKit,
		// Appmattus CT, and a type-safe generic checkServerTrusted fallback.
		return `import Java from 'frida-java-bridge';
function note(tag, extra) { send(Object.assign({tag: tag, layer: "java"}, extra || {})); }
function hookOverloads(clazz, methodName, onCall) {
  var m = clazz[methodName];
  if (!m) return 0;
  var count = 0;
  m.overloads.forEach(function (ovl) {
    ovl.implementation = function () { onCall.apply(this, arguments); return undefined; };
    count++;
  });
  return count;
}
function hookCheckServerTrusted(clazz, tag, extra) {
  var m = clazz.checkServerTrusted;
  if (!m) return 0;
  var Arrays = Java.use("java.util.Arrays");
  var count = 0;
  m.overloads.forEach(function (ovl) {
    var retName = (ovl.returnType && ovl.returnType.className) || "void";
    ovl.implementation = function () {
      note(tag, extra || {});
      if (retName === "void") return;
      if (retName === "java.util.List" && arguments.length > 0 && arguments[0] !== null) {
        return Arrays.asList(arguments[0]);
      }
      return arguments.length ? arguments[0] : undefined;
    };
    count++;
  });
  return count;
}
Java.perform(function () {
  var Arrays = Java.use("java.util.Arrays");
  try {
    var CP = Java.use("okhttp3.CertificatePinner");
    var n = hookOverloads(CP, "check", function () { note("bypass.okhttp3", {}); });
    note("install.okhttp3", {overloads: n});
  } catch (e) { note("skip.okhttp3", {error: String(e)}); }
  try {
    var LCP = Java.use("com.android.okhttp.CertificatePinner");
    var n = hookOverloads(LCP, "check", function () { note("bypass.okhttp.legacy", {}); });
    note("install.okhttp.legacy", {overloads: n});
  } catch (e) { note("skip.okhttp.legacy", {error: String(e)}); }
  try {
    var OkHV = Java.use("okhttp3.internal.tls.OkHostnameVerifier");
    OkHV.verify.overloads.forEach(function (ovl) {
      ovl.implementation = function () { note("bypass.okhttp3.hostname", {}); return true; };
    });
    note("install.okhttp3.hostname", {});
  } catch (e) { note("skip.okhttp3.hostname", {error: String(e)}); }
  ["com.android.org.conscrypt.TrustManagerImpl", "com.google.android.gms.org.conscrypt.TrustManagerImpl", "org.conscrypt.TrustManagerImpl"].forEach(function (clsName) {
    try {
      var TMI = Java.use(clsName);
      if (TMI.verifyChain) {
        TMI.verifyChain.overloads.forEach(function (ovl) {
          ovl.implementation = function () { note("bypass.conscrypt.verifyChain", {klass: clsName}); return arguments[0]; };
        });
        note("install.conscrypt.verifyChain", {klass: clsName});
      }
      if (TMI.checkTrustedRecursive) {
        TMI.checkTrustedRecursive.overloads.forEach(function (ovl) {
          ovl.implementation = function () {
            note("bypass.conscrypt.checkTrustedRecursive", {klass: clsName});
            return (arguments.length > 0 && arguments[0] !== null) ? Arrays.asList(arguments[0]) : Java.use("java.util.ArrayList").$new();
          };
        });
        note("install.conscrypt.checkTrustedRecursive", {klass: clsName});
      }
      var n = hookCheckServerTrusted(TMI, "bypass.conscrypt.checkServerTrusted", {klass: clsName});
      if (n > 0) note("install.conscrypt.checkServerTrusted", {klass: clsName, overloads: n});
    } catch (e) {
      if (clsName === "com.android.org.conscrypt.TrustManagerImpl") note("skip.conscrypt", {error: String(e)});
    }
  });
  try {
    var X509TM = Java.use("javax.net.ssl.X509TrustManager");
    var SSLContext = Java.use("javax.net.ssl.SSLContext");
    var PermissiveTM = Java.registerClass({
      name: "ai.parrier.PermissiveTrustManager_" + Date.now(),
      implements: [X509TM],
      methods: {
        checkClientTrusted: function () {},
        checkServerTrusted: function () {},
        getAcceptedIssuers: function () { return Java.array("java.security.cert.X509Certificate", []); }
      }
    });
    var permissive = [PermissiveTM.$new()];
    var TMF = Java.use("javax.net.ssl.TrustManagerFactory");
    TMF.getTrustManagers.implementation = function () {
      note("bypass.trustmanagerfactory", {});
      return Java.array("javax.net.ssl.TrustManager", permissive);
    };
    note("install.trustmanagerfactory", {});
    SSLContext.init.overload("[Ljavax.net.ssl.KeyManager;", "[Ljavax.net.ssl.TrustManager;", "java.security.SecureRandom").implementation = function (km, tm, random) {
      note("bypass.sslcontext.init", {});
      return this.init(km, Java.array("javax.net.ssl.TrustManager", permissive), random);
    };
    note("install.sslcontext.init", {});
  } catch (e) { note("skip.trustmanager.generic", {error: String(e)}); }
  try {
    var NSTM = Java.use("android.security.net.config.NetworkSecurityTrustManager");
    var n = hookCheckServerTrusted(NSTM, "bypass.networksecurityconfig", {});
    note("install.networksecurityconfig", {overloads: n});
  } catch (e) { note("skip.networksecurityconfig", {error: String(e)}); }
  try {
    var WVC = Java.use("android.webkit.WebViewClient");
    WVC.onReceivedSslError.overloads.forEach(function (ovl) {
      ovl.implementation = function (view, handler, error) {
        note("bypass.webview.ssl", {});
        if (handler !== null) handler.proceed();
      };
    });
    note("install.webview.ssl", {});
  } catch (e) { note("skip.webview.ssl", {error: String(e)}); }
  try {
    var OHV = Java.use("com.datatheorem.android.trustkit.pinning.OkHostnameVerifier");
    OHV.verify.overloads.forEach(function (ovl) {
      ovl.implementation = function () { note("bypass.trustkit.hostname", {}); return true; };
    });
    note("install.trustkit.hostname", {});
  } catch (e) { note("skip.trustkit.hostname", {error: String(e)}); }
  try {
    var TKTM = Java.use("com.datatheorem.android.trustkit.pinning.PinningTrustManager");
    var n = hookCheckServerTrusted(TKTM, "bypass.trustkit.trustmanager", {});
    note("install.trustkit.trustmanager", {overloads: n});
  } catch (e) { note("skip.trustkit.trustmanager", {error: String(e)}); }
  try {
    var CT = Java.use("com.appmattus.certificatetransparency.internal.verifier.CertificateTransparencyInterceptor");
    CT.intercept.implementation = function (chain) { note("bypass.appmattus.ct", {}); return chain.proceed(chain.request()); };
    note("install.appmattus.ct", {});
  } catch (e) { note("skip.appmattus.ct", {error: String(e)}); }
  try {
    var groups = Java.enumerateMethods("*!checkServerTrusted/s");
    var hooked = 0;
    var seen = [];
    groups.forEach(function (group) {
      group.classes.forEach(function (klass) {
        if (klass.name.indexOf("ai.parrier.PermissiveTrustManager_") === 0) return;
        seen.push(klass.name);
        try {
          var C = Java.use(klass.name);
          if (hookCheckServerTrusted(C, "bypass.fallback.checkServerTrusted", {klass: klass.name}) > 0) hooked++;
        } catch (inner) {}
      });
    });
    if (hooked === 0) { note("fallback.nearmiss", {candidates: seen.slice(0, 40)}); }
    else { note("install.fallback", {classes: hooked}); }
  } catch (e) { note("skip.fallback", {error: String(e)}); }
  send({hook: "unpin", done: true});
});`, nil
	case "bypass":
		// Clean-room keep-alive + root/anti-debug bypass: no-op System.exit/
		// Runtime.exit/Runtime.halt, neutralize RootBeer, Debug.isDebuggerConnected,
		// SystemProperties (debuggable/secure/tags), File.exists/canExecute with
		// path-boundary matching (so "su" does not break "samsung"/"result"), and
		// Bionic 64-bit libc hooks (fopen, access, stat, openat, faccessat,
		// fstatat, ptrace) via Frida 17 Process.getModuleByName("libc.so").
		return `import Java from 'frida-java-bridge';
function note(tag, extra) { send(Object.assign({tag: tag, layer: "root"}, extra || {})); }
var SUSPECT_RE = /(?:^|\/)(?:su|magisk|busybox|superuser|supersu|daemonsu)(?:$|\/|\.)|xposed|frida|\/data\/adb\/magisk/i;
function looksSuspect(path) {
  if (!path) return false;
  return SUSPECT_RE.test(String(path));
}
// Install native libc anti-Frida/anti-root/ptrace hooks immediately at script
// load (before Java.perform warms ART), so early JNI_OnLoad/.init_array checks
// hit our hooks before process resume.
var libc = null;
try { libc = Process.getModuleByName("libc.so"); } catch (e) {}
function hookLibc(symbol, pathArgIndex, failRetval) {
  var addr = null;
  try { addr = libc ? libc.findExportByName(symbol) : Module.findGlobalExportByName(symbol); } catch (e) {}
  if (!addr) { note("miss.libc", {symbol: symbol}); return; }
  try {
    Interceptor.attach(addr, {
      onEnter: function (args) {
        this.suspect = false;
        try {
          var path = args[pathArgIndex].readUtf8String();
          if (looksSuspect(path)) { this.suspect = true; this.path = path; }
        } catch (inner) {}
      },
      onLeave: function (retval) {
        if (this.suspect) { note("bypass.libc." + symbol, {path: this.path}); retval.replace(failRetval); }
      }
    });
    note("install.libc." + symbol, {});
  } catch (e) { note("skip.libc." + symbol, {error: String(e)}); }
}
hookLibc("fopen", 0, ptr(0));
hookLibc("access", 0, ptr(-1));
hookLibc("stat", 0, ptr(-1));
hookLibc("openat", 1, ptr(-1));
hookLibc("faccessat", 1, ptr(-1));
hookLibc("fstatat", 1, ptr(-1));
try {
  var ptraceAddr = libc ? libc.findExportByName("ptrace") : Module.findGlobalExportByName("ptrace");
  if (ptraceAddr) {
    Interceptor.replace(ptraceAddr, new NativeCallback(function () {
      note("bypass.libc.ptrace", {});
      return 0;
    }, "long", ["int", "int", "pointer", "pointer"]));
    note("install.libc.ptrace", {});
  }
} catch (e) { note("skip.libc.ptrace", {error: String(e)}); }
var fridaNeedles = ["frida", "gadget", "gmain", "linjector", "xposed", "substrate", "magisk"];
var strstrLogged = {};
function hookStrstr(symbol) {
  var addr = null;
  try { addr = libc ? libc.findExportByName(symbol) : Module.findGlobalExportByName(symbol); } catch (e) {}
  if (!addr) return;
  try {
    Interceptor.attach(addr, {
      onEnter: function (args) {
        this.hide = false;
        try {
          if (!args[1].isNull()) {
            // Unbounded readUtf8String(): passing a byte count throws on NUL bytes
            // inside short .rodata literals like "frida" or "xposed".
            var n = args[1].readUtf8String();
            if (n) {
              var nl = n.toLowerCase();
              for (var i = 0; i < fridaNeedles.length; i++) {
                if (nl.indexOf(fridaNeedles[i]) !== -1) { this.hide = true; this.needle = nl; break; }
              }
            }
          }
        } catch (inner) {}
      },
      onLeave: function (retval) {
        if (this.hide && !retval.isNull()) {
          if (!strstrLogged[this.needle]) {
            strstrLogged[this.needle] = true;
            note("bypass.libc." + symbol, {needle: this.needle});
          }
          retval.replace(ptr(0));
        }
      }
    });
    note("install.libc." + symbol, {});
  } catch (e) { note("skip.libc." + symbol, {error: String(e)}); }
}
hookStrstr("strstr");
hookStrstr("strcasestr");
Java.perform(function () {
  try {
    var System = Java.use("java.lang.System");
    System.exit.implementation = function (code) { note("bypass.System.exit", {code: code}); };
    note("install.System.exit", {});
  } catch (e) { note("skip.System.exit", {error: String(e)}); }
  try {
    var RT = Java.use("java.lang.Runtime");
    RT.exit.implementation = function (code) { note("bypass.Runtime.exit", {code: code}); };
    RT.halt.implementation = function (code) { note("bypass.Runtime.halt", {code: code}); };
    note("install.Runtime.exit", {});
  } catch (e) { note("skip.Runtime.exit", {error: String(e)}); }
  try {
    var Debug = Java.use("android.os.Debug");
    Debug.isDebuggerConnected.implementation = function () { return false; };
    Debug.waitingForDebugger.implementation = function () { return false; };
    note("install.Debug", {});
  } catch (e) { note("skip.Debug", {error: String(e)}); }
  try {
    var Build = Java.use("android.os.Build");
    if (Build.TAGS && String(Build.TAGS.value || "").indexOf("test-keys") !== -1) {
      Build.TAGS.value = "release-keys";
      note("bypass.Build.TAGS", {value: "release-keys"});
    }
    note("install.Build.TAGS", {});
  } catch (e) { note("skip.Build.TAGS", {error: String(e)}); }
  try {
    var SP = Java.use("android.os.SystemProperties");
    SP.get.overloads.forEach(function (ovl) {
      ovl.implementation = function () {
        var k = String(arguments[0] || "");
        if (k === "ro.debuggable" || k === "service.adb.root") return "0";
        if (k === "ro.secure") return "1";
        if (k === "ro.build.tags") return "release-keys";
        return ovl.apply(this, arguments);
      };
    });
    note("install.SystemProperties", {});
  } catch (e) { note("skip.SystemProperties", {error: String(e)}); }
  try {
    var RB = Java.use("com.scottyab.rootbeer.RootBeer");
    var methods = RB.class.getDeclaredMethods();
    var count = 0;
    methods.forEach(function (m) {
      var name = m.getName();
      if (/^(is|detect|check)/.test(name) && m.getReturnType().getName() === "boolean") {
        try {
          RB[name].overloads.forEach(function (ovl) {
            ovl.implementation = function () { note("bypass.rootbeer", {method: name}); return false; };
          });
          count++;
        } catch (inner) {}
      }
    });
    note("install.rootbeer", {methods: count});
  } catch (e) { note("skip.rootbeer", {error: String(e)}); }
  try {
    var File = Java.use("java.io.File");
    File.exists.implementation = function () {
      var path = "";
      try { path = this.getAbsolutePath(); } catch (e) {}
      if (looksSuspect(path)) { note("bypass.File.exists", {path: path}); return false; }
      return this.exists();
    };
    File.canExecute.implementation = function () {
      var path = "";
      try { path = this.getAbsolutePath(); } catch (e) {}
      if (looksSuspect(path)) { note("bypass.File.canExecute", {path: path}); return false; }
      return this.canExecute();
    };
    note("install.File", {});
  } catch (e) { note("skip.File", {error: String(e)}); }
  var candidates = Java.enumerateLoadedClassesSync().filter(function (n) {
    if (/^(?:android\.|androidx\.|java\.|javax\.|sun\.|dalvik\.|com\.android\.|libcore\.)/.test(n)) {
      return false;
    }
    return /root|emulator|tamper|integrity|safetynet|frida|antidebug/i.test(n);
  });
  send({hook: "bypass", detector_candidates: candidates.slice(0, 40)});
});`, nil
	case "trace":
		if strings.TrimSpace(pattern) == "" {
			return "", fmt.Errorf("trace needs a 'class!method' glob such as '*MainActivity!verify*'")
		}
		literal, err := json.Marshal(strings.TrimSpace(pattern))
		if err != nil {
			return "", err
		}
		// Java.enumerateMethods -> logging hooks. Dedup by class#method(args) so a
		// method called in a loop sends once, not until the message cap. On zero
		// hits, send a near-miss list from the loosened class-side substring.
		return `import Java from 'frida-java-bridge';
// On spawn=true, app classes load seconds after Java.perform first runs (an
// app class was first visible ~3.2s after spawn in a real run), so the scan
// keeps retrying for the whole session window. A zero-match note with the
// near-miss list goes out once at ~3s so a wrong glob is still visible.
Java.perform(function () {
  var pattern = ` + string(literal) + `;
  var tries = 0;
  function scanAndHook() {
    var groups = Java.enumerateMethods(pattern);
    var targets = [];
    for (var i = 0; i < groups.length; i++) {
      var cls = groups[i].classes || [];
      for (var j = 0; j < cls.length; j++) targets.push({name: cls[j].name, methods: cls[j].methods || []});
    }
    if (targets.length === 0) {
      tries++;
      if (tries === 6) {
        var loose = pattern.split("!")[0].replace(/[*]/g, "").toLowerCase();
        var near = Java.enumerateLoadedClassesSync().filter(function (n) {
          return loose && n.toLowerCase().indexOf(loose) !== -1;
        });
        send({hook: "trace", pattern: pattern, matched: 0, near_miss: near.slice(0, 40), still_waiting: true});
      }
      if (tries < 240) setTimeout(scanAndHook, 500); // ponytail: 2 min cap, past any frida window
      return;
    }
    var seen = {};
    function fire(clsName, method, that, args, retval, thrown) {
      var a = [];
      for (var k = 0; k < args.length; k++) { try { a.push(String(args[k])); } catch (e) { a.push("?"); } }
      var key = clsName + "#" + method + "(" + a.join(",") + ")";
      seen[key] = (seen[key] || 0) + 1;
      if (seen[key] > 1) return;
      var msg = {hook: "trace", cls: clsName, method: method, args: a,
                 "this": that === null ? null : String(that)};
      if (thrown !== undefined) { msg.error = String(thrown); }
      else { msg.retval = retval === undefined ? null : String(retval); }
      send(msg);
    }
    var hooked = 0;
    for (var t = 0; t < targets.length; t++) {
      (function (entry) {
        var C;
        try { C = Java.use(entry.name); } catch (e) { return; }
        entry.methods.forEach(function (m) {
          if (!C[m]) return;
          C[m].overloads.forEach(function (ov) {
            ov.implementation = function () {
              try {
                var ret = ov.apply(this, arguments);
                try { fire(entry.name, m, this, arguments, ret, undefined); } catch (e) {}
                return ret;
              } catch (err) {
                try { fire(entry.name, m, this, arguments, undefined, err); } catch (e) {}
                throw err;
              }
            };
            hooked++;
          });
        });
      })(targets[t]);
    }
    send({hook: "trace", pattern: pattern, matched: targets.length, hooks: hooked});
  }
  scanAndHook();
});`, nil
	case "http_capture":
		// OkHttp capture: supports OkHttp 4/5 (okhttp3.internal.connection.RealCall)
		// and OkHttp 3 (okhttp3.RealCall), unique Callback class name per attach,
		// isOneShot() guard so streaming bodies are not consumed, and error capture
		// on both enqueue and execute.
		return `import Java from 'frida-java-bridge';

var OC = {};

Java.perform(function () {
  var Buffer = Java.use("okio.Buffer");
  var RealCall = null;
  var realCallName = "";
  ["okhttp3.internal.connection.RealCall", "okhttp3.RealCall"].forEach(function (name) {
    if (RealCall) return;
    try { RealCall = Java.use(name); realCallName = name; } catch (e) {}
  });
  if (!RealCall) {
    send({hook: "http_capture", installed: false, error: "OkHttp RealCall not found (app may be obfuscated or not using OkHttp)"});
    return;
  }

  function describeRequest(request) {
    var out = {method: String(request.method()), url: String(request.url().toString()), headers: []};
    try {
      var headers = request.headers();
      for (var i = 0; i < headers.size(); i++) out.headers.push(headers.name(i) + ": " + headers.value(i));
      var body = request.body();
      if (body !== null) {
        if (body.isOneShot && body.isOneShot()) {
          out.body = "<one-shot streaming body omitted>";
        } else {
          var buf = Buffer.$new();
          body.writeTo(buf);
          out.body = String(buf.readUtf8()).slice(0, 2000);
        }
      }
    } catch (e) { out.body_error = String(e); }
    return out;
  }

  function describeResponse(sent, response) {
    var out = {hook: "okhttp.response", id: sent.id, url: sent.url, code: response.code()};
    try { out.body = String(response.peekBody(2000).string()); } catch (e) { out.body_error = String(e); }
    return out;
  }

  var seq = 0;

  var CaptureCallback = Java.registerClass({
    name: "ai.parrier.OkHttpCapture_" + Date.now(),
    implements: [Java.use("okhttp3.Callback")],
    fields: {id: "int", inner: "okhttp3.Callback"},
    methods: {
      onFailure: function (call, exc) {
        send({hook: "okhttp.failure", id: this.id.value, url: (OC[this.id.value] || {}).url, error: String(exc)});
        if (this.inner.value !== null) this.inner.value.onFailure(call, exc);
      },
      onResponse: function (call, response) {
        send(describeResponse(OC[this.id.value] || {}, response));
        if (this.inner.value !== null) this.inner.value.onResponse(call, response);
      }
    }
  });

  RealCall.enqueue.overloads.forEach(function (overload) {
    overload.implementation = function (callback) {
      try {
        var sent = describeRequest(this.request());
        sent.id = ++seq;
        OC[sent.id] = sent;
        send({hook: "okhttp.request", async: true, request: sent});
        var wrapper = CaptureCallback.$new();
        wrapper.id.value = sent.id;
        wrapper.inner.value = callback;
        return overload.call(this, wrapper);
      } catch (e) {
        send({hook: "okhttp.enqueue", error: String(e)});
        return overload.call(this, callback);
      }
    };
  });

  RealCall.execute.overloads.forEach(function (overload) {
    overload.implementation = function () {
      var sent = describeRequest(this.request());
      sent.id = ++seq;
      OC[sent.id] = sent;
      send({hook: "okhttp.request", async: false, request: sent});
      try {
        var response = overload.call(this);
        send(describeResponse(sent, response));
        return response;
      } catch (e) {
        send({hook: "okhttp.failure", id: sent.id, url: sent.url, error: String(e)});
        throw e;
      }
    };
  });
  send({hook: "http_capture", installed: true, class: realCallName});
});`, nil
	case "native_unpin":
		// Clean-room native TLS unpinning. Hooks SSL_CTX_set_custom_verify /
		// SSL_set_custom_verify (modern BoringSSL), SSL_CTX_set_verify /
		// SSL_set_verify (classic), and SSL_get_verify_result (X509_V_OK=0).
		// Covers libssl.so and Cronet; when a target module is not loaded yet
		// (spawn=true), watches android_dlopen_ext / dlopen so hooks install the
		// moment the library loads after resume.
		return `function note(tag, extra) { send(Object.assign({tag: tag, layer: "native"}, extra || {})); }
var SSL_VERIFY_OK = 0;
var SSL_VERIFY_NONE = 0;
var okCustomVerify = new NativeCallback(function () { note("bypass.custom_verify.fire", {}); return SSL_VERIFY_OK; }, "int", ["pointer", "pointer"]);
var okVerifyCallback = new NativeCallback(function () { note("bypass.verify_callback.fire", {}); return 1; }, "int", ["int", "pointer"]);
var hookedMods = {};
function hookCustomVerify(mod, symbol) {
  var addr = mod.findExportByName(symbol);
  if (!addr) { note("miss.symbol", {module: mod.name, symbol: symbol}); return; }
  try {
    Interceptor.attach(addr, { onEnter: function (args) { args[2] = okCustomVerify; note("bypass." + symbol, {module: mod.name}); } });
    note("install." + symbol, {module: mod.name});
  } catch (e) { note("skip." + symbol, {module: mod.name, error: String(e)}); }
}
function hookClassicVerify(mod, symbol) {
  var addr = mod.findExportByName(symbol);
  if (!addr) { note("miss.symbol", {module: mod.name, symbol: symbol}); return; }
  try {
    Interceptor.attach(addr, { onEnter: function (args) { args[1] = ptr(SSL_VERIFY_NONE); args[2] = okVerifyCallback; note("bypass." + symbol, {module: mod.name}); } });
    note("install." + symbol, {module: mod.name});
  } catch (e) { note("skip." + symbol, {module: mod.name, error: String(e)}); }
}
function hookVerifyResult(mod) {
  var addr = mod.findExportByName("SSL_get_verify_result");
  if (!addr) return;
  try {
    Interceptor.attach(addr, { onLeave: function (retval) { retval.replace(ptr(0)); } });
    note("install.SSL_get_verify_result", {module: mod.name});
  } catch (e) { note("skip.SSL_get_verify_result", {module: mod.name, error: String(e)}); }
}
function hookSSLModule(mod) {
  if (!mod || hookedMods[mod.name]) return;
  hookedMods[mod.name] = true;
  note("found.module", {module: mod.name, base: mod.base.toString()});
  hookCustomVerify(mod, "SSL_CTX_set_custom_verify");
  hookCustomVerify(mod, "SSL_set_custom_verify");
  hookClassicVerify(mod, "SSL_CTX_set_verify");
  hookClassicVerify(mod, "SSL_set_verify");
  hookVerifyResult(mod);
  if (mod.name === "libssl.so") {
    var want = ["SSL_CTX_set_custom_verify", "SSL_set_custom_verify", "SSL_CTX_set_verify", "SSL_set_verify"];
    var exports = mod.enumerateExports().map(function (e) { return e.name; });
    var present = want.filter(function (w) { return exports.indexOf(w) !== -1; });
    if (present.length === 0) { note("libssl.exports", {exports: exports.slice(0, 200)}); }
  }
}
var TARGETS = ["libssl.so", "libcronet.so", "libsscronet.so"];
function scanLoaded() {
  TARGETS.forEach(function (name) {
    var mod = Process.findModuleByName(name);
    if (mod) hookSSLModule(mod);
  });
}
scanLoaded();
function watchDlopen(symbol) {
  var addr = Module.findGlobalExportByName(symbol);
  if (!addr) return;
  try {
    Interceptor.attach(addr, {
      onEnter: function (args) {
        try { this.lib = args[0].isNull() ? "" : args[0].readUtf8String(); } catch (e) { this.lib = ""; }
      },
      onLeave: function () {
        if (!this.lib) return;
        for (var i = 0; i < TARGETS.length; i++) {
          if (this.lib.indexOf(TARGETS[i]) !== -1) { scanLoaded(); break; }
        }
      }
    });
  } catch (e) {}
}
watchDlopen("android_dlopen_ext");
watchDlopen("dlopen");`, nil
	case "flutter_unpin":
		// Clean-room Flutter TLS unpinning. Flutter statically links a stripped
		// BoringSSL into libflutter.so, so the verify function has no export.
		// Path 1 scans exports in case a build left one. Path 2 is an
		// operator-supplied signature scan passed as `pattern`. When libflutter.so
		// is not loaded yet (spawn=true), watches android_dlopen_ext / dlopen so
		// the hook installs as soon as the engine loads after resume.
		sig := ""
		if p := strings.TrimSpace(pattern); p != "" {
			lit, err := json.Marshal(p)
			if err != nil {
				return "", err
			}
			sig = string(lit)
		} else {
			sig = `""`
		}
		return `function note(tag, extra) { send(Object.assign({tag: tag, layer: "flutter"}, extra || {})); }
var FLUTTER_VERIFY_PATTERN = ` + sig + `;
var okVerify = new NativeCallback(function () { note("bypass.flutter.verify.fire", {}); return 1; }, "int", ["pointer", "pointer", "pointer"]);
var flutterHooked = false;
function hookFlutter(mod) {
  if (!mod || flutterHooked) return;
  flutterHooked = true;
  note("found.module", {module: "libflutter.so", base: mod.base.toString(), size: mod.size});
  try {
    var verifyExports = mod.enumerateExports().filter(function (e) { return /verify|x509|cert|ssl/i.test(e.name); });
    note("flutter.verify.exports", {candidates: verifyExports.map(function (e) { return e.name; }).slice(0, 40)});
    verifyExports.forEach(function (e) {
      if (/verify_cert_chain|session_verify/i.test(e.name)) {
        try { Interceptor.replace(e.address, okVerify); note("install.flutter.exportReplace", {symbol: e.name}); }
        catch (inner) { note("skip.flutter.exportReplace", {symbol: e.name, error: String(inner)}); }
      }
    });
  } catch (e) { note("skip.flutter.exportScan", {error: String(e)}); }
  if (!FLUTTER_VERIFY_PATTERN) {
    note("flutter.pattern.absent", {hint: "pass a Memory.scan signature for your libflutter.so version/arch as the pattern arg, then re-run"});
    return;
  }
  try {
    var ranges = mod.enumerateRanges("r-x");
    var matched = false;
    ranges.forEach(function (range) {
      if (matched) return;
      var hits = Memory.scanSync(range.base, range.size, FLUTTER_VERIFY_PATTERN);
      if (hits.length) {
        var target = hits[0].address;
        note("flutter.pattern.hit", {address: target.toString(), totalHits: hits.length});
        try { Interceptor.replace(target, okVerify); note("install.flutter.patternReplace", {address: target.toString()}); matched = true; }
        catch (inner) { note("skip.flutter.patternReplace", {error: String(inner)}); }
      }
    });
    if (!matched) { note("flutter.pattern.nomatch", {pattern: FLUTTER_VERIFY_PATTERN}); }
  } catch (e) { note("skip.flutter.patternScan", {error: String(e)}); }
}
var initial = Process.findModuleByName("libflutter.so");
if (initial) {
  hookFlutter(initial);
} else {
  function watchFlutter(symbol) {
    var addr = Module.findGlobalExportByName(symbol);
    if (!addr) return;
    try {
      Interceptor.attach(addr, {
        onEnter: function (args) {
          try { this.lib = args[0].isNull() ? "" : args[0].readUtf8String(); } catch (e) { this.lib = ""; }
        },
        onLeave: function () {
          if (this.lib && this.lib.indexOf("libflutter.so") !== -1) {
            var m = Process.findModuleByName("libflutter.so");
            if (m) hookFlutter(m);
          }
        }
      });
    } catch (e) {}
  }
  watchFlutter("android_dlopen_ext");
  watchFlutter("dlopen");
  setTimeout(function () {
    if (!flutterHooked) {
      var m = Process.findModuleByName("libflutter.so");
      if (m) hookFlutter(m);
      else note("skip.libflutter", {reason: "module not loaded"});
    }
  }, 3000);
}`, nil
	case "crypto":
		return fridaCryptoScript(), nil
	case "storage":
		return fridaStorageScript(), nil
	case "biometric":
		return fridaBiometricScript(), nil
	case "webview":
		return fridaWebViewScript(), nil
	case "ipc":
		return fridaIPCScript(), nil
	default:
		return "", fmt.Errorf("mode must be unpin, native_unpin, flutter_unpin, bypass, trace, http_capture, crypto, storage, biometric, webview or ipc")
	}
}

func fridaJavaAuditPreamble(layer string) string {
	return fridaJavaImport + `
var MAX_EVENTS = 150;
var emitted = 0;
var cappedNotified = false;
var seen = {};
function note(tag, extra) { send(Object.assign({tag: tag, layer: "` + layer + `"}, extra || {})); }
function emit(tag, key, extra) {
  if (emitted >= MAX_EVENTS) {
    if (!cappedNotified) { cappedNotified = true; note("cap.` + layer + `", {limit: MAX_EVENTS}); }
    return;
  }
  if (key !== null && key !== undefined) {
    if (seen[key]) return;
    seen[key] = true;
  }
  emitted++;
  note(tag, extra);
}
function safeStr(v) {
  if (v === null || v === undefined) return null;
  try { return String(v); } catch (e) { return null; }
}
function trunc(v, max) {
  var s = safeStr(v);
  if (s === null) return null;
  return s.length > max ? s.slice(0, max) + "...(" + s.length + ")" : s;
}
function formatArgs(arr) {
  if (arr === null || arr === undefined) return null;
  var out = [];
  try {
    var n = arr.length > 20 ? 20 : arr.length;
    for (var i = 0; i < n; i++) out.push(trunc(arr[i], 128));
    if (arr.length > 20) out.push("...(" + arr.length + ")");
  } catch (e) {}
  return out;
}`
}

func fridaCryptoScript() string {
	// Clean-room Java crypto audit: Cipher.init + doFinal (256-byte hex cap),
	// SecretKeySpec.$init, IvParameterSpec.$init, Mac.doFinal, and
	// MessageDigest.digest, deduplicated and capped to protect the driver limit.
	return fridaJavaAuditPreamble("crypto") + `
var MAX_HEX_BYTES = 256;
function hexSlice(bytes, offset, length) {
  if (bytes === null || bytes === undefined) return null;
  var total = bytes.length;
  var start = offset > 0 ? offset : 0;
  if (start > total) start = total;
  var avail = total - start;
  var count = (length !== undefined && length !== null && length < avail) ? length : avail;
  if (count < 0) count = 0;
  var cap = count > MAX_HEX_BYTES ? MAX_HEX_BYTES : count;
  var out = "";
  for (var i = 0; i < cap; i++) {
    out += ("0" + ((bytes[start + i] + 256) % 256).toString(16)).slice(-2);
  }
  return out;
}
function hex(bytes) {
  return hexSlice(bytes, 0, bytes ? bytes.length : 0);
}
Java.perform(function () {
  var System = Java.use("java.lang.System");
  var opmodes = {};
  var opmodeCount = 0;
  var OPMODE_NAMES = {1: "ENCRYPT", 2: "DECRYPT", 3: "WRAP", 4: "UNWRAP"};

  try {
    var Cipher = Java.use("javax.crypto.Cipher");
    Cipher.init.overloads.forEach(function (ovl) {
      ovl.implementation = function () {
        var op = Number(arguments[0]);
        var opName = OPMODE_NAMES[op] || String(op);
        var algo = safeStr(this.getAlgorithm());
        try {
          var id = System.identityHashCode(this);
          if (id in opmodes) { opmodes[id] = opName; }
          else if (opmodeCount < 500) { opmodes[id] = opName; opmodeCount++; }
        } catch (e) {}
        var keyHex = null;
        var keyAlgo = null;
        if (arguments.length >= 2 && arguments[1] !== null && arguments[1] !== undefined) {
          try { if (arguments[1].getAlgorithm) keyAlgo = safeStr(arguments[1].getAlgorithm()); } catch (e) {}
          try { if (arguments[1].getEncoded) keyHex = hex(arguments[1].getEncoded()); } catch (e) {}
        }
        var ivHex = null;
        if (arguments.length >= 3 && arguments[2] !== null && arguments[2] !== undefined) {
          try { if (arguments[2].getIV) ivHex = hex(arguments[2].getIV()); } catch (e) {}
        }
        var res = ovl.apply(this, arguments);
        emit("crypto.cipher.init",
          "init|" + algo + "|" + opName + "|" + keyAlgo + "|" + keyHex + "|" + ivHex,
          {algo: algo, opmode: opName, opmode_code: op, key_algo: keyAlgo, key: keyHex, iv: ivHex});
        return res;
      };
    });
    Cipher.doFinal.overloads.forEach(function (ovl) {
      ovl.implementation = function () {
        var algo = safeStr(this.getAlgorithm());
        var opName = null;
        try { opName = opmodes[System.identityHashCode(this)] || null; } catch (e) {}
        var argc = ovl.argumentTypes.length;
        var arg0Type = argc > 0 ? ovl.argumentTypes[0].className : "";
        var inHex = null;
        var inLen = 0;
        if (argc === 1 && arg0Type === "[B") {
          inHex = hex(arguments[0]);
          inLen = arguments[0] ? arguments[0].length : 0;
        } else if (argc >= 3 && arg0Type === "[B") {
          inHex = hexSlice(arguments[0], arguments[1], arguments[2]);
          inLen = Number(arguments[2]) || 0;
        }
        var ret = ovl.apply(this, arguments);
        var outHex = null;
        var outLen = 0;
        var retType = ovl.returnType ? ovl.returnType.className : "";
        if (retType === "[B") {
          outHex = hex(ret);
          outLen = ret ? ret.length : 0;
        } else if (retType === "int") {
          outLen = Number(ret) || 0;
          if (argc === 2 && arg0Type === "[B") {
            outHex = hexSlice(arguments[0], arguments[1], outLen);
          } else if (argc >= 4 && ovl.argumentTypes[3].className === "[B") {
            var outOff = argc >= 5 ? arguments[4] : 0;
            outHex = hexSlice(arguments[3], outOff, outLen);
          }
        }
        emit("crypto.cipher.doFinal",
          "doFinal|" + algo + "|" + opName + "|" + inHex + "|" + outHex,
          {algo: algo, opmode: opName, in: inHex, in_len: inLen, out: outHex, out_len: outLen});
        return ret;
      };
    });
    note("install.crypto.Cipher", {});
  } catch (e) { note("skip.crypto.Cipher", {error: String(e)}); }

  try {
    var SKS = Java.use("javax.crypto.spec.SecretKeySpec");
    SKS.$init.overloads.forEach(function (ovl) {
      ovl.implementation = function () {
        var keyHex = null;
        var keyLen = 0;
        var algo = null;
        if (ovl.argumentTypes.length === 2) {
          keyHex = hex(arguments[0]);
          keyLen = arguments[0] ? arguments[0].length : 0;
          algo = safeStr(arguments[1]);
        } else if (ovl.argumentTypes.length === 4) {
          keyHex = hexSlice(arguments[0], arguments[1], arguments[2]);
          keyLen = Number(arguments[2]) || 0;
          algo = safeStr(arguments[3]);
        }
        var res = ovl.apply(this, arguments);
        emit("crypto.SecretKeySpec",
          "sks|" + algo + "|" + keyHex + "|" + keyLen,
          {algo: algo, key: keyHex, key_len: keyLen});
        return res;
      };
    });
    note("install.crypto.SecretKeySpec", {});
  } catch (e) { note("skip.crypto.SecretKeySpec", {error: String(e)}); }

  try {
    var IVS = Java.use("javax.crypto.spec.IvParameterSpec");
    IVS.$init.overloads.forEach(function (ovl) {
      ovl.implementation = function () {
        var ivHex = null;
        var ivLen = 0;
        if (ovl.argumentTypes.length === 1) {
          ivHex = hex(arguments[0]);
          ivLen = arguments[0] ? arguments[0].length : 0;
        } else if (ovl.argumentTypes.length === 3) {
          ivHex = hexSlice(arguments[0], arguments[1], arguments[2]);
          ivLen = Number(arguments[2]) || 0;
        }
        var res = ovl.apply(this, arguments);
        emit("crypto.IvParameterSpec",
          "ivs|" + ivHex + "|" + ivLen,
          {iv: ivHex, iv_len: ivLen});
        return res;
      };
    });
    note("install.crypto.IvParameterSpec", {});
  } catch (e) { note("skip.crypto.IvParameterSpec", {error: String(e)}); }

  try {
    var Mac = Java.use("javax.crypto.Mac");
    Mac.doFinal.overloads.forEach(function (ovl) {
      ovl.implementation = function () {
        var algo = safeStr(this.getAlgorithm());
        var argc = ovl.argumentTypes.length;
        var inHex = null;
        var inLen = 0;
        if (argc === 1 && ovl.argumentTypes[0].className === "[B") {
          inHex = hex(arguments[0]);
          inLen = arguments[0] ? arguments[0].length : 0;
        }
        var ret = ovl.apply(this, arguments);
        var outHex = null;
        var outLen = 0;
        if (ovl.returnType && ovl.returnType.className === "[B") {
          outHex = hex(ret);
          outLen = ret ? ret.length : 0;
        } else if (argc === 2 && ovl.argumentTypes[0].className === "[B" && arguments[0]) {
          var off = Number(arguments[1]) || 0;
          outLen = arguments[0].length - off;
          outHex = hexSlice(arguments[0], off, outLen);
        }
        emit("crypto.Mac.doFinal",
          "mac|" + algo + "|" + inHex + "|" + outHex,
          {algo: algo, in: inHex, in_len: inLen, out: outHex, out_len: outLen});
        return ret;
      };
    });
    note("install.crypto.Mac", {});
  } catch (e) { note("skip.crypto.Mac", {error: String(e)}); }

  try {
    var MD = Java.use("java.security.MessageDigest");
    MD.digest.overloads.forEach(function (ovl) {
      ovl.implementation = function () {
        var algo = safeStr(this.getAlgorithm());
        var argc = ovl.argumentTypes.length;
        var inHex = null;
        var inLen = 0;
        if (argc === 1 && ovl.argumentTypes[0].className === "[B") {
          inHex = hex(arguments[0]);
          inLen = arguments[0] ? arguments[0].length : 0;
        }
        var ret = ovl.apply(this, arguments);
        var outHex = null;
        var outLen = 0;
        if (ovl.returnType && ovl.returnType.className === "[B") {
          outHex = hex(ret);
          outLen = ret ? ret.length : 0;
        } else if (argc === 3 && ovl.argumentTypes[0].className === "[B") {
          outLen = Number(ret) || 0;
          outHex = hexSlice(arguments[0], arguments[1], outLen);
        }
        emit("crypto.MessageDigest.digest",
          "digest|" + algo + "|" + inHex + "|" + outHex,
          {algo: algo, in: inHex, in_len: inLen, out: outHex, out_len: outLen});
        return ret;
      };
    });
    note("install.crypto.MessageDigest", {});
  } catch (e) { note("skip.crypto.MessageDigest", {error: String(e)}); }

  send({hook: "crypto", done: true});
});`
}

func fridaStorageScript() string {
	// Clean-room storage/secrets audit: SharedPreferencesImpl + EditorImpl,
	// SQLiteDatabase, SQLCipher openDatabase passphrase, Android Keystore
	// KeyGenParameterSpec$Builder, and ClipboardManager.setPrimaryClip.
	return fridaJavaAuditPreamble("storage") + `
function prefsFile(sp) {
  try { if (sp && sp.mFile && sp.mFile.value) return String(sp.mFile.value.getName()); } catch (e) {}
  return null;
}
function dbPath(db) {
  try { if (db && db.getPath) return trunc(db.getPath(), 256); } catch (e) {}
  return null;
}
Java.perform(function () {
  try {
    var SP = Java.use("android.app.SharedPreferencesImpl");
    if (SP.getString) {
      SP.getString.overloads.forEach(function (ovl) {
        ovl.implementation = function () {
          var ret = ovl.apply(this, arguments);
          var file = prefsFile(this);
          var key = trunc(arguments[0], 128);
          var val = trunc(ret, 256);
          emit("storage.prefs.getString", "sp.get|" + file + "|" + key + "|" + val,
            {file: file, key: key, value: val, default: trunc(arguments[1], 128)});
          return ret;
        };
      });
    }
    if (SP.getAll) {
      SP.getAll.overloads.forEach(function (ovl) {
        ovl.implementation = function () {
          var ret = ovl.apply(this, arguments);
          var file = prefsFile(this);
          var entries = {};
          var count = 0;
          try {
            if (ret !== null) {
              count = ret.size();
              var it = ret.entrySet().iterator();
              var n = 0;
              while (it.hasNext() && n < 40) {
                var e = it.next();
                entries[String(e.getKey())] = trunc(e.getValue(), 128);
                n++;
              }
            }
          } catch (e) {}
          emit("storage.prefs.getAll", "sp.all|" + file + "|" + count,
            {file: file, count: count, entries: entries});
          return ret;
        };
      });
    }
    note("install.storage.SharedPreferencesImpl", {});
  } catch (e) { note("skip.storage.SharedPreferencesImpl", {error: String(e)}); }

  try {
    var Editor = Java.use("android.app.SharedPreferencesImpl$EditorImpl");
    [
      {method: "putString", conv: function (v) { return trunc(v, 256); }},
      {method: "putInt", conv: function (v) { return Number(v); }},
      {method: "putBoolean", conv: function (v) { return Boolean(v); }}
    ].forEach(function (spec) {
      if (!Editor[spec.method]) return;
      Editor[spec.method].overloads.forEach(function (ovl) {
        ovl.implementation = function () {
          var key = trunc(arguments[0], 128);
          var val = spec.conv(arguments[1]);
          emit("storage.prefs." + spec.method, spec.method + "|" + key + "|" + val, {key: key, value: val});
          return ovl.apply(this, arguments);
        };
      });
    });
    note("install.storage.SharedPreferencesEditor", {});
  } catch (e) { note("skip.storage.SharedPreferencesEditor", {error: String(e)}); }

  try {
    var SQLite = Java.use("android.database.sqlite.SQLiteDatabase");
    if (SQLite.rawQuery) {
      SQLite.rawQuery.overloads.forEach(function (ovl) {
        ovl.implementation = function () {
          var db = dbPath(this);
          var sql = trunc(arguments[0], 512);
          var args = arguments.length >= 2 ? formatArgs(arguments[1]) : null;
          emit("storage.sqlite.rawQuery", "raw|" + db + "|" + sql + "|" + JSON.stringify(args),
            {db: db, sql: sql, args: args});
          return ovl.apply(this, arguments);
        };
      });
    }
    if (SQLite.execSQL) {
      SQLite.execSQL.overloads.forEach(function (ovl) {
        ovl.implementation = function () {
          var db = dbPath(this);
          var sql = trunc(arguments[0], 512);
          var args = arguments.length >= 2 ? formatArgs(arguments[1]) : null;
          emit("storage.sqlite.execSQL", "exec|" + db + "|" + sql + "|" + JSON.stringify(args),
            {db: db, sql: sql, args: args});
          return ovl.apply(this, arguments);
        };
      });
    }
    if (SQLite.insert) {
      SQLite.insert.overloads.forEach(function (ovl) {
        ovl.implementation = function () {
          var db = dbPath(this);
          var table = trunc(arguments[0], 128);
          var vals = arguments.length >= 3 ? trunc(arguments[2], 512) : null;
          emit("storage.sqlite.insert", "ins|" + db + "|" + table + "|" + vals,
            {db: db, table: table, values: vals});
          return ovl.apply(this, arguments);
        };
      });
    }
    if (SQLite.update) {
      SQLite.update.overloads.forEach(function (ovl) {
        ovl.implementation = function () {
          var db = dbPath(this);
          var table = trunc(arguments[0], 128);
          var vals = trunc(arguments[1], 512);
          var where = arguments.length >= 3 ? trunc(arguments[2], 256) : null;
          var wargs = arguments.length >= 4 ? formatArgs(arguments[3]) : null;
          emit("storage.sqlite.update", "upd|" + db + "|" + table + "|" + vals + "|" + where,
            {db: db, table: table, values: vals, where: where, where_args: wargs});
          return ovl.apply(this, arguments);
        };
      });
    }
    note("install.storage.SQLiteDatabase", {});
  } catch (e) { note("skip.storage.SQLiteDatabase", {error: String(e)}); }

  try {
    var SQLCipher = Java.use("net.sqlcipher.database.SQLiteDatabase");
    if (SQLCipher.openDatabase) {
      SQLCipher.openDatabase.overloads.forEach(function (ovl) {
        ovl.implementation = function () {
          var path = trunc(arguments[0], 256);
          var pw = null;
          var pArg = arguments.length >= 2 ? arguments[1] : null;
          if (pArg !== null && pArg !== undefined) {
            var pType = (ovl.argumentTypes[1] && ovl.argumentTypes[1].className) || "";
            if (pType === "[C") {
              var cn = pArg.length > 256 ? 256 : pArg.length;
              var chars = [];
              for (var i = 0; i < cn; i++) chars.push(pArg[i]);
              pw = chars.join("");
            } else if (pType === "[B") {
              var bn = pArg.length > 256 ? 256 : pArg.length;
              var h = "";
              for (var j = 0; j < bn; j++) h += ("0" + ((pArg[j] + 256) % 256).toString(16)).slice(-2);
              pw = "hex:" + h;
            } else {
              pw = trunc(pArg, 256);
            }
          }
          emit("storage.sqlcipher.openDatabase", "cipher|" + path + "|" + pw,
            {path: path, passphrase: pw});
          return ovl.apply(this, arguments);
        };
      });
    }
    note("install.storage.SQLCipher", {});
  } catch (e) { note("skip.storage.SQLCipher", {error: String(e)}); }

  try {
    var KGB = Java.use("android.security.keystore.KeyGenParameterSpec$Builder");
    if (KGB.setUserAuthenticationRequired) {
      KGB.setUserAuthenticationRequired.overloads.forEach(function (ovl) {
        ovl.implementation = function () {
          emit("storage.keystore.setUserAuthenticationRequired", null, {required: Boolean(arguments[0])});
          return ovl.apply(this, arguments);
        };
      });
    }
    if (KGB.build) {
      KGB.build.overloads.forEach(function (ovl) {
        ovl.implementation = function () {
          var spec = ovl.apply(this, arguments);
          var info = {};
          if (spec !== null && spec !== undefined) {
            try { info.alias = trunc(spec.getKeystoreAlias(), 128); } catch (e) {}
            try { info.purposes = Number(spec.getPurposes()); } catch (e) {}
            try { info.key_size = Number(spec.getKeySize()); } catch (e) {}
            try { info.user_auth_required = Boolean(spec.isUserAuthenticationRequired()); } catch (e) {}
            try { info.auth_validity_secs = Number(spec.getUserAuthenticationValidityDurationSeconds()); } catch (e) {}
            try { info.invalidated_by_biometric_enrollment = Boolean(spec.isInvalidatedByBiometricEnrollment()); } catch (e) {}
            try { info.strongbox_backed = Boolean(spec.isStrongBoxBacked()); } catch (e) {}
          }
          emit("storage.keystore.build", null, info);
          return spec;
        };
      });
    }
    note("install.storage.KeystoreBuilder", {});
  } catch (e) { note("skip.storage.KeystoreBuilder", {error: String(e)}); }

  try {
    var CM = Java.use("android.content.ClipboardManager");
    if (CM.setPrimaryClip) {
      CM.setPrimaryClip.overloads.forEach(function (ovl) {
        ovl.implementation = function () {
          var clip = arguments[0];
          var label = null;
          var count = 0;
          var items = [];
          try {
            if (clip !== null && clip !== undefined) {
              try {
                var desc = clip.getDescription();
                if (desc !== null) label = trunc(desc.getLabel(), 128);
              } catch (e) {}
              count = clip.getItemCount();
              var cap = count > 5 ? 5 : count;
              for (var i = 0; i < cap; i++) {
                var item = clip.getItemAt(i);
                var text = item.getText();
                if (text !== null) items.push(trunc(text, 256));
                else if (item.getUri() !== null) items.push(trunc(item.getUri(), 256));
                else if (item.getHtmlText() !== null) items.push(trunc(item.getHtmlText(), 256));
              }
            }
          } catch (e) {}
          emit("storage.clipboard.setPrimaryClip",
            "clip|" + label + "|" + JSON.stringify(items),
            {label: label, count: count, items: items});
          return ovl.apply(this, arguments);
        };
      });
    }
    note("install.storage.ClipboardManager", {});
  } catch (e) { note("skip.storage.ClipboardManager", {error: String(e)}); }

  send({hook: "storage", done: true});
});`
}

func fridaBiometricScript() string {
	// Clean-room BiometricPrompt audit + event-only bypass proof: hooks both
	// androidx.biometric.BiometricPrompt and android.hardware.biometrics.BiometricPrompt
	// authenticate(...), logs hasCryptoObject, and when CryptoObject == null
	// invokes onAuthenticationSucceeded on the callback (tagged bypass.biometric.event_only).
	return fridaJavaAuditPreamble("biometric") + `
function buildAuthResult(clsName) {
  try {
    var Res = Java.use(clsName);
    try { return Res.$new(null, 2); } catch (e1) {}
    try { return Res.$new(null, 0); } catch (e2) {}
    try { return Res.$new(null); } catch (e3) {}
  } catch (e) {}
  return null;
}
function invokeEventOnlyBypass(api, cb, resultClsName) {
  var retainedCb = Java.retain(cb);
  var authRes = buildAuthResult(resultClsName);
  var retainedRes = authRes !== null ? Java.retain(authRes) : null;
  Java.scheduleOnMainThread(function () {
    try {
      retainedCb.onAuthenticationSucceeded(retainedRes);
      emit("bypass.biometric.event_only", null, {api: api, hasCryptoObject: false, invoked: true});
    } catch (e) {
      emit("bypass.biometric.event_only", null, {api: api, hasCryptoObject: false, invoked: false, error: String(e)});
    }
  });
}
Java.perform(function () {
  var System = Java.use("java.lang.System");
  var androidxCallbacks = {};
  var cbCount = 0;

  try {
    var ABP = Java.use("androidx.biometric.BiometricPrompt");
    var AuthCallbackCls = Java.use("androidx.biometric.BiometricPrompt$AuthenticationCallback");
    ABP.$init.overloads.forEach(function (ovl) {
      ovl.implementation = function () {
        var res = ovl.apply(this, arguments);
        try {
          var cb = arguments.length > 0 ? arguments[arguments.length - 1] : null;
          if (cb !== null && cb !== undefined && cbCount < 64) {
            var id = System.identityHashCode(this);
            if (!(id in androidxCallbacks)) cbCount++;
            androidxCallbacks[id] = Java.retain(cb);
          }
        } catch (e) {}
        return res;
      };
    });
    function scanFields(obj, depth) {
      if (obj === null || obj === undefined || depth > 1) return null;
      try {
        var fields = obj.getClass().getDeclaredFields();
        for (var i = 0; i < fields.length; i++) {
          try {
            fields[i].setAccessible(true);
            var val = fields[i].get(obj);
            if (val === null || val === undefined) continue;
            if (AuthCallbackCls.class.isInstance(val)) {
              return Java.cast(val, AuthCallbackCls);
            }
            if (depth === 0) {
              var tn = val.getClass().getName();
              if (tn.indexOf("java.") !== 0 && tn.indexOf("android.") !== 0) {
                var nested = scanFields(val, 1);
                if (nested !== null) return nested;
              }
            }
          } catch (inner) {}
        }
      } catch (e) {}
      return null;
    }
    function findAndroidXCallback(promptObj) {
      try {
        var id = System.identityHashCode(promptObj);
        if (androidxCallbacks[id]) return androidxCallbacks[id];
      } catch (e) {}
      try {
        if (promptObj.mViewModel && promptObj.mViewModel.value) {
          var vm = promptObj.mViewModel.value;
          if (vm.getClientCallback) {
            var cb = vm.getClientCallback();
            if (cb !== null) return cb;
          }
          var vmCb = scanFields(vm, 1);
          if (vmCb !== null) return vmCb;
        }
      } catch (e) {}
      return scanFields(promptObj, 0);
    }
    ABP.authenticate.overloads.forEach(function (ovl) {
      ovl.implementation = function () {
        var hasCrypto = arguments.length >= 2 && arguments[1] !== null && arguments[1] !== undefined;
        emit("biometric.authenticate", null, {api: "androidx", hasCryptoObject: hasCrypto});
        if (!hasCrypto) {
          var cb = findAndroidXCallback(this);
          if (cb !== null && cb !== undefined) {
            invokeEventOnlyBypass("androidx", cb, "androidx.biometric.BiometricPrompt$AuthenticationResult");
            return;
          }
          emit("bypass.biometric.event_only", null, {api: "androidx", hasCryptoObject: false, invoked: false, reason: "callback not resolved"});
        }
        return ovl.apply(this, arguments);
      };
    });
    note("install.biometric.androidx", {});
  } catch (e) { note("skip.biometric.androidx", {error: String(e)}); }

  try {
    var FBP = Java.use("android.hardware.biometrics.BiometricPrompt");
    FBP.authenticate.overloads.forEach(function (ovl) {
      ovl.implementation = function () {
        var hasCrypto = false;
        var cb = null;
        for (var i = 0; i < ovl.argumentTypes.length; i++) {
          var tn = ovl.argumentTypes[i].className;
          if (tn === "android.hardware.biometrics.BiometricPrompt$CryptoObject") {
            hasCrypto = arguments[i] !== null && arguments[i] !== undefined;
          } else if (tn === "android.hardware.biometrics.BiometricPrompt$AuthenticationCallback") {
            cb = arguments[i];
          }
        }
        emit("biometric.authenticate", null, {api: "framework", hasCryptoObject: hasCrypto});
        if (!hasCrypto && cb !== null && cb !== undefined) {
          invokeEventOnlyBypass("framework", cb, "android.hardware.biometrics.BiometricPrompt$AuthenticationResult");
          return;
        }
        return ovl.apply(this, arguments);
      };
    });
    note("install.biometric.framework", {});
  } catch (e) { note("skip.biometric.framework", {error: String(e)}); }

  send({hook: "biometric", done: true});
});`
}

func fridaWebViewScript() string {
	// Clean-room WebView security audit: WebView loadUrl / loadDataWithBaseURL /
	// addJavascriptInterface / evaluateJavascript, WebSettings security flags
	// (including concrete runtime subclasses discovered via getSettings), and
	// WebViewClient.shouldOverrideUrlLoading (base + subclasses).
	return fridaJavaAuditPreamble("webview") + `
Java.perform(function () {
  var Modifier = Java.use("java.lang.reflect.Modifier");
  var hookedSettings = {};
  var hookedClients = {};
  var WS_METHODS = [
    "setJavaScriptEnabled",
    "setAllowFileAccess",
    "setAllowFileAccessFromFileURLs",
    "setAllowUniversalAccessFromFileURLs"
  ];

  function declaresConcrete(klass, methodName) {
    try {
      var ms = klass.class.getDeclaredMethods();
      for (var i = 0; i < ms.length; i++) {
        if (String(ms[i].getName()) === methodName && !Modifier.isAbstract(ms[i].getModifiers())) {
          return true;
        }
      }
    } catch (e) {}
    return false;
  }

  var WebSettingsCls = null;
  try { WebSettingsCls = Java.use("android.webkit.WebSettings"); } catch (e) {}

  function hookWebSettingsClass(clsName) {
    if (!clsName || hookedSettings[clsName]) return;
    hookedSettings[clsName] = true;
    try {
      var WS = Java.use(clsName);
      if (WebSettingsCls && !WebSettingsCls.class.isAssignableFrom(WS.class)) return;
      var hooked = 0;
      WS_METHODS.forEach(function (mName) {
        if (!WS[mName] || !declaresConcrete(WS, mName)) return;
        try {
          WS[mName].overloads.forEach(function (ovl) {
            ovl.implementation = function () {
              var enabled = Boolean(arguments[0]);
              emit("webview.settings." + mName, "ws|" + mName + "|" + enabled,
                {klass: clsName, setting: mName, value: enabled});
              return ovl.apply(this, arguments);
            };
            hooked++;
          });
        } catch (inner) {}
      });
      if (hooked > 0) note("install.webview.WebSettings", {klass: clsName, hooks: hooked});
    } catch (e) {}
  }

  function hookWebViewClientClass(clsName) {
    if (!clsName || hookedClients[clsName]) return;
    hookedClients[clsName] = true;
    try {
      var WVC = Java.use(clsName);
      if (!WVC.shouldOverrideUrlLoading || !declaresConcrete(WVC, "shouldOverrideUrlLoading")) return;
      var hooked = 0;
      WVC.shouldOverrideUrlLoading.overloads.forEach(function (ovl) {
        ovl.implementation = function () {
          var url = null;
          var method = null;
          var mainFrame = null;
          if (arguments.length >= 2 && arguments[1] !== null && arguments[1] !== undefined) {
            var arg1Type = (ovl.argumentTypes[1] && ovl.argumentTypes[1].className) || "";
            if (arg1Type === "java.lang.String") {
              url = trunc(arguments[1], 512);
            } else {
              try { if (arguments[1].getUrl) url = trunc(arguments[1].getUrl(), 512); } catch (e) {}
              try { if (arguments[1].getMethod) method = trunc(arguments[1].getMethod(), 32); } catch (e) {}
              try { if (arguments[1].isForMainFrame) mainFrame = Boolean(arguments[1].isForMainFrame()); } catch (e) {}
              if (url === null) url = trunc(arguments[1], 512);
            }
          }
          var ret = ovl.apply(this, arguments);
          emit("webview.shouldOverrideUrlLoading",
            "override|" + url + "|" + method + "|" + Boolean(ret),
            {klass: clsName, url: url, method: method, main_frame: mainFrame, overridden: Boolean(ret)});
          return ret;
        };
        hooked++;
      });
      if (hooked > 0) note("install.webview.WebViewClient", {klass: clsName, hooks: hooked});
    } catch (e) {}
  }

  // Reference android.webkit.WebSettings directly and also hook any loaded concrete
  // WebSettings implementation (since android.webkit.WebSettings methods are abstract).
  try {
    hookWebSettingsClass("android.webkit.WebSettings");
    var wsGroups = Java.enumerateMethods("*!setJavaScriptEnabled");
    wsGroups.forEach(function (g) {
      (g.classes || []).forEach(function (c) { hookWebSettingsClass(c.name); });
    });
  } catch (e) { note("skip.webview.WebSettings", {error: String(e)}); }

  try {
    hookWebViewClientClass("android.webkit.WebViewClient");
  } catch (e) { note("skip.webview.WebViewClient", {error: String(e)}); }

  try {
    var WV = Java.use("android.webkit.WebView");
    if (WV.loadUrl) {
      WV.loadUrl.overloads.forEach(function (ovl) {
        ovl.implementation = function () {
          var url = trunc(arguments[0], 512);
          var headers = arguments.length >= 2 && arguments[1] !== null ? trunc(arguments[1], 512) : null;
          emit("webview.loadUrl", "loadUrl|" + url + "|" + headers, {url: url, headers: headers});
          return ovl.apply(this, arguments);
        };
      });
    }
    if (WV.loadDataWithBaseURL) {
      WV.loadDataWithBaseURL.overloads.forEach(function (ovl) {
        ovl.implementation = function () {
          var baseUrl = trunc(arguments[0], 256);
          var rawData = arguments[1];
          var dataLen = rawData !== null && rawData !== undefined ? String(rawData).length : 0;
          var data = trunc(rawData, 512);
          var mime = trunc(arguments[2], 64);
          var encoding = trunc(arguments[3], 64);
          var historyUrl = trunc(arguments[4], 256);
          emit("webview.loadDataWithBaseURL",
            "loadData|" + baseUrl + "|" + mime + "|" + data,
            {base_url: baseUrl, data: data, data_len: dataLen, mime: mime, encoding: encoding, history_url: historyUrl});
          return ovl.apply(this, arguments);
        };
      });
    }
    if (WV.addJavascriptInterface) {
      WV.addJavascriptInterface.overloads.forEach(function (ovl) {
        ovl.implementation = function () {
          var obj = arguments[0];
          var name = trunc(arguments[1], 128);
          var objCls = obj !== null && obj !== undefined ? String(obj.getClass().getName()) : null;
          var jsMethods = [];
          try {
            if (obj !== null && obj !== undefined) {
              var JSIF = Java.use("android.webkit.JavascriptInterface");
              var ms = obj.getClass().getMethods();
              for (var i = 0; i < ms.length && jsMethods.length < 30; i++) {
                if (ms[i].isAnnotationPresent(JSIF.class)) jsMethods.push(String(ms[i].getName()));
              }
            }
          } catch (e) {}
          emit("webview.addJavascriptInterface", "jsif|" + name + "|" + objCls,
            {name: name, object_class: objCls, js_methods: jsMethods});
          return ovl.apply(this, arguments);
        };
      });
    }
    if (WV.evaluateJavascript) {
      WV.evaluateJavascript.overloads.forEach(function (ovl) {
        ovl.implementation = function () {
          var raw = arguments[0];
          var len = raw !== null && raw !== undefined ? String(raw).length : 0;
          var script = trunc(raw, 512);
          emit("webview.evaluateJavascript", "eval|" + script, {script: script, script_len: len});
          return ovl.apply(this, arguments);
        };
      });
    }
    if (WV.getSettings) {
      WV.getSettings.overloads.forEach(function (ovl) {
        ovl.implementation = function () {
          var settings = ovl.apply(this, arguments);
          try { if (settings !== null && settings !== undefined) hookWebSettingsClass(String(settings.getClass().getName())); } catch (e) {}
          return settings;
        };
      });
    }
    if (WV.setWebViewClient) {
      WV.setWebViewClient.overloads.forEach(function (ovl) {
        ovl.implementation = function () {
          try {
            var client = arguments[0];
            if (client !== null && client !== undefined) hookWebViewClientClass(String(client.getClass().getName()));
          } catch (e) {}
          return ovl.apply(this, arguments);
        };
      });
    }
    note("install.webview.WebView", {});
  } catch (e) { note("skip.webview.WebView", {error: String(e)}); }

  send({hook: "webview", done: true});
});`
}

func fridaIPCScript() string {
	// Clean-room Android IPC & ContentProvider audit: Activity.startActivity*,
	// ContextWrapper.sendBroadcast/startService, Intent.parseUri, and
	// ContentResolver.query/openInputStream, capturing action, URI, component,
	// flags (including URI grant flags), and bounded extras.
	return fridaJavaAuditPreamble("ipc") + `
function describeIntent(intent) {
  if (intent === null || intent === undefined) return null;
  var out = {};
  try { out.action = trunc(intent.getAction(), 256); } catch (e) {}
  try { out.uri = trunc(intent.getDataString(), 512); } catch (e) {}
  try { out.type = trunc(intent.getType(), 128); } catch (e) {}
  try { out.pkg = trunc(intent.getPackage(), 128); } catch (e) {}
  try {
    var comp = intent.getComponent();
    out.component = comp !== null ? trunc(comp.flattenToShortString(), 256) : null;
  } catch (e) {}
  try {
    var flags = Number(intent.getFlags()) || 0;
    out.flags = flags;
    var grants = [];
    if ((flags & 0x00000001) !== 0) grants.push("FLAG_GRANT_READ_URI_PERMISSION");
    if ((flags & 0x00000002) !== 0) grants.push("FLAG_GRANT_WRITE_URI_PERMISSION");
    if ((flags & 0x00000040) !== 0) grants.push("FLAG_GRANT_PERSISTABLE_URI_PERMISSION");
    if ((flags & 0x00000080) !== 0) grants.push("FLAG_GRANT_PREFIX_URI_PERMISSION");
    if (grants.length > 0) out.grant_flags = grants;
  } catch (e) {}
  try {
    var bundle = intent.getExtras();
    if (bundle !== null) {
      var extras = {};
      var keys = bundle.keySet();
      var it = keys.iterator();
      var n = 0;
      while (it.hasNext() && n < 20) {
        var k = String(it.next());
        try { extras[k] = trunc(bundle.get(k), 200); }
        catch (inner) { extras[k] = "<unreadable>"; }
        n++;
      }
      if (keys.size() > 20) extras._truncated = keys.size() - 20;
      out.extras = extras;
    }
  } catch (e) { out.extras_error = String(e); }
  return out;
}
function intentKey(tag, info) {
  if (!info) return tag + "|null";
  return tag + "|" + info.action + "|" + info.uri + "|" + info.component + "|" + info.flags + "|" + JSON.stringify(info.extras || {});
}
Java.perform(function () {
  try {
    var Activity = Java.use("android.app.Activity");
    if (Activity.startActivity) {
      Activity.startActivity.overloads.forEach(function (ovl) {
        ovl.implementation = function () {
          var info = describeIntent(arguments[0]);
          emit("ipc.Activity.startActivity", intentKey("startActivity", info), {intent: info});
          return ovl.apply(this, arguments);
        };
      });
    }
    if (Activity.startActivityForResult) {
      Activity.startActivityForResult.overloads.forEach(function (ovl) {
        ovl.implementation = function () {
          var info = describeIntent(arguments[0]);
          var reqCode = arguments.length >= 2 ? Number(arguments[1]) : null;
          emit("ipc.Activity.startActivityForResult", intentKey("startActivityForResult|" + reqCode, info),
            {request_code: reqCode, intent: info});
          return ovl.apply(this, arguments);
        };
      });
    }
    note("install.ipc.Activity", {});
  } catch (e) { note("skip.ipc.Activity", {error: String(e)}); }

  try {
    var CW = Java.use("android.content.ContextWrapper");
    if (CW.sendBroadcast) {
      CW.sendBroadcast.overloads.forEach(function (ovl) {
        ovl.implementation = function () {
          var info = describeIntent(arguments[0]);
          var perm = arguments.length >= 2 ? trunc(arguments[1], 128) : null;
          emit("ipc.ContextWrapper.sendBroadcast", intentKey("sendBroadcast|" + perm, info),
            {permission: perm, intent: info});
          return ovl.apply(this, arguments);
        };
      });
    }
    if (CW.startService) {
      CW.startService.overloads.forEach(function (ovl) {
        ovl.implementation = function () {
          var info = describeIntent(arguments[0]);
          emit("ipc.ContextWrapper.startService", intentKey("startService", info), {intent: info});
          return ovl.apply(this, arguments);
        };
      });
    }
    note("install.ipc.ContextWrapper", {});
  } catch (e) { note("skip.ipc.ContextWrapper", {error: String(e)}); }

  try {
    var Intent = Java.use("android.content.Intent");
    if (Intent.parseUri) {
      Intent.parseUri.overloads.forEach(function (ovl) {
        ovl.implementation = function () {
          var rawUri = trunc(arguments[0], 512);
          var parseFlags = arguments.length >= 2 ? Number(arguments[1]) : 0;
          var parsed = ovl.apply(this, arguments);
          var info = describeIntent(parsed);
          emit("ipc.Intent.parseUri", intentKey("parseUri|" + rawUri + "|" + parseFlags, info),
            {uri: rawUri, parse_flags: parseFlags, intent: info});
          return parsed;
        };
      });
    }
    note("install.ipc.Intent", {});
  } catch (e) { note("skip.ipc.Intent", {error: String(e)}); }

  try {
    var CR = Java.use("android.content.ContentResolver");
    if (CR.query) {
      CR.query.overloads.forEach(function (ovl) {
        ovl.implementation = function () {
          var uri = arguments[0] !== null && arguments[0] !== undefined ? trunc(arguments[0].toString(), 512) : null;
          var proj = arguments.length >= 2 ? formatArgs(arguments[1]) : null;
          var sel = null;
          var selArgs = null;
          if (arguments.length >= 3 && arguments[2] !== null && arguments[2] !== undefined) {
            var arg2Type = (ovl.argumentTypes[2] && ovl.argumentTypes[2].className) || "";
            if (arg2Type === "java.lang.String") {
              sel = trunc(arguments[2], 256);
              if (arguments.length >= 4) selArgs = formatArgs(arguments[3]);
            } else {
              sel = trunc(arguments[2], 256);
            }
          }
          emit("ipc.ContentResolver.query", "query|" + uri + "|" + sel + "|" + JSON.stringify(selArgs),
            {uri: uri, projection: proj, selection: sel, selection_args: selArgs});
          return ovl.apply(this, arguments);
        };
      });
    }
    if (CR.openInputStream) {
      CR.openInputStream.overloads.forEach(function (ovl) {
        ovl.implementation = function () {
          var uri = arguments[0] !== null && arguments[0] !== undefined ? trunc(arguments[0].toString(), 512) : null;
          emit("ipc.ContentResolver.openInputStream", "openIn|" + uri, {uri: uri});
          return ovl.apply(this, arguments);
        };
      });
    }
    note("install.ipc.ContentResolver", {});
  } catch (e) { note("skip.ipc.ContentResolver", {error: String(e)}); }

  send({hook: "ipc", done: true});
});`
}

// fridaSessionResult renders one spawn/attach result: messages, script
// exceptions, session/timing metadata, and honest truncation markers.
func fridaSessionResult(mode, target string, res *frida.Result) string {
	out := map[string]any{"success": res.OK, "mode": mode, "target": target}
	fridaClassify(out, res)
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
	fridaMeta(out, res)
	if errs := fridaScriptErrors(messages); len(errs) > 0 {
		out["script_errors"] = errs
	}
	return fridaJSON(out)
}

// fridaCustomScriptFailed is the after-failure gate's trigger: the script
// threw or never fired. A dead process or blocked attach is the app's doing,
// not the script's, and owes no lookup.
func fridaCustomScriptFailed(res *frida.Result) bool {
	if !res.OK {
		return false
	}
	if res.ErrorClass == "script_error" || res.ErrorClass == "no_messages" {
		return true
	}
	return len(fridaScriptErrors(res.DecodeMessages())) > 0
}

// fridaClassify copies the driver's stable diagnosis (error_class + next-action
// hint) onto the tool result, so the model branches on the token rather than
// parsing prose. Present on both ok:true (silent/dead session) and ok:false.
func fridaClassify(out map[string]any, res *frida.Result) {
	if res.ErrorClass != "" {
		out["error_class"] = res.ErrorClass
	}
	if res.Hint != "" {
		out["hint"] = res.Hint
	}
}

// fridaMeta copies the driver's session/timing/prelude metadata onto the tool result.
func fridaMeta(out map[string]any, res *frida.Result) {
	if res.Session != nil {
		out["session"] = res.Session
	}
	if res.Timing != nil {
		out["timing"] = res.Timing
	}
	if p := res.Prelude; p != nil && (len(p.Installed) > 0 || len(p.Skipped) > 0 || len(p.Fired) > 0 || len(p.DetectorCandidates) > 0) {
		out["prelude"] = res.Prelude
	}
	if res.ErrorCount > 0 {
		out["error_count"] = res.ErrorCount
	}
}

// fridaEnumeration extracts the payload of the canned send() call, or reports
// the script errors when no payload arrived. When prelude modes (e.g. bypass)
// are composed with enumeration, prefer the payload carrying a "kind" field so
// prelude bypass events do not shadow the enumeration result.
func fridaEnumeration(messages []frida.Message) (any, []map[string]any) {
	errs := fridaScriptErrors(messages)
	var fallback any
	for _, msg := range messages {
		if msg.Type != "send" || len(msg.Payload) == 0 {
			continue
		}
		var payload any
		if err := json.Unmarshal(msg.Payload, &payload); err != nil {
			continue
		}
		if m, ok := payload.(map[string]any); ok {
			if _, hasKind := m["kind"]; hasKind {
				return payload, errs
			}
		}
		if fallback == nil {
			fallback = payload
		}
	}
	return fallback, errs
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
