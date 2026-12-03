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
	Kind    string `json:"kind,omitempty" jsonschema:"description=classes (default), methods, or modules (native .so modules; with a pattern also lists that module's exports)"`
	Target  string `json:"target,omitempty" jsonschema:"description=Package id or pid to inspect (defaults to the run target package)"`
	Spawn   bool   `json:"spawn,omitempty" jsonschema:"description=Spawn the target first instead of attaching to a running app"`
	Timeout int    `json:"timeout,omitempty" jsonschema:"description=Seconds to collect messages (default 8, max 120)"`
}

// FridaScriptInput is the frida_script schema: run one canned hooking mode
// without writing JS.
type FridaScriptInput struct {
	Mode    string `json:"mode" jsonschema:"description=unpin (Java SSL unpin: OkHttp/Conscrypt/TrustManager/NetworkSecurityConfig/TrustKit/Appmattus CT + fallback) | native_unpin (BoringSSL/Cronet libssl.so custom-verify) | flutter_unpin (libflutter.so; pattern = operator-supplied Memory.scan signature) | bypass (root-check + System.exit/Runtime no-op + libc) | trace (log calls for a class!method glob) | http_capture (OkHttp request/response)"`
	Pattern string `json:"pattern,omitempty" jsonschema:"description=trace: 'class!method' glob, e.g. '*MainActivity!verify*'. flutter_unpin: a Memory.scan byte signature for the target's libflutter.so verify function (version/arch specific)"`
	Target  string `json:"target,omitempty" jsonschema:"description=Package id or pid (defaults to the run target package)"`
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
		"Enumerate loaded Java classes or methods, or native modules, in an Android app process. kind=classes filters Java.enumerateLoadedClasses by class-name substring; kind=methods runs Java.enumerateMethods with a 'class!method' glob and returns flat class/method rows; kind=modules lists native .so modules (name/base/size/path), and with a pattern also enumerates the matching module's exports. Spawns the target when spawn=true, otherwise attaches to the running app.",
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
		"Run a canned frida hooking script without writing JS. mode=unpin removes Java-layer SSL pinning (OkHttp3 + legacy, Conscrypt TrustManagerImpl, a forced-permissive X509TrustManager, Android NetworkSecurityConfig, TrustKit, Appmattus CT, and a generic checkServerTrusted fallback) so the proxy sees plaintext; mode=native_unpin swaps the BoringSSL custom-verify callback in libssl.so (and Cronet when loaded) for an always-OK one — use it when unpin leaves traffic encrypted (native/Xamarin/Cronet stacks); mode=flutter_unpin targets libflutter.so's statically-linked BoringSSL (scans exports, then an operator-supplied Memory.scan signature passed as pattern); mode=bypass no-ops System.exit/Runtime.exit/halt, neutralizes RootBeer, lies from File.exists and libc fopen/access/stat for suspect paths only, and returns a near-miss list of root/emulator classes; mode=trace takes a 'class!method' glob and logs each call's args/retval/this (deduped so a looping method does not flood the window); mode=http_capture logs OkHttp requests and responses. Spawns when spawn=true, otherwise attaches. send() output and script exceptions come back like frida_spawn_hook.",
		func(ctx context.Context, in *FridaScriptInput) (string, error) {
			script, err := fridaCannedScript(in.Mode, in.Pattern)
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
				return fridaJSON(map[string]any{"success": false, "mode": in.Mode, "error": err.Error()}), nil
			}
			mode := strings.ToLower(strings.TrimSpace(in.Mode))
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
	return []tool.InvokableTool{ensureTool, spawnTool, attachTool, enumerateTool, scriptTool, appsTool, procsTool}, nil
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
          items: matched.slice(0, 2000)});
  }
  scan();
});`, kind, nil
	case "modules":
		// Near-pure: Process is a frida global, so no Java bridge import and no
		// hooking. Empty pattern lists native modules (name/base/size/path) only;
		// a pattern also enumerates that module's exports. Per-symbol lookup is
		// Process.getModuleByName(n).getExportByName(e) (frida-17 API).
		// unvalidated on device
		return `var pattern = ` + string(literal) + `;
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
send({kind: "modules", pattern: pattern, matched: items.length, items: items.slice(0, 500)});`, kind, nil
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
		return "", kind, fmt.Errorf("kind must be classes, methods or modules")
	}
}

// fridaCannedScript returns the self-contained JS for one canned hooking mode.
// These stream send() output, so callers shape them with fridaSessionResult.
func fridaCannedScript(mode, pattern string) (string, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	switch mode {
	case "unpin":
		// Clean-room Java-layer TLS unpinning, each technique isolated so a library
		// missing on the target never aborts the rest: OkHttp3 + legacy OkHttp,
		// Conscrypt TrustManagerImpl, a forced-permissive X509TrustManager,
		// Android NetworkSecurityConfig, TrustKit, Appmattus CT, and a generic
		// checkServerTrusted fallback that sends a near-miss list on zero hits.
		// Written from public class/method names only. // unvalidated on device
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
Java.perform(function () {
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
    var TMI = Java.use("com.android.org.conscrypt.TrustManagerImpl");
    if (TMI.verifyChain) {
      TMI.verifyChain.overloads.forEach(function (ovl) {
        ovl.implementation = function () { note("bypass.conscrypt.verifyChain", {}); return arguments[0]; };
      });
      note("install.conscrypt.verifyChain", {});
    }
    if (TMI.checkTrustedRecursive) {
      TMI.checkTrustedRecursive.overloads.forEach(function (ovl) {
        ovl.implementation = function () { note("bypass.conscrypt.checkTrustedRecursive", {}); return arguments[0]; };
      });
      note("install.conscrypt.checkTrustedRecursive", {});
    }
    if (TMI.checkServerTrusted) {
      TMI.checkServerTrusted.overloads.forEach(function (ovl) {
        ovl.implementation = function () { note("bypass.conscrypt.checkServerTrusted", {}); return arguments.length ? arguments[0] : undefined; };
      });
      note("install.conscrypt.checkServerTrusted", {});
    }
  } catch (e) { note("skip.conscrypt", {error: String(e)}); }
  try {
    var X509TM = Java.use("javax.net.ssl.X509TrustManager");
    var SSLContext = Java.use("javax.net.ssl.SSLContext");
    var PermissiveTM = Java.registerClass({
      name: "ai.parrier.PermissiveTrustManager",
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
    var n = hookOverloads(NSTM, "checkServerTrusted", function () { note("bypass.networksecurityconfig", {}); });
    note("install.networksecurityconfig", {overloads: n});
  } catch (e) { note("skip.networksecurityconfig", {error: String(e)}); }
  try {
    var OHV = Java.use("com.datatheorem.android.trustkit.pinning.OkHostnameVerifier");
    OHV.verify.overloads.forEach(function (ovl) {
      ovl.implementation = function () { note("bypass.trustkit.hostname", {}); return true; };
    });
    note("install.trustkit.hostname", {});
  } catch (e) { note("skip.trustkit.hostname", {error: String(e)}); }
  try {
    var TKTM = Java.use("com.datatheorem.android.trustkit.pinning.PinningTrustManager");
    var n = hookOverloads(TKTM, "checkServerTrusted", function () { note("bypass.trustkit.trustmanager", {}); });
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
        seen.push(klass.name);
        try {
          var C = Java.use(klass.name);
          C.checkServerTrusted.overloads.forEach(function (ovl) {
            ovl.implementation = function () { note("bypass.fallback.checkServerTrusted", {klass: klass.name}); return arguments.length ? arguments[0] : undefined; };
          });
          hooked++;
        } catch (inner) {}
      });
    });
    if (hooked === 0) { note("fallback.nearmiss", {candidates: seen.slice(0, 40)}); }
    else { note("install.fallback", {classes: hooked}); }
  } catch (e) { note("skip.fallback", {error: String(e)}); }
  send({hook: "unpin", done: true});
});`, nil
	case "bypass":
		// Clean-room keep-alive + root-check bypass: no-op System.exit/Runtime.exit/
		// Runtime.halt, reflect every boolean is*/detect*/check* on RootBeer to
		// false, lie from File.exists only for suspect paths, and hook libc
		// fopen/access/stat only for the same su/magisk/etc allowlist (pass
		// everything else through). Ends with a near-miss detector-class list.
		// unvalidated on device
		return `import Java from 'frida-java-bridge';
function note(tag, extra) { send(Object.assign({tag: tag, layer: "root"}, extra || {})); }
var SUSPECT = ["su", "magisk", "busybox", "superuser", "supersu", "xposed", "frida", "daemonsu"];
function looksSuspect(path) {
  if (!path) return false;
  var p = String(path).toLowerCase();
  return SUSPECT.some(function (s) { return p.indexOf(s) !== -1; });
}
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
      var path = this.getAbsolutePath();
      if (looksSuspect(path)) { note("bypass.File.exists", {path: path}); return false; }
      return this.exists();
    };
    note("install.File.exists", {});
  } catch (e) { note("skip.File.exists", {error: String(e)}); }
  var candidates = Java.enumerateLoadedClassesSync().filter(function (n) {
    return /root|emulator|tamper|integrity|safetynet/i.test(n);
  });
  send({hook: "bypass", detector_candidates: candidates.slice(0, 40)});
});
function hookLibc(symbol, pathArgIndex, failRetval) {
  var addr;
  try { addr = Module.getGlobalExportByName(symbol); } catch (e) { note("miss.libc", {symbol: symbol}); return; }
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
hookLibc("stat", 0, ptr(-1));`, nil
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
		// ponytail: dedup drops repeat counts (first occurrence only); emit a
		// periodic count if a hot path's call volume ever matters. // unvalidated on device
		return `import Java from 'frida-java-bridge';
Java.perform(function () {
  var pattern = ` + string(literal) + `;
  var groups = Java.enumerateMethods(pattern);
  var targets = [];
  for (var i = 0; i < groups.length; i++) {
    var cls = groups[i].classes || [];
    for (var j = 0; j < cls.length; j++) targets.push({name: cls[j].name, methods: cls[j].methods || []});
  }
  if (targets.length === 0) {
    var loose = pattern.split("!")[0].replace(/[*]/g, "").toLowerCase();
    var near = Java.enumerateLoadedClassesSync().filter(function (n) {
      return loose && n.toLowerCase().indexOf(loose) !== -1;
    });
    send({hook: "trace", pattern: pattern, matched: 0, near_miss: near.slice(0, 40)});
    return;
  }
  var seen = {};
  function fire(clsName, method, that, args, retval) {
    var a = [];
    for (var k = 0; k < args.length; k++) { try { a.push(String(args[k])); } catch (e) { a.push("?"); } }
    var key = clsName + "#" + method + "(" + a.join(",") + ")";
    seen[key] = (seen[key] || 0) + 1;
    if (seen[key] > 1) return;
    send({hook: "trace", cls: clsName, method: method, args: a,
          retval: retval === undefined ? null : String(retval),
          "this": that === null ? null : String(that)});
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
            var ret = null;
            try { ret = ov.apply(this, arguments); }
            finally { try { fire(entry.name, m, this, arguments, ret); } catch (e) {} }
            return ret;
          };
          hooked++;
        });
      });
    })(targets[t]);
  }
  send({hook: "trace", pattern: pattern, matched: targets.length, hooks: hooked});
});`, nil
	case "http_capture":
		// Verbatim OkHttp capture from skills/technologies/android_dynamic_frida.md
		// §7.2: RealCall.enqueue/execute, request + peekBody response. Drive the
		// request inside the window (bump timeout / attach). // unvalidated on device
		return `import Java from 'frida-java-bridge';

var OC = {};

Java.perform(function () {
  var Buffer = Java.use("okio.Buffer");
  var RealCall = Java.use("okhttp3.internal.connection.RealCall");

  function describeRequest(request) {
    var out = {method: String(request.method()), url: String(request.url().toString()), headers: []};
    try {
      var headers = request.headers();
      for (var i = 0; i < headers.size(); i++) out.headers.push(headers.name(i) + ": " + headers.value(i));
      var body = request.body();
      if (body !== null) {
        var buf = Buffer.$new();
        body.writeTo(buf);
        out.body = String(buf.readUtf8()).slice(0, 2000);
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
    name: "ai.parrier.OkHttpCapture",
    implements: [Java.use("okhttp3.Callback")],
    fields: {id: "int", inner: "okhttp3.Callback"},
    methods: {
      onFailure: function (call, exc) {
        send({hook: "okhttp.failure", id: this.id.value, url: (OC[this.id.value] || {}).url, error: String(exc)});
        this.inner.value.onFailure(call, exc);
      },
      onResponse: function (call, response) {
        send(describeResponse(OC[this.id.value] || {}, response));
        this.inner.value.onResponse(call, response);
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
      var response = overload.call(this);
      send(describeResponse(sent, response));
      return response;
    };
  });
  send({hook: "http_capture", installed: true});
});`, nil
	case "native_unpin":
		// Clean-room native TLS unpinning. BoringSSL verifies peer certs via a
		// caller-supplied callback registered through SSL_CTX_set_custom_verify /
		// SSL_set_custom_verify (modern) or SSL_CTX_set_verify (classic); we swap
		// the callback arg at registration for one that always reports success,
		// never touching the TLS state machine. Covers libssl.so and, when loaded,
		// Cronet. Dumps libssl exports when the expected symbols are absent.
		// BoringSSL ssl_verify_ok == 0; classic SSL_VERIFY_NONE == 0.
		// unvalidated on device
		return `function note(tag, extra) { send(Object.assign({tag: tag, layer: "native"}, extra || {})); }
var SSL_VERIFY_OK = 0;
var SSL_VERIFY_NONE = 0;
var okCustomVerify = new NativeCallback(function () { note("bypass.custom_verify.fire", {}); return SSL_VERIFY_OK; }, "int", ["pointer", "pointer"]);
var okVerifyCallback = new NativeCallback(function () { note("bypass.verify_callback.fire", {}); return 1; }, "int", ["int", "pointer"]);
function hookCustomVerify(mod, symbol) {
  var addr;
  try { addr = mod.getExportByName(symbol); } catch (e) { note("miss.symbol", {module: mod.name, symbol: symbol}); return; }
  try {
    Interceptor.attach(addr, { onEnter: function (args) { args[2] = okCustomVerify; note("bypass." + symbol, {module: mod.name}); } });
    note("install." + symbol, {module: mod.name});
  } catch (e) { note("skip." + symbol, {module: mod.name, error: String(e)}); }
}
function hookClassicVerify(mod, symbol) {
  var addr;
  try { addr = mod.getExportByName(symbol); } catch (e) { note("miss.symbol", {module: mod.name, symbol: symbol}); return; }
  try {
    Interceptor.attach(addr, { onEnter: function (args) { args[1] = ptr(SSL_VERIFY_NONE); args[2] = okVerifyCallback; note("bypass." + symbol, {module: mod.name}); } });
    note("install." + symbol, {module: mod.name});
  } catch (e) { note("skip." + symbol, {module: mod.name, error: String(e)}); }
}
function tryModule(name) { try { return Process.getModuleByName(name); } catch (e) { return null; } }
(function () {
  var mod = tryModule("libssl.so");
  if (!mod) { note("skip.libssl", {reason: "module not loaded"}); return; }
  note("found.module", {module: "libssl.so", base: mod.base.toString()});
  hookCustomVerify(mod, "SSL_CTX_set_custom_verify");
  hookCustomVerify(mod, "SSL_set_custom_verify");
  hookClassicVerify(mod, "SSL_CTX_set_verify");
  var want = ["SSL_CTX_set_custom_verify", "SSL_set_custom_verify", "SSL_CTX_set_verify"];
  var exports = mod.enumerateExports().map(function (e) { return e.name; });
  var present = want.filter(function (w) { return exports.indexOf(w) !== -1; });
  if (present.length === 0) { note("libssl.exports", {exports: exports.slice(0, 200)}); }
})();
["libcronet.so", "libsscronet.so"].forEach(function (name) {
  var mod = tryModule(name);
  if (!mod) return;
  note("found.module", {module: name, base: mod.base.toString()});
  hookCustomVerify(mod, "SSL_CTX_set_custom_verify");
  hookCustomVerify(mod, "SSL_set_custom_verify");
  hookClassicVerify(mod, "SSL_CTX_set_verify");
});`, nil
	case "flutter_unpin":
		// Clean-room Flutter TLS unpinning. Flutter statically links a stripped
		// BoringSSL into libflutter.so, so the verify function has no export.
		// Path 1 scans exports in case a build left one. Path 2 is an
		// operator-supplied signature scan: pass a Memory.scan mask pattern as
		// `pattern` (specific to the target's Flutter version + CPU arch, derived
		// by the operator from their own libflutter.so). Empty pattern = export
		// scan only, with a hint to supply one. // unvalidated on device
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
function tryModule(name) { try { return Process.getModuleByName(name); } catch (e) { return null; } }
(function () {
  var mod = tryModule("libflutter.so");
  if (!mod) { note("skip.libflutter", {reason: "module not loaded"}); return; }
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
})();`, nil
	default:
		return "", fmt.Errorf("mode must be unpin, native_unpin, flutter_unpin, bypass, trace or http_capture")
	}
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

// fridaMeta copies the driver's session/timing metadata onto the tool result.
func fridaMeta(out map[string]any, res *frida.Result) {
	if res.Session != nil {
		out["session"] = res.Session
	}
	if res.Timing != nil {
		out["timing"] = res.Timing
	}
	if res.ErrorCount > 0 {
		out["error_count"] = res.ErrorCount
	}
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
