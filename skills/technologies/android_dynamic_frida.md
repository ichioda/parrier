---
name: android_dynamic_frida
description: Live Android instrumentation through Parrier's frida tools — spawn/attach hooks, Java/native enumeration, root and anti-Frida bypass, SSL unpinning (OkHttp/Conscrypt/BoringSSL/Flutter), BiometricPrompt testing, React Native/Hermes/TurboModules, and adb UI driving
triggers: "android://, frida, hook java, uncrackable, crackme, ssl unpinning, frida-server, react native, hermes, index.android.bundle, hermes-dec, okhttp, catalyst instance, anti-frida, biometricprompt, libflutter"
---

# Dynamic Android Instrumentation (frida)

An `android://<package>` target is an app on an attached device or emulator. Instrument it through Parrier's host-side Frida tools (`ensure_frida`, `frida_list_apps`, `frida_list_procs`, `frida_enumerate`, `frida_script`, `frida_spawn_hook`, `frida_attach`, `frida_search`, `frida_api_doc`, `frida_get_script`, `pull_apk`, `hermes_decompile`) — never shell out to a `frida` REPL.

## The tools

- `ensure_frida`: pushes pinned `frida-server 17.10.1` (sha256-verified, requires root) and starts it. Idempotent; call once at start.
- `frida_list_apps(filter)` / `frida_list_procs(filter)`: resolve package IDs and PIDs before hooking.
- `frida_script(mode, pattern, target, spawn, timeout)`: canned scripts — **always try these before writing custom JS**. Accepts a single mode or **comma-separated composition** (e.g. `mode="bypass,unpin"` or `mode="bypass,unpin,http_capture"`) compiled into a single session so root bypass and unpinning/capture stack inside one spawn window:
  - `unpin`: Java pinning removal (OkHttp3/legacy, Conscrypt `TrustManagerImpl`, permissive `X509TrustManager`, `NetworkSecurityTrustManager`, TrustKit, Appmattus CT, `*!checkServerTrusted` fallback).
  - `native_unpin`: native BoringSSL (`libssl.so`) and Cronet (`libcronet.so`/`libsscronet.so`) verify callbacks.
  - `flutter_unpin`: Flutter statically-linked BoringSSL (`libflutter.so`); pass `pattern` (`Memory.scan` signature for the target's build) or omit to scan exports first.
  - `bypass`: anti-root & exit suppression (`System.exit`/`Runtime.exit`/`Runtime.halt`, RootBeer, `File.exists`/libc `fopen`/`access`/`stat` for su/magisk/busybox) + near-miss root/emulator class list.
  - `trace`: logs `{args,retval,this}` for a `class!method` glob (`pattern`, deduped).
  - `http_capture`: logs OkHttp requests and responses.
  - `crypto`: logs runtime `Cipher`, `SecretKeySpec`, `IvParameterSpec`, `Mac`, and `MessageDigest` calls (keys, IVs, algorithms, plaintexts).
  - `storage`: monitors `SharedPreferences`, `SQLiteDatabase`, SQLCipher, `KeyGenParameterSpec`, and `ClipboardManager` reads/writes.
  - `biometric`: inspects `BiometricPrompt` `CryptoObject` binding and proves event-only (`CryptoObject == null`) bypasses.
  - `webview`: hooks `WebView` `loadUrl`, `addJavascriptInterface`, `evaluateJavascript`, `WebSettings`, and `shouldOverrideUrlLoading`.
  - `ipc`: traces `Activity.startActivity`, broadcasts, services, `Intent.parseUri`, and `ContentResolver` calls.
- `frida_enumerate(pattern, kind=classes|methods|modules, target, modes, spawn)`: list loaded classes, `class!method` globs, or `.so` modules (with exports when `pattern` matches a module). Pass `modes="bypass"` on anti-Frida/root-protected apps so `spawn=true` enumeration survives.
- `frida_spawn_hook(package, modes, script, timeout)` / `frida_attach(target, modes, script, timeout)`: run custom JS (8s default, 60s max) and collect `send()` output. Pass `modes="bypass"` or `modes="bypass,unpin"` to prepend Parrier's canned anti-root/anti-Frida/unpin prelude before your custom script in one session.
- `frida_search(query, category, platform, source, limit)` / `frida_api_doc(name, limit)` / `frida_get_script(id)`: run locally via the bundled `frodo` MCP server (offline, sub-millisecond — no external network). **Always query `frida_search` (especially `source="codeshare"`) and read the top match with `frida_get_script(id)` BEFORE writing custom JS from scratch** — adapting a proven CodeShare/GitHub bypass or hook pattern avoids repeated JS syntax/API debugging turns. Use `frida_api_doc(name)` to verify exact Frida 17 API signatures.
- `pull_apk(package, device)`: `adb pull` base and split APKs into `apk/<pkg>/` with sha256 hashes; marks base APK `primary`.

On the lab image, `exec_command` exposes `adb` and `frida` CLI pointed at the host's adb server (`adb shell input`, `uiautomator dump`, `logcat`, `am start`). **Never run `adb kill-server`, `adb start-server`, or `adb -a`** — that server belongs to the host. Do not `apt`/`pip` install inside `exec_command` (locked apt, 64M `/tmp`).

## 0. Session protocol (Frida 17 rules)

Each `frida_*` call is an isolated bounded window (8s default, 60s max). State from prior calls does not persist.

- **Search CodeShare first**: before writing custom Frida JS from scratch (bypasses, crypto/JNI hooks, UI/method hooks), call `frida_search(query=..., source="codeshare")` + `frida_get_script(id)` to adapt a proven script instead of debugging custom JS across multiple retries.
- **Self-contained scripts**: re-include helpers (`hex`, etc.) in every call; return findings via `send(payload)` (`messages[].payload`); check `script_errors` for exceptions.
- **Early exit**: once your hook captures what it needs, send `send({..., done: true})` (or `send({__parrier_done: true})`) to end the collection window immediately instead of waiting out the full timeout.
- **No user taps during window**: poll for live instances via `setInterval` + `Java.choose` and invoke target methods from JS, or hook startup paths (`spawn=true`).
- **Frida 17 ESM bridge imports**: `Java` and `ObjC` are NOT globals. Every script touching Java/ObjC MUST start with:
  ```js
  import Java from 'frida-java-bridge';   // top-level, alone on its line
  ```
- **Frida 17 native lookups**: `Module.findExportByName` is removed. Always use `Process.getModuleByName("libc.so").getExportByName("strcmp")`, `Process.findModuleByName(...)?.findExportByName(...)`, or `Module.findGlobalExportByName(...)`.

### Frida 17 JS rules

- **Verify APIs first**: call `frida_api_doc(name)` before guessing unfamiliar Frida 17 methods or signatures.
- **`android_dlopen_ext` lives in `libdl.so`**: resolve with `Module.findGlobalExportByName("android_dlopen_ext")` or `Process.findModuleByName("libdl.so")?.findExportByName("android_dlopen_ext")` — never `libc.so`.
- **`Backtracer` spelling**: use `Backtracer.ACCURATE` / `Backtracer.FUZZY` (not `Backtrace.*`).
- **`NativeCallback` constraints**: callbacks have **no** `this.context`, and typed `'int'`/`'long'` arguments arrive as JS numbers (not `NativePointer`). Use `Interceptor.attach` when you need `this.context` or backtraces.
- **Filter noisy `libc.so` hooks (`memcmp`/`strcmp`)**: check that `this.returnAddress` falls inside the target `.so` (`mod.base`..`mod.base.add(mod.size)`), and for `memcmp` also filter `args[2].toInt32()` length so unrelated system calls do not flood messages.

### Branching on `error_class`

| `error_class` | Cause | Next action |
|---|---|---|
| `device_unreachable` | No device answered frida | Run `ensure_frida`, retry |
| `process_not_running` | Attach target dead | Use `spawn=true` or `frida_list_procs` |
| `attach_blocked_ptrace` | Process running, attach refused (self-ptrace / `TracerPid != 0`) | Do NOT retry `frida_attach`; use `frida_spawn_hook(package=..., modes="bypass")` |
| `package_not_found` | Wrong package ID | Confirm via `frida_list_apps` |
| `compile_error` | JS syntax error | Fix at reported file/line |
| `class_not_loaded` | `ClassNotFoundException` | `spawn=true` for startup classes, or enumerate |
| `missing_bridge_import` | `ReferenceError: 'Java' is not defined` | Add `import Java from 'frida-java-bridge';` |
| `script_error` | Script threw another runtime exception | Inspect `script_errors`, then `frida_search`/`frida_api_doc` (the next custom script is refused until you do) |
| `process_died` | Killed self in-window | Combine `frida_script(mode="bypass")` or anti-tamper hooks |
| `no_messages` | Hook never fired in window | Trigger path via `Java.choose` + call from the script; `frida_search` first (the next custom script is refused until you do) |

Custom JS in `frida_spawn_hook`/`frida_attach` is refused until the worker has made one `frida_search`, `frida_get_script` or `frida_api_doc` call, and again after a custom script throws or never fires. Canned modes (`frida_script`, `frida_enumerate`) are not gated.

## 1. Enumerate before hooking

```text
frida_enumerate(kind="classes", pattern="uncrackable", spawn=true)
frida_enumerate(kind="methods", pattern="*uncrackable*!verify*")
frida_enumerate(kind="modules", pattern="libssl.so")
```

Run `ensure_frida` once, `frida_list_apps` to confirm package ID, then `frida_enumerate(..., spawn=true)` once (prefer attach once running). Never invent class names — only hook names observed in enumeration or jadx.

## 2. Core Recipes

```js
// Helper (include when dumping byte arrays)
function hex(bytes) {
  if (bytes === null) return null;
  var out = "";
  for (var i = 0; i < bytes.length; i++) {
    out += ("0" + ((bytes[i] + 256) % 256).toString(16)).slice(-2);
  }
  return out;
}
```

### Root, exit & anti-Frida stealth

Try `frida_script(mode="bypass")` first. When an app still dies (`process_died`) via custom root, `ptrace`, `/proc/self/maps` scans, or native anti-tamper `.so` loads, combine Java exit/check overrides with native `libc.so` hooks:

```js
import Java from 'frida-java-bridge';
Java.perform(function () {
  var System = Java.use("java.lang.System");
  System.exit.implementation = function (c) { send({bypass: "System.exit", code: c}); };
  // Replace com.example.RootCheck with class from frida_enumerate
  try {
    Java.use("com.example.RootCheck").isRooted.implementation = function () { return false; };
  } catch (e) {}
});

// Native anti-debug / anti-Frida: neutralize ptrace & watch anti-tamper .so loads
try {
  var libc = Process.getModuleByName("libc.so");
  var ptrace = libc.findExportByName("ptrace");
  if (ptrace) {
    Interceptor.replace(ptrace, new NativeCallback(function () { return 0; }, "long", ["int", "int", "pointer", "pointer"]));
  }
  var libdl = Process.findModuleByName("libdl.so");
  var dlopenExt = Module.findGlobalExportByName("android_dlopen_ext") || (libdl && libdl.findExportByName("android_dlopen_ext"));
  if (dlopenExt) {
    Interceptor.attach(dlopenExt, {
      onEnter: function (args) {
        var name = args[0].readUtf8String();
        if (name && /frida|xposed|root|protect|guard|dex/i.test(name)) {
          send({hook: "android_dlopen_ext", lib: name});
        }
      }
    });
  }
} catch (e) { send({note: "native anti-frida error: " + e}); }
```

### Crypto, digest & BiometricPrompt audit

Prefer `frida_script(mode="crypto")` first; use custom JS below when targeting app-specific wrappers to capture runtime keys, IVs, and plaintexts:

```js
import Java from 'frida-java-bridge';
Java.perform(function () {
  var Cipher = Java.use("javax.crypto.Cipher");
  Cipher.doFinal.overload("[B").implementation = function (input) {
    var out = this.doFinal(input);
    send({hook: "Cipher.doFinal", algo: this.getAlgorithm(), in: hex(input), out: hex(out)});
    return out;
  };
  var KeySpec = Java.use("javax.crypto.spec.SecretKeySpec");
  KeySpec.$init.overload("[B", "java.lang.String").implementation = function (key, algo) {
    send({hook: "SecretKeySpec", algo: algo, key: hex(key)});
    return this.$init(key, algo);
  };
  var MD = Java.use("java.security.MessageDigest");
  MD.digest.overload("[B").implementation = function (input) {
    var out = this.digest(input);
    send({hook: "MessageDigest", algo: this.getAlgorithm(), in: hex(input), out: hex(out)});
    return out;
  };
});
```

**BiometricPrompt bypass check (`MASVS-AUTH`)**: try `frida_script(mode="biometric")` first, or hook `BiometricPrompt$AuthenticationCallback` / `authenticate(...)` directly to see if authentication uses an event-only callback (`CryptoObject == null`) rather than hardware-backed Keystore release:

```js
import Java from 'frida-java-bridge';
Java.perform(function () {
  var BP = Java.use("androidx.biometric.BiometricPrompt");
  BP.authenticate.overloads.forEach(function (ov) {
    ov.implementation = function () {
      var hasCrypto = arguments.length >= 2 && arguments[1] !== null;
      send({hook: "BiometricPrompt.authenticate", hasCryptoObject: hasCrypto});
      return ov.apply(this, arguments);
    };
  });
});
```

If `hasCryptoObject` is `false`, invoking `onAuthenticationSucceeded(null)` (or a `BiometricPrompt.AuthenticationResult(null, 0)`) proves biometric bypass.

### Leaking comparisons & driving hidden methods

```js
import Java from 'frida-java-bridge';
Java.perform(function () {
  var JString = Java.use("java.lang.String");
  JString.equals.implementation = function (other) {
    var r = this.equals(other);
    var s = this.toString();
    if (s.length >= 6 && s.length <= 128 && other !== null) {
      send({hook: "String.equals", self: s, other: other.toString(), result: r});
    }
    return r;
  };
  // Poll for activity and invoke verify without tapping UI
  var attempts = 0;
  var timer = setInterval(function () {
    attempts++;
    Java.choose("com.example.MainActivity", {
      onMatch: function (inst) {
        clearInterval(timer);
        try { inst.verify("AAAA"); } catch (e) { send({error: String(e)}); }
      },
      onComplete: function () {}
    });
    if (attempts > 40) clearInterval(timer);
  }, 250);
});
```

### Native checks (`strcmp` / `memcmp` in app `.so`)

```js
import Java from 'frida-java-bridge';
Java.perform(function () {
  var mod = Process.getModuleByName("libuncrackable2.so"); // from frida_enumerate(kind="modules")
  var start = mod.base, end = mod.base.add(mod.size);
  var strcmp = Process.getModuleByName("libc.so").getExportByName("strcmp");
  Interceptor.attach(strcmp, {
    onEnter: function (args) {
      if (this.returnAddress.compare(start) < 0 || this.returnAddress.compare(end) >= 0) return;
      try { send({hook: "strcmp", a: args[0].readUtf8String(), b: args[1].readUtf8String()}); } catch (e) {}
    }
  });
});
```

### SSL unpinning (in-scope network interception)

Prefer `frida_script(mode="unpin")` first (or compose `mode="bypass,unpin"` / `mode="bypass,unpin,http_capture"` when root detection runs on startup), escalating to `mode="native_unpin"` or `mode="flutter_unpin"` if traffic remains encrypted in Caido (`proxy_list_requests`).

## 3. Crackme & UI Playbook (OWASP UnCrackable L1 / L2)

1. `ensure_frida` → `frida_list_apps` → `frida_enumerate(kind="classes", pattern=..., spawn=true)`.
2. Combine startup bypass + comparison/native hook in one `frida_spawn_hook` call; trigger verify from JS via `Java.choose`.
3. Extract the verbatim secret from `messages[].payload` (never guess), submit via `adb shell input` (`exec_command` on lab image) or JS `setText` + `performClick()` (`Java.cast(obj, Java.use(cls))`).
4. Confirm outcome via `adb shell uiautomator dump /sdcard/ui.xml && adb shell cat /sdcard/ui.xml` or hooking `TextView.setText`, then file `record_finding` with exact hook JSON evidence.

## 4. React Native (Hermes, JSI & TurboModules)

### 4.1 Identify engine & native modules

```js
import Java from 'frida-java-bridge';
Java.perform(function () {
  var engines = Process.enumerateModules()
    .filter(function (m) { return /hermes|jsc|quickjs|v8/i.test(m.name); })
    .map(function (m) { return m.name; });
  var bridges = ["ReactInstanceManager", "CatalystInstanceImpl", "JSIModuleHolder"]
    .filter(function (n) { try { Java.use("com.facebook.react.bridge." + n); return true; } catch (e) { return false; } });
  send({hook: "rn.detect", engines: engines, bridges: bridges});
});
```

`libhermes.so` present → bytecode (use §4.4). No Hermes → plain JS/JSC. On New Architecture builds (`TurboModules` / JSI), `CatalystInstanceImpl` may be absent; hook `BaseJavaModule.getName` or inspect C++ networking in `libreactnativejni.so` / `libssl.so` (`frida_script(mode="native_unpin")`).

### 4.2 Capture OkHttp traffic (`RealCall` hook)

When `frida_script(mode="http_capture")` needs customization, all standard RN `fetch`/axios traffic converges on OkHttp `RealCall`:

```js
import Java from 'frida-java-bridge';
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
        var buf = Buffer.$new(); body.writeTo(buf);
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
  RealCall.enqueue.overloads.forEach(function (ov) {
    ov.implementation = function (cb) {
      try {
        var sent = describeRequest(this.request()); sent.id = ++seq; OC[sent.id] = sent;
        send({hook: "okhttp.request", async: true, request: sent});
        var w = CaptureCallback.$new(); w.id.value = sent.id; w.inner.value = cb;
        return ov.call(this, w);
      } catch (e) { return ov.call(this, cb); }
    };
  });
  RealCall.execute.overloads.forEach(function (ov) {
    ov.implementation = function () {
      var sent = describeRequest(this.request()); sent.id = ++seq; OC[sent.id] = sent;
      send({hook: "okhttp.request", async: false, request: sent});
      var resp = ov.call(this);
      send(describeResponse(sent, resp));
      return resp;
    };
  });
});
```

### 4.3 Watch JS ↔ native bridge calls

```js
import Java from 'frida-java-bridge';
Java.perform(function () {
  var Impl = Java.use("com.facebook.react.bridge.CatalystInstanceImpl");
  Impl.callFunction.overloads.forEach(function (ov) {
    ov.implementation = function (mod, meth, args) {
      send({hook: "bridge.callFunction", module: String(mod), method: String(meth), args: String(args).slice(0, 500)});
      return ov.call(this, mod, meth, args);
    };
  });
});
```

### 4.4 Static Hermes route (`pull_apk` → `hermes_decompile`)

1. `pull_apk(package="com.example.app")` → returns `primary` base APK path (`apk/<pkg>/...`).
2. `hermes_decompile(path=<primary>, out_dir="hermes", mode="both")`.
   - If `kind == "plain-js"`, open `bundle_path` with `read_file`.
   - If `kind == "hermes-bytecode"`, check `bytecode_version` (51–99 supported by `hermes-dec`). Read `hermes/index.android.bundle.hasm` string table first, then inspect enclosing functions in `hermes/index.android.bundle.js` (pseudo-code) and grep for `login|auth|token|api_key|https?://`.
   - If `hermes-dec` fails on newer bytecode (>99) or pip has no network, fall back to runtime `http_capture` / bridge hooks (§4.2–4.3).

## 5. Flutter apps (Dart AOT)

Look for `libapp.so` (Dart AOT snapshot) beside `libflutter.so`. OkHttp hooks see nothing because Dart uses its own BoringSSL stack, and `blutter` (arm64-only) is not viable on x86_64 emulator pulls. Test Flutter at its two boundaries plus static strings:

1. **Static strings & CVE fingerprint**: run `strings libapp.so` for API hosts, paths, SDK keys, and `strings libflutter.so` for engine/Dart version (check `dio`, `webview_flutter`, `flutter_secure_storage`, Shorebird OTA CVEs).
2. **Platform channels (`MethodChannel`)**: find `setMethodCallHandler` in `jadx`; hook `onMethodCall` to capture Dart↔Java messages, or invoke config/secret handlers directly via `Java.use`.
3. **TLS interception**: try `frida_script(mode="flutter_unpin")` first to scan `libflutter.so` exports, then supply a `Memory.scan` byte pattern located with `radare2` for that engine build (re-resolve per Flutter version; fallback: `reFlutter`). Note: Flutter renders via Impeller, so `uiautomator dump` may be empty — drive navigation via `am start` / deep links.
