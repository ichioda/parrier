---
name: android_dynamic_frida
description: Live Android instrumentation through Parrier's frida tools — spawn/attach hooks, Java class and method enumeration, root/emulator check bypass, crypto and comparison leaks, React Native/Hermes bundle analysis (hermes_decompile), and adb-driven UI work to capture the flag
triggers: "android://, frida, hook java, uncrackable, crackme, ssl unpinning, frida-server, react native, hermes, index.android.bundle, hermes-dec, okhttp, catalyst instance"
---

# Dynamic Android Instrumentation (frida)

An `android://<package>` target is an app already installed on the emulator or device you have attached. You instrument it through frida-server. Parrier does not link cgo and does not shell out to a frida REPL: each tool runs a python driver on the host and hands back JSON.

## The tools

Seven calls do the work, all of them host side.

- `ensure_frida` pushes the pinned frida-server 17.10.1 and starts it. Root is required, the sha256 is checked before anything is pushed, and the call is idempotent, so one early invocation covers the run.
- `frida_list_apps(filter)` and `frida_list_procs(filter)` establish the package id and the pids before you write any script.
- `frida_spawn_hook(package, script, timeout)` starts the app, loads your JS before the main thread resumes, then gathers `send()` output for the length of the window.
- `frida_attach(target, script, timeout)` does the same against a package or pid that is already alive.
- `frida_enumerate(pattern, kind=classes|methods|modules, target, spawn)` covers the common case (listing classes, methods, or native modules) without you writing a script, and answers in structured rows. `kind=modules` lists the loaded `.so` modules; with a pattern it also enumerates that module's exports (`Process.getModuleByName(n).getExportByName(e)` is the per-symbol frida-17 lookup).
- `frida_script(mode, pattern, target, spawn, timeout)` runs a canned hooking script so you do not have to write the JS. Modes:
  - `mode=unpin` — Java-layer certificate-pin removal, each technique isolated so a missing library never aborts the rest: OkHttp3 + legacy OkHttp `CertificatePinner`, Conscrypt `TrustManagerImpl` (`verifyChain`/`checkTrustedRecursive`/`checkServerTrusted`), a forced-permissive `X509TrustManager` (via `TrustManagerFactory.getTrustManagers` + `SSLContext.init`), Android `NetworkSecurityTrustManager`, TrustKit, Appmattus Certificate Transparency, and a generic `*!checkServerTrusted` fallback that emits a near-miss candidate list when it hooks nothing. Each install/fire is a `send({tag:"install.*"/"bypass.*"/...})`.
  - `mode=native_unpin` — native BoringSSL in `libssl.so` (and Cronet `libcronet.so`/`libsscronet.so` when loaded). Swaps the verify callback at `SSL_CTX_set_custom_verify`/`SSL_set_custom_verify` (modern) or `SSL_CTX_set_verify` (classic) registration for an always-OK one. Use it when `unpin` still leaves traffic encrypted — native, Xamarin, or Cronet stacks never touch the Java pinner. Dumps `libssl.so` exports when the expected symbols are absent.
  - `mode=flutter_unpin` — Flutter's statically-linked, symbol-stripped BoringSSL in `libflutter.so`. First scans exports; then, if you pass `pattern` as a `Memory.scan` byte signature for the verify function, scans the executable ranges and replaces the match with an always-OK stub. The signature is version + CPU-arch specific — you derive it from the target's own `libflutter.so`; empty `pattern` runs the export scan only and tells you to supply one.
  - `mode=bypass` — keep the process alive and defeat common root checks: no-op `System.exit`/`Runtime.exit`/`Runtime.halt`, reflect every boolean `is*`/`detect*`/`check*` on RootBeer to false, lie from `File.exists` and libc `fopen`/`access`/`stat` only for suspect paths (su/magisk/busybox/…), and return a near-miss list of root/emulator classes.
  - `mode=trace` — logs each call's `{args,retval,this}` for a `class!method` glob (deduped so a looping method does not flood the window; on zero hits returns a near-miss class list).
  - `mode=http_capture` — logs OkHttp requests and responses.
  Output and `script_errors` come back exactly like `frida_spawn_hook`. Try `unpin` first; if the capture (`http_capture` or your proxy) still shows TLS, escalate to `native_unpin`, and to `flutter_unpin` for a Flutter app (§8).
- `pull_apk(package, device)` is how a dynamic target becomes a static one. Host-side `adb pull` copies the installed APKs into `apk/<pkg>/`, records size and sha256 per file, and marks the base APK `primary`, which is the input the static path in §7.4 wants.

`exec_command` on the lab image carries `adb` and the frida CLI, pointed at the operator's adb server, so `adb shell input text/tap`, `logcat`, and `am start` are available there. Keep hooks in the frida_* tools regardless: they return structured results. Do not run `adb kill-server`, `adb start-server`, or `adb -a`. That server belongs to the operator and killing it drops every attached device. A stock image may not expose adb to `exec_command` at all; record that as a gap, because the frida tools keep working without it.

No lab image (jadx/apktool missing)? The host-side `pull_apk` + `frida_*` + `hermes_decompile` need none. Do not apt/pip-install inside `exec_command`: the stock sandbox has a locked apt and a 64M `/tmp`. Only static dex decompile (jadx/apktool) needs the lab image, built with `parrier.ps1` / `parrier.sh build-lab`.

## 0. Session protocol (read before you write any JS)

Each call is a bounded session: spawn or attach, load the script, collect messages for `timeout` seconds, detach. Eight seconds by default, 120 at the ceiling. Nothing crosses the boundary between one call and the next, and almost every mistake in this skill comes from forgetting that.

What the boundary implies:

- A script must stand alone. State you built in the previous call is gone.
- `send(payload)` is the only channel out. Whatever you send arrives as `messages[].payload` on the tool result.
- Uncaught exceptions come back in `script_errors` with description, stack, file, and line. Read the entry. Do not guess at the cause.
- Work that has to happen later (the app is still booting, the activity instance does not exist yet) belongs inside the script as `setTimeout` or `setInterval`, never in a follow-up call. Inside the window, poll for the class or instance with `Java.use` or `Java.choose`.

The trap worth naming: a hook that fires on a user tap will never fire, because no user taps inside your window. Two ways out. Invoke the code path yourself from JS, calling the method on an instance you picked; or take the value you need off the startup path so the tap becomes irrelevant.

### Compilation, and why `Java` is not a global

`ReferenceError: 'Java' is not defined` in `script_errors` means the script never imported the bridge, not that the hook is wrong. frida 17 dropped the `Java` and `ObjC` globals that a raw `session.create_script()` used to inject. Parrier compiles every script with `frida.Compiler()` against an agent dir holding `frida-java-bridge` and `frida-objc-bridge`, so the bundle that lands on the device can resolve the bridge provided the script asks for it:

```js
import Java from 'frida-java-bridge';   // required, or Java is undefined
```

Three rules for that line: it is a top-level ES `import`, it sits alone on its line, and it comes before any use. On iOS the equivalent is `ObjC from 'frida-objc-bridge'`. Leave the import out and compilation still succeeds cleanly; the failure shows up at runtime, which is why the error string above is worth memorizing.

### Reading the result: `error_class` and `hint`

Every result that failed, and every session that completed but produced nothing useful, carries a stable `error_class` token plus a one-line `hint`. Branch on the token instead of parsing the error prose — the token is the same string every run, the English is not. A result also carries `session` (`spawned`, `pid`, `resumed`, `detached_reason`) and `timing` (`window_s`, `elapsed_s`, `first_msg_s`, `last_msg_s`, `ended_early`), so you can tell "the hook never fired" from "the process died at second two" without a second device round-trip.

| `error_class` | What it means | Next action |
|---|---|---|
| `device_unreachable` | No USB device answered frida. | Run `ensure_frida`, then retry. |
| `process_not_running` | Attach target is not alive (`ProcessNotFoundError`). | Use `spawn=true`, or `frida_list_procs` to confirm the pid. |
| `package_not_found` | Spawn could not find the application. | Wrong package id — confirm with `frida_list_apps`. |
| `compile_error` | The script failed to compile. | Fix the JS syntax; the error names the file and line. |
| `class_not_loaded` | A `ClassNotFoundException` came back in `script_errors`. | Class not loaded yet — `spawn=true` for startup classes, or enumerate to get the real name. |
| `missing_bridge_import` | `ReferenceError: 'Java' is not defined`. | Add `import Java from 'frida-java-bridge';` at the top level. |
| `process_died` | Session detached `process-terminated` with zero `send()` messages. | The app killed itself in-window — add root-check + `System.exit` overrides (`frida_script(mode="bypass")`), then retry. |
| `no_messages` | Window ended, process alive, zero `send()` messages. | The hook never fired — invoke the path from JS (`Java.choose` + call) or bump the timeout. |

`process_died` and `no_messages` ride on an otherwise `ok:true` result: the messages (if any) are still there, the token is only a diagnosis. The two silent-session tokens are the common crackme trap from the section above, named so you can act on them directly.

## 1. Enumerate before hooking

```text
frida_enumerate(kind="classes", pattern="uncrackable")
frida_enumerate(kind="methods", pattern="*uncrackable*!verify*")
frida_enumerate(kind="classes", pattern="", spawn=true)
```

`kind="classes"` matches a case-sensitive substring against the Java class name. An empty pattern returns everything loaded, capped at 2000 rows. `kind="methods"` takes a glob shaped `class!method` with `*` wildcards, for example `*MainActivity!verify*`.

Classes load as the app runs, so pass `spawn=true` when the names you need only exist at startup. Attach to a running app otherwise. Whatever comes back is your list of legitimate class names; put those in the hooks. A class name you invented returns a `script_errors` entry and nothing else.

Sequence for a fresh run: `ensure_frida` once, `frida_list_apps` to fix the package id, then `frida_enumerate(spawn=true)` once (spawn starts the app; do not spawn again per call). `frida_enumerate` re-reads the class list until its count stabilises, so a just-spawned app still returns its app classes; if `total_loaded` looks tiny, retry with `frida_attach` to the now-running app. Prefer attach for an app that is already up, spawn only when you need startup-time classes or hooks.

## 2. JS cheatsheet

```js
import Java from 'frida-java-bridge';
Java.perform(function () {
  var Cls = Java.use("com.example.MainActivity");     // resolve class
  var inst = Cls.$new();                              // construct if needed
  Cls.verify.overload("java.lang.String").implementation = function (s) {
    var result = this.verify(s);
    send({hook: "verify", input: s, result: result});
    return result;
  };
});

Java.choose("com.example.MainActivity", {             // live instances
  onMatch: function (instance) { send({found: String(instance)}); },
  onComplete: function () {}
});

Java.enumerateLoadedClassesSync();                    // array of names
Java.enumerateMethods("*example*!verify*");           // groups by class
```

Inside an implementation, `this` is the proxy for the Java object and the arguments arrive as marshalled Java values. Unless the bypass is the point (`System.exit`), call through to the original implementation.

## 3. Recipes

The runtime is fresh on every call, so any script that needs the hex helper carries its own copy:

```js
function hex(bytes) {
  if (bytes === null) return null;
  var out = "";
  for (var i = 0; i < bytes.length; i++) {
    var b = (bytes[i] + 256) % 256;
    out += ("0" + b.toString(16)).slice(-2);
  }
  return out;
}
```

### Bypassing root and emulator checks

Find the check first: `frida_enumerate(kind="classes", pattern="Root")`. Then override whichever method returns the boolean.

```js
import Java from 'frida-java-bridge';
Java.perform(function () {
  var Check = Java.use("com.example.util.RootCheck");   // class from enumerate
  Check.isRooted.implementation = function () {
    send({bypass: "isRooted"});
    return false;
  };
});
```

Many detections respond by killing the process, so add an exit override in the same script. That buys the process enough life to be useful.

```js
import Java from 'frida-java-bridge';
Java.perform(function () {
  var System = Java.use("java.lang.System");
  System.exit.implementation = function (code) {
    send({bypass: "System.exit", code: code});
  };
});
```

### Crypto leak

```js
import Java from 'frida-java-bridge';
Java.perform(function () {
  var Cipher = Java.use("javax.crypto.Cipher");
  Cipher.doFinal.overload("[B").implementation = function (input) {
    var out = this.doFinal(input);
    send({hook: "Cipher.doFinal", algorithm: this.getAlgorithm(),
          input: hex(input), output: hex(out)});
    return out;
  };
  var SecretKeySpec = Java.use("javax.crypto.spec.SecretKeySpec");
  SecretKeySpec.$init.overload("[B", "java.lang.String").implementation = function (key, algo) {
    send({hook: "SecretKeySpec", algorithm: algo, key: hex(key)});
    return this.$init(key, algo);
  };
});
```

Password and secret derivation usually runs through `MessageDigest` rather than `Cipher`:

```js
import Java from 'frida-java-bridge';
Java.perform(function () {
  var MD = Java.use("java.security.MessageDigest");
  MD.digest.overload("[B").implementation = function (input) {
    var out = this.digest(input);
    send({hook: "MessageDigest.digest", algorithm: this.getAlgorithm(),
          input: hex(input), output: hex(out)});
    return out;
  };
});
```

### Leaking the comparison (the crackme workhorse)

An "enter the secret" screen compares what the user typed against a stored value. Hook that comparison and both operands are yours.

```js
import Java from 'frida-java-bridge';
Java.perform(function () {
  var JString = Java.use("java.lang.String");
  JString.equals.implementation = function (other) {
    var result = this.equals(other);
    send({hook: "String.equals", self: this.toString(),
          other: other === null ? null : other.toString(), result: result});
    return result;
  };
});
```

If the comparison hides behind a button, do not wait for a tap. Wait for the activity, then call something that reaches the comparison:

```js
import Java from 'frida-java-bridge';
Java.perform(function () {
  var attempts = 0;
  var timer = setInterval(function () {
    attempts++;
    Java.choose("com.example.MainActivity", {
      onMatch: function (instance) {
        clearInterval(timer);
        try { instance.verify("AAAA"); } catch (e) { send({error: String(e)}); }
      },
      onComplete: function () {}
    });
    if (attempts > 40) clearInterval(timer);   // ~10s at 250ms
  }, 250);
});
```

Expect volume: `String.equals` runs on every comparison in the process, so the output is noisy. Cut it down by `other` length, by package prefix, or by hooking the app's own verify method once enumeration has named it.

### SSL unpinning (network work in scope only)

The proxy owns request analysis. frida's job here is narrower: remove the client-side pin so the proxy sees plaintext.

```js
import Java from 'frida-java-bridge';
Java.perform(function () {
  try {
    var TM = Java.use("com.android.org.conscrypt.TrustManagerImpl");
    if (TM.checkTrustedRecursive) TM.checkTrustedRecursive.implementation = function () { return []; };
  } catch (e) { send({note: "conscrypt TrustManager not present"}); }
  try {
    var Pinner = Java.use("okhttp3.CertificatePinner");
    Pinner.check.overload("java.lang.String", "java.util.List").implementation = function () {};
    Pinner.check.overload("java.lang.String", "[Ljava.security.cert.Certificate;").implementation = function () {};
  } catch (e) { send({note: "OkHttp CertificatePinner not present"}); }
});
```

### Native checks (L2, and secret logic living in native code)

Begin at the Java boundary. Typically the activity calls into native code and acts on the return value, so a Java hook still tells you what happened. When the comparison itself is native, locate the module and intercept a comparison export.

```js
import Java from 'frida-java-bridge';
Java.perform(function () {
  var mod = Process.getModuleByName("libuncrackable2.so");   // module name from Process.enumerateModules()
  var strcmp = mod.getExportByName("strcmp");
  Interceptor.attach(strcmp, {
    onEnter: function (args) {
      try { send({hook: "strcmp", a: args[0].readUtf8String(), b: args[1].readUtf8String()}); } catch (e) {}
    }
  });
});
```

That is the frida 17 spelling: `Process.getModuleByName(...).getExportByName(...)`. The static `Module.findExportByName` no longer exists. Confirm the module is loaded before you attach; a `Java.perform` after startup normally gets you there.

## 4. Playbook for the crackmes (OWASP UnCrackable L1 / L2)

1. Call `ensure_frida` and check for `success: true` plus `frida-server 17.10.1`.
2. Call `frida_list_apps(filter="uncrackable")` to fix the exact package id.
3. Call `frida_enumerate(kind="classes", pattern="uncrackable", spawn=true)`. Read off the class names behind the activity and any verify or crypto helper.
4. Spawn-hook the startup checks (root, emulator, exit) in the same script as the comparison or crypto path. Where a button triggers the verify, invoke it from JS rather than tapping.
5. Take the leaked key or secret out of the tool result, under `messages[].payload`. Quote the value exactly as captured; never guess or brute-force a flag.
6. Submit it through the UI (section 5): `adb shell input` through `exec_command` on the lab image, or drive the view tree from JS.
7. Read the outcome. Take another screenshot or UI dump, looking for a flag-shaped string (`CTF{...}`, `OWASP{...}`), or hook `TextView.setText` and log its argument.
8. File `record_finding` with the leaked secret, the flag, and the hook messages as evidence. Anything that failed (the native check you never found, say) goes to `record_coverage`.

L2 compares its secret inside native code. When Java enumeration surfaces a JNI wrapper and nothing further, hook the value that wrapper returns, or intercept `strcmp`/`memcmp` in the app's `.so` using the recipe above.

## 5. UI driving: adb input, JS view-tree

Two ways to operate the real UI. Pick the cheaper one that works.

`adb shell input` (tap, text, swipe, keyevent) through `exec_command` on the lab image, with `uiautomator dump` to read the element tree and coordinates. Re-dump after every action.

When that is not enough, walk the view tree from JS: fire `START_ACTIVITY` through `Android.getContext()` to raise the activity, traverse the hierarchy and `findViewById` using `Java.cast(obj, Java.use(class))` (skip the cast and frida cannot reach methods a hidden class inherits), write into fields with `setText`, then call the button's real `performClick()`.

The split between the two layers is clean. Hooks and leaks are frida's. Anything a thumb would do (tap, type, read the screen) goes to adb input.

## 6. Rules for evidence

- A hook message is evidence only when the tool result carries it verbatim. Quote `hook`, the inputs, and the outputs straight out of the JSON.
- The flag is the finding. If no flag string came off the device, do not claim the crackme was solved. Lay out the hook coverage you achieved and name the gap.
- Device vanished, attach refused, script threw: quote the exact `error` or `script_errors` text, retry `ensure_frida` once, and only then report the run blocked.

## 7. React Native (and Hermes) apps

A React Native app is Java outside and JavaScript inside. OkHttp handles the network in Java; the business logic ships as JS in `assets/index.android.bundle`, either plain JavaScript under JSC or Hermes bytecode on current RN. The boundary between those two halves is where you start, before attempting to read the JS at all.

### 7.1 Work out which runtime is running

Ask for the React Native classes at spawn and settle the engine question in the same call. A Hermes build loads `libhermes.so`, and that means the bundle is bytecode.

```js
import Java from 'frida-java-bridge';
Java.perform(function () {
  var rn = Java.enumerateLoadedClassesSync().filter(function (name) {
    return /^com\.facebook\.react\./.test(name);
  });
  var engines = Process.enumerateModules()
    .filter(function (m) { return /hermes|jsc|quickjs|v8/i.test(m.name); })
    .map(function (m) { return m.name; });
  var hooks = ["ReactInstanceManager", "CatalystInstanceImpl", "JSIModuleHolder"]
    .filter(function (name) {
      try {
        Java.use("com.facebook.react.bridge." + name);
        return true;
      } catch (e) { return false; }
    });
  send({hook: "rn.detect", class_count: rn.length, react_classes: rn.slice(0, 40),
        engines: engines, bridge_classes: hooks});
});
```

Read the result twice. `libhermes.so` present means bytecode, so go to 7.4. No Hermes match means JSC, and the bundle is usually plain JavaScript you can open directly.

For the native modules the prompt asks about, hook registration. RN calls `getName` once per module while it assembles the bridge.

```js
import Java from 'frida-java-bridge';
Java.perform(function () {
  var Base = Java.use("com.facebook.react.bridge.BaseJavaModule");
  Base.getName.overloads.forEach(function (overload) {
    overload.implementation = function () {
      var name = overload.call(this);
      send({hook: "rn.native_module", module: name});
      return name;
    };
  });
});
```

If that class is missing from the build, enumerate instead: `frida_enumerate(kind="classes", pattern="com.facebook.react.bridge", spawn=true)`, then `frida_enumerate(kind="methods", pattern="*NativeModule*!getName*")`.

### 7.2 Grab the API flow before anything else

React Native logins are often a thin clone of the mobile API. That makes the request/response pair the finding more often than not, with no disassembly involved. All JS traffic (`fetch`, axios, GraphQL) converges on OkHttp, so a single hook on `RealCall` sees everything, sync and async alike.

```js
import Java from 'frida-java-bridge';

var OC = {};   // id -> request summary, filled before the callback fires

Java.perform(function () {
  var Buffer = Java.use("okio.Buffer");
  var RealCall = Java.use("okhttp3.internal.connection.RealCall");

  function describeRequest(request) {
    var out = {method: String(request.method()), url: String(request.url().toString()), headers: []};
    try {
      var headers = request.headers();
      for (var i = 0; i < headers.size(); i++) {
        out.headers.push(headers.name(i) + ": " + headers.value(i));
      }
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
    try {
      // peekBody copies, so the app's own read of the body still works.
      out.body = String(response.peekBody(2000).string());
    } catch (e) { out.body_error = String(e); }
    return out;
  }

  var seq = 0;

  // enqueue: wrap the app's Callback so the response is captured on the
  // dispatcher thread without the app noticing.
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
});
```

How to run it and what to expect:

- Use `frida_spawn_hook(package=..., script=..., timeout=15)` and drive the login inside the window, or `frida_attach` to an app already running and work from there.
- `peekBody(2000)` copies rather than consumes, so uploads and downloads continue to work. Bodies longer than 2 KB get truncated; say so in the report.
- Credentials, bearer tokens, and attestation headers arrive unchanged. Treat them as evidence and as replay input for `http_request`.
- Pinning is separate. The pinner recipes in the SSL unpinning section (§3) stack on top of this hook. A bypass that leaves a custom `TrustManager` in place still routes through OkHttp, so the capture survives.

### 7.3 Watch traffic across the JS ↔ native bridge

When the logic you care about lives on the JS side, log what JS hands to Java.

```js
import Java from 'frida-java-bridge';
Java.perform(function () {
  var Impl = Java.use("com.facebook.react.bridge.CatalystInstanceImpl");
  Impl.executeJS.overloads.forEach(function (overload) {
    overload.implementation = function (script) {
      var js = String(script);
      send({hook: "bridge.executeJS", bytes: js.length, head: js.slice(0, 300)});
      return overload.call(this, script);
    };
  });
  Impl.callFunction.overloads.forEach(function (overload) {
    overload.implementation = function (module, method, args) {
      send({hook: "bridge.callFunction", module: String(module),
            method: String(method), args: String(args).slice(0, 500)});
      return overload.call(this, module, method, args);
    };
  });
});
```

`executeJS` fires per chunk during startup, and on a non-Hermes runtime (dev builds, JSC) it can hand you the JS source. `callFunction` names the native module and method behind each JS capability, which gives you the mapping from "JS did something" to "Java/OkHttp made the request". Where `CatalystInstanceImpl` is absent from the build, try `com.facebook.react.bridge.JSIModuleHolder`, or the `RuntimeExecutor` returned by `ReactHost`/`ReactInstanceManager`; `frida_enumerate` finds the exact class.

### 7.4 The static route: `pull_apk` → `hermes_decompile`

The bundle sits inside the APK, normally at `assets/index.android.bundle` (also seen: `assets/index.bundle`, `res/raw/index.android.bundle`). Step one is getting the APK onto the host. An `android://` target is nothing but a package id, and `exec_command` has neither adb nor a file to hand you, so pull it off the device:

```text
pull_apk(package="com.example.app", device="emulator-5554")  # both optional
```

adb runs host side: `pm path` finds the APKs, `adb pull` copies them into `apk/<pkg>/`. The JSON result carries `files` (`name`, `path`, `abs_path`, `size_bytes`, `sha256` per file), `primary` naming the base APK, a `note` when split APKs are in play, and `failed` per file, while anything that did pull stays listed. Error text is diagnostic: adb absent from PATH, package not installed (`pm path` empty), or one split that would not copy. Splits get enumerated, never merged. The base APK is the one with the bundle.

Decompile that base APK next:

```text
hermes_decompile(path=<primary from pull_apk>, out_dir="hermes", mode="both")
```

- `path`: an APK/zip, in which case the bundle is extracted for you, or an already-extracted bundle. On a dynamic run pass `primary` from `pull_apk`; on a static run the run target's APK path is already somewhere in the workspace.
- `out_dir`: a workspace directory, `hermes` by default. Everything the tool writes stays inside the workspace, so `read_file` reaches all of it.
- `mode`: `both` (default), `disasm`, or `decompile`.

The result reports `kind` (`hermes-bytecode` | `plain-js`), `bytecode_version` (from `hbc-file-parser`), `bundle_path`, `apk_entry`, `hasm_path`, `decompiled_path`, and `sizes`. If `kind` is `"plain-js"`, the tool has nothing left to do: open the bundle with `read_file` and read ordinary JavaScript.

Work the outputs in this order:

```text
read_file("hermes/index.android.bundle.hasm")   # instruction listing
read_file("hermes/index.android.bundle.js")     # pseudo-code (readable JS-ish)
```

Then grep the auth surface from `exec_command`:

```sh
grep -nE "login|signin|auth|token|password|client_secret|api_key|https?://" \
  hermes/index.android.bundle.js | head -50
```

Trust `.hasm` above `.js`. `hbc-disassembler` writes one section per function with a `Function #N "name"` header followed by opcodes, and the string table at the top of that listing holds every literal endpoint, header name, and key name the JS uses. `hbc-decompiler` writes **pseudo-code**: locals appear as `r0`, `r1`, … and it is *not* JavaScript you could run or lint. It still reads like JS, and it walks you through an auth flow faster than anything else. Use them together: find the literal in `.hasm`, then read its enclosing function in `.js`.

Per-version opcode semantics: <https://p1sec.github.io/hermes-dec/opcodes_table.html>.

### 7.5 Where this stops working

- Bytecode versions: `hermes-dec` covers 51–99, which is the modern RN range. Compare `bytecode_version` from the result against that. Outside it, or on an opcode the installed version has never seen, the disassembler quits and the tool returns its stderr unchanged, naming the command that failed. That is a version ceiling, not misuse, and repeating the call changes nothing; `mode="decompile"` sometimes slips through anyway, and runtime capture (7.2, 7.3) always works.
- `hermes_decompile` shells out to `hermes-dec` and installs it on demand with `pip install hermes-dec`. No network for pip means an install error naming the requirement: note the gap, then fall back to runtime hooks.
- Strings survive compilation. Identifier names mostly do not, because minification and mangling remove them. Plan to rebuild the flow from literals plus network traffic instead of from function names.
- Values computed at runtime only (device attestation, rotating signatures, keys derived after login) never appear in bytecode. The OkHttp capture in 7.2 and the bridge log in 7.3 are where you get those.
- The real logic may live in native code: `libhermes.so` internals, an attestation `.so`, JNI. If Java enumeration, the bridge log, and the bundle all come up empty, apply the native recipe from §3.

## 8. Flutter apps (Dart AOT)

Look for `libapp.so` (the Dart AOT snapshot) beside `libflutter.so` (the engine), either in the APK or in the extracted lib directory. Beyond the embedding activity there is no meaningful Java layer: class enumeration returns framework noise, and OkHttp-style hooks see nothing at all, because Dart runs its own network stack.

Set expectations before the run. Dart AOT static decompilation is NOT viable in this pipeline. The emulator pulls x86_64 splits while blutter is arm64-only, and it lags bleeding-edge Dart releases regardless. Do not attempt it. Test Flutter at the boundaries instead, the platform channel and the TLS layer, because that is where security-relevant traffic actually crosses.

Boundary one is the platform channel. Dart reaches Android only through MethodChannel handlers in the Java embedding activity, and jadx finds them: look for `MethodChannel("flutter_app")` or `setMethodCallHandler` in the launch activity or the bridge classes from the manifest. Two moves:

- Call bridge methods directly. Handlers named like `getApiConfig` often return static maps carrying PROD credentials, key fragments, or endpoint hosts. A spawn or attach script that invokes the handler via Java.use needs no Dart knowledge; the app hands over its own secrets.
- Hook the channel in both directions. Attach `onMethodCall` on the handler to log every Dart→Java call and the `result.success` replies. Config, feature flags, and device attestation answers all cross here in plaintext.

One static technique works whatever the ABI: `strings` on `libapp.so`. API hosts, paths, SDK keys, and package names survive AOT stripping. (The PixPay run gave up package `pinbank_flutter`, the Dart version, and the few real URLs exactly this way.) Fingerprint the engine from `libflutter.so` for CVE triage: Dart/Flutter version string and stripped status. Recent SDKs map to live CVEs, which are worth checking against the bundled plugin set, so look in the strings for Dio, Shorebird OTA, webview_flutter, and FlutterSecureStorage.

Boundary two is TLS interception, and pinning lives in the engine. Find the BoringSSL certificate-verification routine inside `libflutter.so` (radare2 in the sandbox locates the symbol or the pattern for that engine build) and hook it to return success. With the Caido path already wired, captured traffic then flows. Offsets move between releases with version drift, so re-resolve per target rather than reusing numbers. On modern emulators Flutter renders through Impeller: screenshots may come back black and a11y node trees are empty by design. Do not spend turns on UI automation. Drive the app by intent (`am start`) and read results through the channel hooks.

If both boundaries fail, reFlutter is the fallback for traffic: repackage the APK with an instrumented engine. It costs a resign and a reinstall of the target.
