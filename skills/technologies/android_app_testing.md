---
name: android_app_testing
description: Assessing Android apps on a device or emulator — adb connection, APK extraction, static study (jadx/apktool), repackage and resign, Frida instrumentation for SSL-pinning bypass, and pushing app traffic through the proxy for request review
triggers: "android, apk, androidmanifest, adb shell"
---

# Testing Android Apps

You are assessing an Android app that lives on an attached device or emulator: static review first, then runtime. The sandbox provides `adb`, `frida`/`frida-ps`, `objection`, `jadx`, `apktool`, `apksigner`, `zipalign`, and `aapt`.

Where a purpose-built tool exists (`list_android_devices`, `adb`, `pull_apk`, `frida_ps`, `frida`), use it. Those resolve the device the same way every time, which `exec_command` does not guarantee. Reach for `exec_command` only for the gaps they leave.

Every finding you file ties back to OWASP MASVS/MASTG, and it scores only the impact you demonstrated. The severity rubric governs the number.

## 0. Confirm the connection before anything else

A run that starts with a silent device wastes everything after it. Two checks, in order:

- `list_android_devices`. You want a `device` line. `offline` and `unauthorized` are not devices.
- `frida_ps`, passing `installed=true` to get the app list. A response here proves Frida actually reaches the device.

If the device list is empty, the host wiring is missing. Do not guess a serial and do not invent results. Record an `open_proof_gap` and state precisely what failed. Setup for both halves lives in `ANDROID.md`: a shared adb server on the host, and `frida-server` running on the device for dynamic work.

Three environment variables carry the connection details:

- `ADB_SERVER_SOCKET`: the shared adb server on the host. This is the default path.
- `ANDROID_SERIAL`: the target serial, needed when several devices are attached.
- `PARRIER_FRIDA_HOST`: switches Frida to network mode, e.g. `host.docker.internal:27042`. Leave it unset and you get USB mode (`-U`).

## Seeing and driving the UI

Arrive at the screen you need (a login, a deep-linked activity, a payment flow) the way a user would: look, act, then verify what changed. Three tools cover it.

**`android_screenshot`** returns the current screen as an image you can look at. It is one call, and you repeat it after each action. Every call also writes the PNG to `/workspace/.parrier-artifacts/screenshots/` as evidence. A text-only model cannot be shown that image, and for such a run `ui_dump` is the navigation surface; the screenshot is still written for the record.

**`ui_dump`** returns the visible widgets as a compact list. Each entry carries `text`/`id`/`desc` and a `center` [x, y]. The tap coordinates you use come from here and nowhere else.

**`adb`** performs the gestures. Separate per-gesture tools would add nothing:

```bash
adb ["shell","input","tap","540","1200"]        # tap the center from ui_dump
adb ["shell","input","swipe","540","1600","540","400","300"]  # scroll up
adb ["shell","input","text","hunter2"]          # type into the focused field
adb ["shell","input","keyevent","66"]           # keyevents: 66=ENTER, 4=BACK, 3=HOME, 187=RECENTS
adb ["shell","am","start","-n","com.example.app/.LoginActivity"]  # jump to a screen
```

The cycle is fixed: screenshot, dump to read coordinates, input, screenshot again. Re-dump after every action, because coordinates move when the layout changes underneath you.

## 1. Acquiring the app

Which target you have decides where you start.

- APK file: it is already at `/workspace/android-apps/<name>.apk`. Install with `adb ["install","-r","/workspace/android-apps/<name>.apk"]`.
- Installed package (`android://<pkg>`), or you want whatever sits on the device: run `pull_apk("<package>")`. It resolves the split APKs and copies them to `/workspace/pulled-apks/<package>/`.
- Package discovery: `adb ["shell","pm","list","packages","-3"]` for third-party packages, `adb ["shell","pm","path","<package>"]` for one package's APK paths.

Splits (base.apk plus split_config.*.apk) decode and reinstall as a set, so use `adb install-multiple`. A `.xapk` or `.apkm` is a zip of APKs; unpack it before doing anything else.

## 2. Static review

Run **`mobsf_static_scan` first**, against the in-sandbox APK path from section 1 (`apk_path`). It gives a MASVS/CWE-tagged baseline quickly: manifest, permissions, certificates, secrets, trackers, and the network security config. Read that output as **triage**. Confirm each interesting hit with jadx/apktool and with dynamic testing, and score only what you can demonstrate. MobSF has to be running for this (see `ANDROID.md`); when it is not, the tool says so clearly and you continue by hand.

### Decoding and decompiling

The sandbox `jadx`, `apktool` and `mobsf_static_scan` are the static surface. Fully-automated static reverse passes no longer belong to a scan; those live in the standalone harness (the Oracle pass below).

```bash
# Decode resources + manifest (smali):
apktool d -f -o /workspace/out/app /workspace/android-apps/app.apk
# Decompile to Java for reading:
jadx -d /workspace/out/app-java /workspace/android-apps/app.apk
# Manifest + component/permission summary without a full decode:
aapt dump badging /workspace/android-apps/app.apk
aapt dump xmltree /workspace/android-apps/app.apk AndroidManifest.xml
```

### Two static approaches: choose by the question

The question you are asking picks the method.

*"Where does anything do X?"* across the whole app: decompile once with `jadx -d`, then `rg -n 'Cipher.getInstance|loadUrl|addJavascriptInterface' /workspace/out/app-java`. Broad, grep-friendly, cheap on a small or medium app. Reading the whole output on a large app wastes effort.

*"Which entry point leads to this method?"*: trace callers backwards through the decompiled tree with `rg`, one hop at a time, instead of reading the whole output into context. Make this the default on large apps and for every source→sink trace.

### Source→sink trace

Pick a sink and find it with `rg` over the decompiled tree (`loadUrl`, `exec`, `createFromPdu`, a ContentProvider `query`, a `Cipher`/`SecretKeySpec` call). Then walk its callers backwards (`rg` for the method name), one hop at a time, until you stand on an **exported** entry point from the manifest: an exported activity/service/receiver/provider, a deep-link handler, an `onReceive`. Write each hop as `entry point -> intermediate -> sink` with `Class#method`, and note what that hop demands (a permission, a signature check, an extra that got validated). A sink an exported component can reach with no guard behind it is a finding. A sink reachable only from inside the app ranks lower. Say which one you have.

### Review checklist

Call `record_coverage` for each surface, clean results included.

- **Manifest**: `android:debuggable`, `android:allowBackup`, `usesCleartextTraffic`, `minSdkVersion`/`targetSdkVersion`, custom permissions.
- **Network security config** (`res/xml/network_security_config.xml`): is cleartext allowed, what are the trust anchors, are user CAs trusted (this decides the proxying work below), is pinning declared.
- **Secrets**: `gitleaks detect --no-git -s /workspace/out/app-java`, `trufflehog filesystem /workspace/out/app`, then grep for cloud creds, API keys, signing/debug flags, and hardcoded endpoints.
- **Exported components**: providers, receivers, services, activities marked `exported="true"` or carrying an intent-filter, with no permission attached. Other apps can reach all of it. Exercise them with `adb ["shell","am","start"/"startservice"/"broadcast", ...]`, and `content query`/`call` for providers (IDOR, path traversal, SQLi in a ContentProvider).
  - **Triage the set, do not deep-test it.** Large apps export 100+. Enumerate every one, then deep-test only the higher-risk entries: exported with no permission or only a `normal`-level one, especially with an intent-filter or ones that take external input/data. Stop deep component testing around 10 unless a concrete finding justifies more, and record the remainder as one grouped coverage entry marked `needs_follow_up`, never `no_issue_found`. Keep budget in reserve for reports and `finish_scan` (`agent_finish` in a subagent). A finished report beats extra breadth.
- **Deep links / `intent://`**: exported activities that parse a URL. Try open redirect, WebView takeover, unvalidated intents.
- **Crypto and storage**: keys and IVs baked into the binary, ECB, a weak PRNG, writes to `SharedPreferences`/SQLite/external storage that anything can read.
- **WebView**: `setJavaScriptEnabled`, `addJavascriptInterface`, `setAllowFileAccess`, and `loadUrl` fed input an attacker can shape.

## 3. Sending app traffic through the proxy (request review)

The app runs on the device, outside the sandbox network, so the traffic has to be brought to the host Caido, and Caido's CA has to be trusted for HTTPS. Two pieces of setup.

An `android_app_dynamic` run already did the first piece: right after the frida pre-flight, on any run whose sandbox resolved to the android image, the engine calls `setup_android_proxy`. If your run is not that one, Caido exists only inside the ephemeral exec containers. With `PARRIER_CAIDO_URL` unset, the pre-flight starts a persistent sidecar for the run:
`docker run -d --name parrier-caido-<run> -p 127.0.0.1:48081:48080 <android image>`. It is removed when the run ends, and both the wiring and the `proxy_*` tools point at it (`android run: caido sidecar ... at http://127.0.0.1:48081`). `PARRIER_CAIDO_SIDECAR_PORT` moves the host port. Point `PARRIER_CAIDO_URL` at a Caido you run yourself and no container starts at all. Trust the transcript line over your memory of the config:
`android proxy pre-flight: reverse tcp:<port> · ca <hash>.0 installed · verify ok`, or `android proxy pre-flight failed: ... — setup_android_proxy available`. It fails open, so the run continues either way. When it fails, call the tool yourself before you attempt to read traffic.

The tool is **`setup_android_proxy`**, and one call does the whole job. It sets up `adb reverse` from device loopback to the Caido port the host published (taken from `PARRIER_CAIDO_URL` or from the run's sidecar port), points the device's global HTTP proxy there, installs Caido's CA (fetched from `<caido-url>/ca.crt`) as a **system** cert on a rooted device/emulator, then proves HTTPS end to end through the proxy. Only `adb reverse` works here. Caido listens on the host's `127.0.0.1`, which the emulator's `10.0.2.2` route will NOT reach. Stay away from `10.0.2.2`.

The result reports per-step truth instead of a summary verdict: `success`, `device`, `caido_port`, `listen_port`, `proxy_set`, `ca_installed`, `ca_hash_name` (`<subject_hash_old>.0`), `verify: {status: ok|failed|skipped, reason, http_code}`, and `steps: [{step, ok, detail}]` in the order `reverse`, `global_proxy`, `ca_root`, `ca_fetch`, `ca_hash`, `ca_push`, `ca_install`, `verify`. Pass `teardown: true` and the reverse socket goes away and the global proxy is cleared; the installed certificate stays. A `verify` of `skipped` means the device has no curl, so the path could not be exercised. It does not mean verification failed.

With the pipe open:

1. If the app pins, run the Frida SSL-pinning bypass (`frida_spawn_hook`, section 5). Otherwise pinned connections die and the proxy looks blank. Blank traffic usually means pinning, not an app that sends nothing.
2. Read the captures with `proxy_list_requests` / `proxy_view_request`, replay with `proxy_repeat_request`, and study auth tokens, IDOR on API object ids, mass assignment, and thin session handling.

On a non-rooted device no system cert can be installed. Patch `network_security_config.xml` inside the APK to trust user certs (section 4) instead; the reverse socket and app proxy from `setup_android_proxy` stay valid.

## 4. Patching and re-signing an APK

Three uses: trust the proxy CA, flip `debuggable`, or embed a Frida gadget so a non-rooted device can be instrumented.

```bash
apktool d -f -o /workspace/out/app /workspace/android-apps/app.apk
# ... edit: add a network_security_config trusting user certs and reference it
#     from <application android:networkSecurityConfig=...>, set debuggable, or
#     drop a libfrida-gadget.so + load it from a smali <clinit>.
apktool b -o /workspace/out/patched.apk /workspace/out/app
zipalign -f 4 /workspace/out/patched.apk /workspace/out/aligned.apk
# One-off debug key (never a real signing key):
keytool -genkey -v -keystore /workspace/out/debug.keystore -storepass android \
  -keypass android -alias a -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=parrier"
apksigner sign --ks /workspace/out/debug.keystore --ks-pass pass:android \
  --out /workspace/out/signed.apk /workspace/out/aligned.apk
adb ["install","-r","/workspace/out/signed.apk"]   # uninstall the original first if signatures clash
```

Where `frida-server` is unreachable, `objection patchapk -s /workspace/android-apps/app.apk` performs the same gadget injection for you.

## 5. Frida-driven dynamic work

Dynamic instrumentation assumes the rooted emulator with `frida-server` running on it.

```bash
# The Android image pre-stages a matching frida-server for the emulator ABI at
# /home/pentester/tools/frida-server-x86_64. If it is missing, or the ABI/version
# differs, download frida-server-$(frida --version)-android-<abi>.xz from GitHub
# (check the device ABI with: adb shell getprop ro.product.cpu.abi).
adb ["push","/home/pentester/tools/frida-server-x86_64","/data/local/tmp/frida-server"]
adb ["shell","su","-c","chmod 755 /data/local/tmp/frida-server && /data/local/tmp/frida-server &"]
```

Instrumentation then goes through the `frida` tool. It defaults to `spawn`, hooking from process start, which early hooks such as a pinning bypass require. Script output (`console.log`, `send()`) comes back to you in the tool result.

```javascript
// SSL pinning + trust-manager bypass (pass as the `script`, spawn the package)
import Java from 'frida-java-bridge';   // required on frida 17: Java is not a global
Java.perform(function () {
  try {
    var X509TM = Java.use('javax.net.ssl.X509TrustManager');
    var SSLContext = Java.use('javax.net.ssl.SSLContext');
    var TM = Java.registerClass({
      name: 'com.parrier.TM',
      implements: [X509TM],
      methods: {
        checkClientTrusted: function () {},
        checkServerTrusted: function () {},
        getAcceptedIssuers: function () { return []; }
      }
    });
    var init = SSLContext.init.overload(
      '[Ljavax.net.ssl.KeyManager;', '[Ljavax.net.ssl.TrustManager;',
      'java.security.SecureRandom');
    init.implementation = function (km, tm, sr) {
      init.call(this, km, [TM.$new()], sr);
      send('SSLContext.init patched');
    };
    send('pinning bypass installed');
  } catch (e) { send('bypass error: ' + e); }
});
```

Working notes:

- Prove the app answers before anything else: `frida("com.example.app", script="send(\"alive\");")`.
- Hand-rolling a bypass is usually wasted effort. Take a maintained multi-pinning script (find the newest with `web_search`); OkHttp, Conscrypt, Cronet, and Flutter each pin by a different mechanism. Once it loads, go back to `list_requests`.
- Fast wins sit in `objection -g <pkg> explore`: `android sslpinning disable`, `android root disable`, keystore/clipboard monitors, `memory search`.
- Hooks that prove impact: local storage APIs, crypto calls, IPC handlers, WebView URLs, auth/JWT logic.

## 6. Scope boundaries

The authorized target is the app **package**. Backend URLs are in scope only when they were listed as targets separately; an app calling a backend does not authorize testing that backend. Device-side issues (exported components, insecure storage, pinning, secrets inside the APK) are always in scope, because they belong to the app itself.

## The Oracle pass (reverse-only runs)

An **Oracle pass** is APK reverse-engineering with no live testing. Its deliverable is intel, not vulnerabilities. Work through the APK statically with the in-scan tools (the sandbox `jadx`/`apktool`, manifest reading), then put EVERYTHING usable into `write_oracle`:

- **secrets**: API keys, tokens, passwords, crypto keys, OAuth client secrets, Firebase config, webhook URLs baked into the app, each with the class/resource it came from;
- **endpoints**: every backend URL the app can reach (REST, GraphQL, WebSocket, Firebase, push), plus whatever auth hints the code reveals;
- **components**: content providers, exported activities/services/receivers, deeplinks/schemes, and URLs from the manifest;
- **technologies**: libraries and SDKs (manifest, dependencies, native libs), and anything else that shapes the backend attack surface, under `notes`.

Call `write_oracle` again whenever the picture improves; the last call wins. Finish with `finish_scan` and hand over an executive summary of the app's attack surface. Attacking the endpoints is NOT part of this pass; the user starts a separate pentest from the Oracle afterwards.

## Filing results

Confirmed issues go to `create_vulnerability_report`. Where the proxy validated a finding, put its `list_requests` ids into `http_exchange_ids`.

Always attach the artifact behind the claim: the decompiled location, the Frida output showing the bypass, or the request/response pair. If you patched the APK to test, say plainly that the repackaged build was your instrumentation and not the shipped app.

`/workspace` disappears when the scan ends. A filtered set of files (Frida `*.js`, PoC `*.py`, screenshots, disassembly, logs) is harvested into the run dir first. If a final PoC must survive, put it under `/workspace/.parrier-artifacts/`, where everything is always kept with the run.
