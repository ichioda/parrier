---
name: android_app_testing
description: Assessing Android apps on a device or emulator — adb connection, APK extraction, static study (jadx/apktool), repackage and resign, Frida instrumentation for SSL-pinning bypass, and pushing app traffic through the proxy for request review
triggers: "android, apk, androidmanifest, adb shell"
---

# Testing Android Apps

You are assessing an Android app on an attached device, emulator, or APK file: static review first, then runtime. Use Parrier's dedicated Android tools first — they resolve the device and workspace consistently:

- `ensure_frida`, `frida_list_apps`, `frida_list_procs`, `frida_enumerate`, `frida_script`, `frida_spawn_hook`, `frida_attach`
- `pull_apk`, `apk_inspect`, `apk_decompile`, `hermes_decompile`, `setup_android_proxy`
- `proxy_status`, `proxy_list_requests`, `proxy_view_request`, `proxy_repeat_request`, `proxy_list_sitemap`

Use `exec_command` for follow-up grep/string searches and `aapt`, `apksigner`, `zipalign`, `radare2`, `objection`, or `adb` commands not covered above. Never run `adb kill-server`, `adb start-server`, or `adb -a` — the adb server belongs to the host.

Every finding ties back to **OWASP MASVS v2 / MASTG v2** (`MASVS-STORAGE`, `MASVS-CRYPTO`, `MASVS-AUTH`, `MASVS-NETWORK`, `MASVS-PLATFORM`, `MASVS-CODE`, `MASVS-RESILIENCE`) and scores only demonstrated impact.

## 0. Confirm the connection before anything else

A run that starts with a silent device wastes everything after it. Check in order:

1. `ensure_frida` — verifies root/device reachability and starts the pinned `frida-server` (idempotent).
2. `frida_list_apps` — confirms Frida talks to the device and resolves the exact package ID.

If no device responds, do not guess a serial or invent results. Record `record_coverage(outcome="needs_follow_up")` explaining what failed. Connection wiring uses `ADB_SERVER_SOCKET` (default `tcp:host.docker.internal:5037`) and optional `PARRIER_ANDROID_DEVICE` when multiple devices are attached.

## Seeing and driving the UI

When you need to reach a screen (login, deep link, payment flow) on the lab image with `adb` available in `exec_command`:

```bash
adb shell uiautomator dump /sdcard/ui.xml && adb shell cat /sdcard/ui.xml
adb shell input tap 540 1200
adb shell input swipe 540 1600 540 400 300
adb shell input text "example"
adb shell input keyevent 66                 # 66=ENTER, 4=BACK, 3=HOME
adb shell am start -n com.example.app/.LoginActivity
```

Re-dump the UI hierarchy after each action because coordinates shift when layouts change. If `adb` is not exposed in the stock image, drive flows via `frida_spawn_hook`/`frida_attach` (see `android_dynamic_frida`).

## 1. Acquiring the app

- **APK target**: mounted read-only at `/targets/<name>.apk`. Copy to `/workspace/` before modifying, or install with `adb install -r /targets/<name>.apk`.
- **Installed package (`android://<pkg>`)**: run `pull_apk(package="<pkg>")`. It pulls the base and split APKs into `apk/<pkg>/` with sha256 hashes and marks the base APK `primary`.
- **Split APKs / bundles**: reinstall splits together with `adb install-multiple`. Unpack `.xapk` or `.apkm` archives before decoding.
- **React Native / Hermes**: run `hermes_decompile` on the APK or `index.android.bundle` before manual static work.

## 2. Static review

### Decoding and decompiling

Start every static review with **`apk_inspect(path=...)`** — it runs in pure Go on both the stock and lab images with zero Java dependency, accepts `/workspace/...` or `/targets/...` APK paths, and returns structured JSON for `AndroidManifest.xml` (package, SDK versions, `debuggable`, `allow_backup`, `uses_cleartext_traffic`, `network_security_config`, permissions, exported components + deep-link intent filters), framework detection (`flutter`, `react-native-hermes`, `react-native-jsc`, `xamarin`, `cordova`, `native`), native `.so` ABIs, v1 and v2/v3 signing, and notable config/bundle/certificate files (`include_files=true` lists up to 200 ZIP entries).

For full Java and smali decompilation on the lab image (`./parrier.sh build-lab`), call **`apk_decompile(path=..., tool="jadx"|"apktool"|"both")`** (writes to `/workspace/decompiled/java` and/or `/workspace/decompiled/smali` by default, with `JAVA_OPTS="-Xmx2g"` and a bounded `output_tail`). Use `exec_command` with `aapt` only when you need extra resource metadata:

```bash
aapt dump badging /targets/app.apk
aapt dump xmltree /targets/app.apk AndroidManifest.xml
```

If `apk_decompile` reports `jadx`/`apktool` unavailable on a stock image, do not `apt`/`pip` install inside `exec_command`; rely on `apk_inspect`, `pull_apk`, `hermes_decompile`, `unzip`/`strings`, and dynamic `frida_*` analysis, and note the static-tool gap in coverage.

### Two static approaches: choose by the question

The question you are asking picks the method.

*"Where does anything do X?"* across the whole app: decompile once with `jadx -d`, then `rg -n 'Cipher.getInstance|loadUrl|addJavascriptInterface' /workspace/out/app-java`. Broad, grep-friendly, cheap on a small or medium app. Reading the whole output on a large app wastes effort.

*"Which entry point leads to this method?"*: trace callers backwards through the decompiled tree with `rg`, one hop at a time, instead of reading the whole output into context. Make this the default on large apps and for every source→sink trace.

### Source→sink trace

Pick a sink and find it with `rg` over the decompiled tree (`loadUrl`, `exec`, `createFromPdu`, a ContentProvider `query`, a `Cipher`/`SecretKeySpec` call). Then walk its callers backwards (`rg` for the method name), one hop at a time, until you stand on an **exported** entry point from the manifest: an exported activity/service/receiver/provider, a deep-link handler, an `onReceive`. Write each hop as `entry point -> intermediate -> sink` with `Class#method`, and note what that hop demands (a permission, a signature check, an extra that got validated). A sink an exported component can reach with no guard behind it is a finding. A sink reachable only from inside the app ranks lower. Say which one you have.

### Review checklist

Call `record_coverage` for each surface, clean results included.

- **Manifest**: `android:debuggable`, `android:allowBackup` (verify statically from `AndroidManifest.xml` / `dumpsys package` — **never run `adb backup`**, which spawns a sticky `com.android.backupconfirm` modal dialog that blocks `am start` and UI automation), `usesCleartextTraffic`, `minSdkVersion`/`targetSdkVersion`, custom permissions.
- **Network security config** (`res/xml/network_security_config.xml`): is cleartext allowed, what are the trust anchors, are user CAs trusted (this decides the proxying work below), is pinning declared.
- **Secrets**: `gitleaks detect --no-git -s /workspace/out/app-java`, `trufflehog filesystem /workspace/out/app`, then grep for cloud creds, API keys, signing/debug flags, and hardcoded endpoints.
- **Exported components (`MASVS-PLATFORM`)**: providers, receivers, services, activities marked `exported="true"` or carrying an intent-filter with no signature-level permission. Exercise them with `adb shell am start`/`startservice`/`broadcast` and `adb shell content query`/`call` for ContentProviders (SQLi in projection/selection, path traversal in `openFile`, IDOR).
  - **Triage the set, do not deep-test it.** Large apps export 100+. Enumerate every one, then deep-test only the higher-risk entries: exported with no permission or only a `normal`-level one, especially with an intent-filter or external input. Stop deep component testing around 10 unless a concrete finding justifies more, and record the remainder as one grouped coverage entry marked `needs_follow_up`, never `no_issue_found`.
- **FileProvider & URI permissions (`MASVS-PLATFORM`)**: inspect `res/xml/*paths*.xml` for overly broad `<root-path>`, `<files-path path=".">`, or `<external-path>` combined with `grantUriPermissions="true"`. Check whether an exported activity/receiver reflects an attacker-supplied `Intent` with `FLAG_GRANT_READ_URI_PERMISSION` / `FLAG_GRANT_WRITE_URI_PERMISSION` (intent redirection → arbitrary internal file read/overwrite).
- **PendingIntent mutability (`MASVS-PLATFORM`)**: grep for `PendingIntent.FLAG_MUTABLE` paired with implicit or empty base `Intent`s passed to third-party components or notifications. A receiver holding a mutable `PendingIntent` can fill in component/extras and execute with the sender's permissions.
- **Deep links & App Links (`MASVS-PLATFORM`)**: verify `android:autoVerify="true"` and `/.well-known/assetlinks.json` for `https://` App Links; test custom schemes (`myapp://`) and `intent://` URIs for open redirect, OAuth token/code theft, and unvalidated routing into internal WebViews or activities.
- **WebView (`MASVS-PLATFORM`)**: check `setJavaScriptEnabled(true)`, `addJavascriptInterface` (verify origin checks and exposed methods), `WebMessageListener` origin allowlists, `setAllowFileAccess(true)`, `setAllowFileAccessFromFileURLs(true)`, `setAllowUniversalAccessFromFileURLs(true)`, and `onReceivedSslError` calling `handler.proceed()`.
- **Auth & Biometrics (`MASVS-AUTH`)**: check `BiometricPrompt` — event-only authentication (boolean `onAuthenticationSucceeded` callback with no `CryptoObject` bound to Android Keystore) can be bypassed at runtime via Frida, whereas Keystore-backed `CryptoObject` enforces hardware-gated key release.
- **Crypto & storage (`MASVS-CRYPTO`, `MASVS-STORAGE`)**: hardcoded keys/IVs, ECB mode, weak PRNG, unencrypted `SharedPreferences`/SQLite/external storage, and Android Keystore misuse (`setUserAuthenticationRequired` omitted, `PURPOSE_ENCRYPT` without integrity).
- **Android 14–15 APEX Conscrypt CA store (`MASVS-NETWORK`)**: on Android 14+, system trust anchors live inside the Conscrypt APEX (`/apex/com.android.conscrypt/cacerts`), not only `/system/etc/security/cacerts`. `setup_android_proxy` handles rooted CA installation; if TLS still fails, inspect `network_security_config.xml` and escalate to `frida_script(mode="unpin")` / `native_unpin` / `flutter_unpin`.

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

Use Parrier's dedicated Frida tools (`ensure_frida`, `frida_enumerate`, `frida_script`, `frida_spawn_hook`, `frida_attach`) rather than shelling out to `frida` manually — they compile against `frida-java-bridge` / `frida-objc-bridge` (required on Frida 17) and return structured JSON with `error_class` diagnostics. Full recipes live in `android_dynamic_frida`.

- **Start with canned modes (all 11)**: `frida_script(mode="unpin")` for Java/OkHttp/Conscrypt pinning, `mode="native_unpin"` for BoringSSL/Cronet, `mode="flutter_unpin"` for Flutter's `libflutter.so`, `mode="bypass"` for root/`System.exit` checks, `mode="http_capture"` for OkHttp traffic, `mode="trace"` for `class!method` tracing, plus five MASVS audit modes: `crypto` (`Cipher`/`SecretKeySpec`/`IvParameterSpec`/`Mac`/`MessageDigest`), `storage` (`SharedPreferences`/`SQLiteDatabase`/SQLCipher/`KeyGenParameterSpec`/`ClipboardManager`), `biometric` (`BiometricPrompt` `CryptoObject` check + event-only bypass proof), `webview` (`WebView` `loadUrl`/`addJavascriptInterface`/`evaluateJavascript`/`WebSettings`/`shouldOverrideUrlLoading`), and `ipc` (Activity `startActivity`/broadcast/service/`Intent.parseUri`/`ContentResolver`).
- **Compose modes in one session**: pass comma-separated modes — e.g. `frida_script(mode="bypass,unpin")` or `mode="bypass,unpin,http_capture"` — to compile multiple canned scripts into a single session so root bypass and unpinning/capture stack inside one spawn window.
- **Confirm traffic**: after unpinning, inspect captured requests via `proxy_list_requests` / `proxy_view_request` and replay mutations with `proxy_repeat_request`.
- **High-value dynamic checks**: when an app wraps standard Android APIs, follow up the canned `storage`, `crypto`, `biometric`, `ipc`, and `webview` modes with targeted `frida_spawn_hook`/`frida_attach` scripts for custom Keystore aliases, deep-link parsers, or JS bridge handlers.

## 6. Scope boundaries

The authorized target is the app **package**. Backend URLs are in scope only when listed as targets separately; an app calling a backend does not authorize testing that backend. Device-side issues (exported components, insecure storage, pinning, secrets inside the APK, WebView/Intent/FileProvider flaws) are always in scope.

## Filing results

- Confirmed issues with proof go to `record_finding` (or `record_lead` first, then `confirm_finding` + `record_impact` for medium+ findings). Cite Caido request IDs from `proxy_list_requests` / `proxy_view_request` in evidence.
- Always attach the artifact behind the claim: the decompiled class/method, the Frida output showing the bypass, or the request/response pair. If you repackaged the APK to instrument it, state plainly that the patched build was your instrumentation and not the shipped app.
- Record tested and untested surfaces with `record_coverage` (including `needs_follow_up` when root, lab tools, or credentials are absent).
