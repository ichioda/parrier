package tools

import (
	"encoding/json"
	"strings"
	"testing"

	"parrier/internal/frida"
)

func TestNewFridaToolsDisabledAndEnabled(t *testing.T) {
	off, err := newFridaTools(FridaConfig{})
	if err != nil || len(off) != 0 {
		t.Fatalf("disabled tools=%v err=%v", off, err)
	}
	on, err := newFridaTools(FridaConfig{Enabled: true, Package: "owasp.mstg.uncrackable1"})
	if err != nil || len(on) != 10 {
		t.Fatalf("enabled tools=%d err=%v", len(on), err)
	}
}

func TestFridaEnumerateModulesKind(t *testing.T) {
	script, kind, err := fridaEnumerateScript("modules", "libfoo")
	if err != nil || kind != "modules" || !strings.Contains(script, "enumerateModules") || !strings.Contains(script, "getModuleByName") {
		t.Fatalf("modules kind=%q err=%v script=%q", kind, err, script)
	}
	// Empty pattern still compiles to a module listing.
	if s, _, err := fridaEnumerateScript("modules", ""); err != nil || !strings.Contains(s, "enumerateModules") {
		t.Fatalf("modules empty pattern: err=%v", err)
	}
}

func TestFridaCannedScript(t *testing.T) {
	for _, m := range []string{"unpin", "bypass", "http_capture"} {
		s, err := fridaCannedScript(m, "")
		if err != nil || !strings.Contains(s, "import Java from 'frida-java-bridge'") {
			t.Fatalf("mode %s: err=%v", m, err)
		}
	}
	// Native modes are pure-native: no Java bridge, but must compile to a hook.
	if s, err := fridaCannedScript("native_unpin", ""); err != nil || !strings.Contains(s, "libssl.so") || !strings.Contains(s, "set_custom_verify") {
		t.Fatalf("native_unpin: err=%v", err)
	}
	// flutter_unpin: empty pattern leaves the signature disabled; a pattern is injected as a JS string literal.
	if s, err := fridaCannedScript("flutter_unpin", ""); err != nil || !strings.Contains(s, "libflutter.so") || !strings.Contains(s, `FLUTTER_VERIFY_PATTERN = ""`) {
		t.Fatalf("flutter_unpin empty: err=%v", err)
	}
	if s, err := fridaCannedScript("flutter_unpin", "FF 20 03 D5"); err != nil || !strings.Contains(s, `FLUTTER_VERIFY_PATTERN = "FF 20 03 D5"`) {
		t.Fatalf("flutter_unpin pattern: err=%v script=%q", err, s)
	}
	if s, err := fridaCannedScript("trace", "*Main!verify*"); err != nil || !strings.Contains(s, "enumerateMethods") || !strings.Contains(s, "near_miss") {
		t.Fatalf("trace: err=%v script=%q", err, s)
	}
	if _, err := fridaCannedScript("trace", ""); err == nil {
		t.Fatal("trace without a glob must be rejected")
	}
	if _, err := fridaCannedScript("bogus", ""); err == nil {
		t.Fatal("unknown mode must be rejected")
	}
}

func TestFridaEnumerateScripts(t *testing.T) {
	script, kind, err := fridaEnumerateScript("", "com.example")
	if err != nil || kind != "classes" || !strings.Contains(script, "enumerateLoadedClassesSync") {
		t.Fatalf("classes kind=%q script=%q err=%v", kind, script, err)
	}
	script, kind, err = fridaEnumerateScript("methods", "*uncrackable*!verify*")
	if err != nil || kind != "methods" || !strings.Contains(script, "enumerateMethods") {
		t.Fatalf("methods kind=%q script=%q err=%v", kind, script, err)
	}
	if _, _, err := fridaEnumerateScript("methods", ""); err == nil {
		t.Fatal("methods without a glob must be rejected")
	}
	if _, _, err := fridaEnumerateScript("bogus", "x"); err == nil {
		t.Fatal("unknown kind must be rejected")
	}
}

func TestFridaCannedScriptHardening(t *testing.T) {
	unpin, err := fridaCannedScript("unpin", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"ovl.returnType",
		"java.util.List",
		"Arrays.asList",
		"PermissiveTrustManager_\" + Date.now()",
		"android.webkit.WebViewClient",
		"okhttp3.internal.tls.OkHostnameVerifier",
		"com.google.android.gms.org.conscrypt.TrustManagerImpl",
	} {
		if !strings.Contains(unpin, want) {
			t.Errorf("unpin missing %q", want)
		}
	}

	bypass, err := fridaCannedScript("bypass", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"SUSPECT_RE",
		"File.canExecute",
		"android.os.Debug",
		"android.os.SystemProperties",
		`hookLibc("openat", 1`,
		`hookLibc("faccessat", 1`,
		`hookLibc("fstatat", 1`,
		`"ptrace"`,
	} {
		if !strings.Contains(bypass, want) {
			t.Errorf("bypass missing %q", want)
		}
	}

	httpCap, err := fridaCannedScript("http_capture", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"okhttp3.RealCall"`,
		`OkHttpCapture_" + Date.now()`,
		"isOneShot",
	} {
		if !strings.Contains(httpCap, want) {
			t.Errorf("http_capture missing %q", want)
		}
	}

	nativeUnpin, err := fridaCannedScript("native_unpin", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"android_dlopen_ext",
		"SSL_set_verify",
		"SSL_get_verify_result",
	} {
		if !strings.Contains(nativeUnpin, want) {
			t.Errorf("native_unpin missing %q", want)
		}
	}

	flutterUnpin, err := fridaCannedScript("flutter_unpin", "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(flutterUnpin, "android_dlopen_ext") {
		t.Errorf("flutter_unpin missing deferred dlopen watcher")
	}

	mods, _, err := fridaEnumerateScript("modules", "libapp")
	if err != nil || !strings.Contains(mods, "setTimeout(scan") {
		t.Fatalf("modules enumerate missing spawn stabilization poll: err=%v", err)
	}

	trace, err := fridaCannedScript("trace", "*Main!verify*")
	if err != nil || !strings.Contains(trace, "throw err;") {
		t.Fatalf("trace missing error-preserving catch block: err=%v", err)
	}
}

func TestFridaSessionResultSurfacesScriptErrors(t *testing.T) {
	res := &frida.Result{OK: true, Messages: []json.RawMessage{
		json.RawMessage(`{"message":{"type":"send","payload":{"key":"abc"}}}`),
		json.RawMessage(`{"message":{"type":"error","description":"ReferenceError: nope","stack":"at <anonymous>"}}`),
	}}
	out := fridaSessionResult("spawn", "owasp.mstg.uncrackable1", res)
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("result is not JSON: %v\n%s", err, out)
	}
	if doc["success"] != true || doc["message_count"] != float64(2) {
		t.Fatalf("result=%s", out)
	}
	if !strings.Contains(out, "ReferenceError: nope") {
		t.Fatalf("script error not surfaced: %s", out)
	}
}

func TestFridaCannedScriptNewModes(t *testing.T) {
	cases := []struct {
		mode  string
		wants []string
	}{
		{
			mode: "crypto",
			wants: []string{
				"javax.crypto.Cipher",
				"Cipher.init",
				"Cipher.doFinal",
				"javax.crypto.spec.SecretKeySpec",
				"javax.crypto.spec.IvParameterSpec",
				"javax.crypto.Mac",
				"java.security.MessageDigest",
				"function hex(bytes)",
				"MAX_HEX_BYTES = 256",
				"MAX_EVENTS",
			},
		},
		{
			mode: "storage",
			wants: []string{
				"android.app.SharedPreferencesImpl",
				"getString",
				"getAll",
				"android.app.SharedPreferencesImpl$EditorImpl",
				"putString",
				"putInt",
				"putBoolean",
				"android.database.sqlite.SQLiteDatabase",
				"rawQuery",
				"execSQL",
				"net.sqlcipher.database.SQLiteDatabase",
				"openDatabase",
				"android.security.keystore.KeyGenParameterSpec$Builder",
				"setUserAuthenticationRequired",
				"android.content.ClipboardManager",
				"setPrimaryClip",
				"MAX_EVENTS",
			},
		},
		{
			mode: "biometric",
			wants: []string{
				"androidx.biometric.BiometricPrompt",
				"android.hardware.biometrics.BiometricPrompt",
				"hasCryptoObject",
				"onAuthenticationSucceeded",
				"bypass.biometric.event_only",
				"MAX_EVENTS",
			},
		},
		{
			mode: "webview",
			wants: []string{
				"android.webkit.WebView",
				"loadUrl",
				"loadDataWithBaseURL",
				"addJavascriptInterface",
				"evaluateJavascript",
				"android.webkit.WebSettings",
				"setJavaScriptEnabled",
				"setAllowFileAccess",
				"setAllowFileAccessFromFileURLs",
				"setAllowUniversalAccessFromFileURLs",
				"android.webkit.WebViewClient",
				"shouldOverrideUrlLoading",
				"MAX_EVENTS",
			},
		},
		{
			mode: "ipc",
			wants: []string{
				"android.app.Activity",
				"startActivity",
				"startActivityForResult",
				"android.content.ContextWrapper",
				"sendBroadcast",
				"startService",
				"android.content.Intent",
				"parseUri",
				"android.content.ContentResolver",
				"openInputStream",
				"FLAG_GRANT_READ_URI_PERMISSION",
				"FLAG_GRANT_WRITE_URI_PERMISSION",
				"getExtras",
				"MAX_EVENTS",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.mode, func(t *testing.T) {
			s, err := fridaCannedScript(tc.mode, "")
			if err != nil {
				t.Fatalf("fridaCannedScript(%q): %v", tc.mode, err)
			}
			if !strings.HasPrefix(s, fridaJavaImport) {
				t.Errorf("%s does not start with %q", tc.mode, fridaJavaImport)
			}
			if got := strings.Count(s, fridaJavaImport); got != 1 {
				t.Errorf("%s java import count = %d, want 1", tc.mode, got)
			}
			for _, want := range tc.wants {
				if !strings.Contains(s, want) {
					t.Errorf("%s missing %q", tc.mode, want)
				}
			}
		})
	}
}

func TestFridaCannedScriptComposition(t *testing.T) {
	t.Run("bypass,unpin", func(t *testing.T) {
		s, err := fridaCannedScript("bypass,unpin", "")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(s, fridaJavaImport) {
			t.Fatalf("expected hoisted Java import at top")
		}
		if got := strings.Count(s, "import Java"); got != 1 {
			t.Fatalf("expected 1 import Java, got %d", got)
		}
		if got := strings.Count(s, "\n})();"); got != 2 {
			t.Fatalf("expected 2 IIFE blocks, got %d", got)
		}
		for _, want := range []string{"SUSPECT_RE", "okhttp3.CertificatePinner"} {
			if !strings.Contains(s, want) {
				t.Errorf("missing %q", want)
			}
		}
	})

	t.Run("bypass,unpin,http_capture", func(t *testing.T) {
		s, err := fridaCannedScript("bypass,unpin,http_capture", "")
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Count(s, "import Java"); got != 1 {
			t.Fatalf("expected 1 import Java, got %d", got)
		}
		if got := strings.Count(s, "\n})();"); got != 3 {
			t.Fatalf("expected 3 IIFE blocks, got %d", got)
		}
		for _, want := range []string{"SUSPECT_RE", "okhttp3.CertificatePinner", "okhttp3.RealCall"} {
			if !strings.Contains(s, want) {
				t.Errorf("missing %q", want)
			}
		}
	})

	t.Run("native_unpin,flutter_unpin", func(t *testing.T) {
		s, err := fridaCannedScript("native_unpin,flutter_unpin", "AA BB CC")
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(s, "import Java") {
			t.Fatalf("pure-native composition must not import Java")
		}
		if got := strings.Count(s, "\n})();"); got != 2 {
			t.Fatalf("expected 2 IIFE blocks, got %d", got)
		}
		for _, want := range []string{"libssl.so", "libflutter.so", `FLUTTER_VERIFY_PATTERN = "AA BB CC"`} {
			if !strings.Contains(s, want) {
				t.Errorf("missing %q", want)
			}
		}
	})

	t.Run("bypass,native_unpin", func(t *testing.T) {
		s, err := fridaCannedScript("bypass,native_unpin", "")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(s, fridaJavaImport) {
			t.Fatalf("expected hoisted Java import at top")
		}
		if got := strings.Count(s, "import Java"); got != 1 {
			t.Fatalf("expected 1 import Java, got %d", got)
		}
		if got := strings.Count(s, "\n})();"); got != 2 {
			t.Fatalf("expected 2 IIFE blocks, got %d", got)
		}
		for _, want := range []string{"SUSPECT_RE", "SSL_CTX_set_custom_verify"} {
			if !strings.Contains(s, want) {
				t.Errorf("missing %q", want)
			}
		}
	})

	t.Run("deduplication", func(t *testing.T) {
		deduped, err := fridaCannedScript("bypass,bypass", "")
		if err != nil {
			t.Fatal(err)
		}
		single, err := fridaCannedScript("bypass", "")
		if err != nil {
			t.Fatal(err)
		}
		if deduped != single {
			t.Fatalf("bypass,bypass should deduplicate to single bypass script")
		}

		norm, err := fridaCannedScript(" Bypass , , unpin , BYPASS ", "")
		if err != nil {
			t.Fatal(err)
		}
		clean, err := fridaCannedScript("bypass,unpin", "")
		if err != nil {
			t.Fatal(err)
		}
		if norm != clean {
			t.Fatalf("whitespace/case/dedup normalization mismatch")
		}
	})

	t.Run("bypass,trace_with_pattern", func(t *testing.T) {
		s, err := fridaCannedScript("bypass,trace", "*Main!verify*")
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Count(s, "import Java"); got != 1 {
			t.Fatalf("expected 1 import Java, got %d", got)
		}
		for _, want := range []string{"SUSPECT_RE", "enumerateMethods"} {
			if !strings.Contains(s, want) {
				t.Errorf("missing %q", want)
			}
		}
	})

	t.Run("errors", func(t *testing.T) {
		for _, bad := range []string{"", "   ", " , , ", "bypass,bogus", "bogus,unpin"} {
			if _, err := fridaCannedScript(bad, ""); err == nil {
				t.Errorf("expected error for mode %q", bad)
			}
		}
		if _, err := fridaCannedScript("bypass,trace", ""); err == nil {
			t.Errorf("expected error for bypass,trace without pattern")
		}
	})
}

func TestFridaScriptMetadataListsAllModes(t *testing.T) {
	allModes := []string{
		"unpin", "native_unpin", "flutter_unpin", "bypass", "trace",
		"http_capture", "crypto", "storage", "biometric", "webview", "ipc",
	}
	on, err := newFridaTools(FridaConfig{Enabled: true, Package: "com.example.app"})
	if err != nil {
		t.Fatal(err)
	}
	var desc string
	var modePropDesc string
	for _, tl := range on {
		info, err := tl.Info(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if info.Name != "frida_script" {
			continue
		}
		desc = info.Desc
		js, err := info.ParamsOneOf.ToJSONSchema()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := js.MarshalJSON()
		if err != nil {
			t.Fatal(err)
		}
		modePropDesc = string(raw)
	}
	if desc == "" {
		t.Fatal("frida_script tool not found")
	}
	for _, m := range allModes {
		if !strings.Contains(desc, m) {
			t.Errorf("frida_script tool description missing mode %q", m)
		}
		if !strings.Contains(modePropDesc, m) {
			t.Errorf("FridaScriptInput mode schema missing mode %q", m)
		}
	}
	if !strings.Contains(desc, "comma-separated") || !strings.Contains(modePropDesc, "comma-separated") {
		t.Errorf("metadata should document comma-separated composition")
	}
}
