package tools

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
)

func buildTestAPKZip(t *testing.T, entries map[string][]byte) []*zip.File {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
		if _, err := w.Write(content); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}
	return zr.File
}

func TestScanAPKDefensesDetectsAndRecommendsModes(t *testing.T) {
	files := buildTestAPKZip(t, map[string][]byte{
		"classes.dex": []byte("sg/vantagepoint/MainActivity isDebuggerConnected /system/xbin/su test-keys CertificatePinner"),
		// Both arm64-v8a and x86_64 present; scanner should dedupe and prefer arm64-v8a.
		"lib/arm64-v8a/libfoo.so": []byte("/proc/self/maps frida xposed ptrace Tampering detected"),
		"lib/x86_64/libfoo.so":    []byte("/proc/self/maps frida xposed ptrace Tampering detected"),
	})
	scan := scanAPKZip(files, false)
	rep := scanAPKDefenses(files, scan, &apkManifest{NetworkSecurityConfig: "@xml/network_security_config"})

	if len(rep.AntiFrida) != 1 || !strings.Contains(rep.AntiFrida[0], "lib/arm64-v8a/libfoo.so") || !strings.Contains(rep.AntiFrida[0], "frida") {
		t.Fatalf("unexpected AntiFrida: %v", rep.AntiFrida)
	}
	if len(rep.AntiDebug) != 2 {
		t.Fatalf("unexpected AntiDebug: %v", rep.AntiDebug)
	}
	if len(rep.RootDetection) != 1 || !strings.Contains(rep.RootDetection[0], "test-keys") {
		t.Fatalf("unexpected RootDetection: %v", rep.RootDetection)
	}
	if len(rep.AntiTamper) != 1 || !strings.Contains(rep.AntiTamper[0], "Tampering detected") {
		t.Fatalf("unexpected AntiTamper: %v", rep.AntiTamper)
	}
	if len(rep.SSLPinning) < 2 {
		t.Fatalf("unexpected SSLPinning: %v", rep.SSLPinning)
	}
	gotModes := strings.Join(rep.RecommendedFridaModes, ",")
	if gotModes != "bypass,unpin" {
		t.Fatalf("recommended modes = %q, want bypass,unpin", gotModes)
	}
}

func TestScanAPKDefensesRecommendsFlutterUnpin(t *testing.T) {
	files := buildTestAPKZip(t, map[string][]byte{
		"classes.dex":                 []byte("hello world"),
		"lib/arm64-v8a/libflutter.so": []byte("flutter engine"),
	})
	scan := scanAPKZip(files, false)
	rep := scanAPKDefenses(files, scan, nil)
	if strings.Join(rep.RecommendedFridaModes, ",") != "flutter_unpin" {
		t.Fatalf("recommended modes = %v, want [flutter_unpin]", rep.RecommendedFridaModes)
	}
}
