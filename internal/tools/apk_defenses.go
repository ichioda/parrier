package tools

import (
	"archive/zip"
	"bytes"
	"fmt"
	"path"
	"sort"
	"strings"
)

const (
	apkDefenseMaxFileBytes  = 8 << 20  // 8 MiB per .dex/.so entry
	apkDefenseMaxTotalBytes = 32 << 20 // 32 MiB total scanned per APK
)

// apkDefenseReport summarizes static anti-analysis and pinning defenses found
// in an APK's DEX and native libraries, plus the recommended frida_script modes
// so agents lead with the right bypass before Frida touches the device.
type apkDefenseReport struct {
	AntiFrida             []string `json:"anti_frida,omitempty"`
	AntiDebug             []string `json:"anti_debug,omitempty"`
	RootDetection         []string `json:"root_detection,omitempty"`
	AntiTamper            []string `json:"anti_tamper,omitempty"`
	SSLPinning            []string `json:"ssl_pinning,omitempty"`
	EmulatorDetection     []string `json:"emulator_detection,omitempty"`
	RecommendedFridaModes []string `json:"recommended_frida_modes,omitempty"`
}

func (r apkDefenseReport) empty() bool {
	return len(r.AntiFrida) == 0 &&
		len(r.AntiDebug) == 0 &&
		len(r.RootDetection) == 0 &&
		len(r.AntiTamper) == 0 &&
		len(r.SSLPinning) == 0 &&
		len(r.EmulatorDetection) == 0
}

type defenseRule struct {
	label  string
	needle []byte
}

var (
	antiFridaStrongRules = []defenseRule{
		{label: "/proc/self/maps", needle: []byte("/proc/self/maps")},
		{label: "frida-agent", needle: []byte("frida-agent")},
		{label: "frida-server", needle: []byte("frida-server")},
		{label: "frida-gadget", needle: []byte("frida-gadget")},
		{label: "LIBFRIDA", needle: []byte("LIBFRIDA")},
		{label: "re.frida.server", needle: []byte("re.frida.server")},
		{label: "linjector", needle: []byte("linjector")},
		{label: "xposed", needle: []byte("xposed")},
		{label: "com.saurik.substrate", needle: []byte("com.saurik.substrate")},
	}
	antiFridaContextNeedle = []byte("frida")

	antiDebugRules = []defenseRule{
		{label: "ptrace", needle: []byte("ptrace")},
		{label: "TracerPid", needle: []byte("TracerPid")},
		{label: "isDebuggerConnected", needle: []byte("isDebuggerConnected")},
		{label: "waitingForDebugger", needle: []byte("waitingForDebugger")},
	}

	rootDetectionRules = []defenseRule{
		{label: "RootBeer", needle: []byte("com.scottyab.rootbeer")},
		{label: "RootBeer", needle: []byte("RootBeer")},
		{label: "Superuser.apk", needle: []byte("Superuser.apk")},
		{label: "/system/xbin/su", needle: []byte("/system/xbin/su")},
		{label: "/system/bin/su", needle: []byte("/system/bin/su")},
		{label: "test-keys", needle: []byte("test-keys")},
		{label: "magisk", needle: []byte("magisk")},
		{label: "PlayIntegrity", needle: []byte("PlayIntegrity")},
		{label: "SafetyNet", needle: []byte("SafetyNet")},
	}

	antiTamperRules = []defenseRule{
		{label: "GET_SIGNING_CERTIFICATES", needle: []byte("GET_SIGNING_CERTIFICATES")},
		{label: "GET_SIGNATURES", needle: []byte("GET_SIGNATURES")},
		{label: "verifyLibs", needle: []byte("verifyLibs")},
		{label: "Tampering detected", needle: []byte("Tampering detected")},
	}

	sslPinningRules = []defenseRule{
		{label: "CertificatePinner", needle: []byte("CertificatePinner")},
		{label: "TrustKit", needle: []byte("TrustKit")},
		{label: "SSL_CTX_set_custom_verify", needle: []byte("SSL_CTX_set_custom_verify")},
	}

	emulatorDetectionRules = []defenseRule{
		{label: "ro.kernel.qemu", needle: []byte("ro.kernel.qemu")},
		{label: "goldfish", needle: []byte("goldfish")},
		{label: "ranchu", needle: []byte("ranchu")},
		{label: "Genymotion", needle: []byte("Genymotion")},
	}
)

// scanAPKDefenses scans classes*.dex and deduplicated native .so libraries in
// the APK ZIP for anti-Frida, anti-debug, root, tamper, SSL pinning, and
// emulator-detection markers.
func scanAPKDefenses(files []*zip.File, scan apkZipScan, manifest *apkManifest) apkDefenseReport {
	var rep apkDefenseReport

	// Manifest / library-name pinning hints (zero file I/O).
	if manifest != nil && strings.TrimSpace(manifest.NetworkSecurityConfig) != "" {
		rep.SSLPinning = append(rep.SSLPinning, "AndroidManifest.xml (network_security_config)")
	}
	var hasFlutter, hasCronet bool
	for _, libs := range scan.nativeLibs {
		for _, lib := range libs {
			switch strings.ToLower(lib) {
			case "libflutter.so":
				hasFlutter = true
			case "libcronet.so":
				hasCronet = true
			}
		}
	}
	if hasFlutter {
		rep.SSLPinning = append(rep.SSLPinning, "libflutter.so (Flutter BoringSSL)")
	}
	if hasCronet {
		rep.SSLPinning = append(rep.SSLPinning, "libcronet.so (Cronet BoringSSL)")
	}

	// Pick entries to scan: all classes*.dex plus one representative ABI per
	// native .so basename (preferring arm64-v8a > x86_64 > others).
	var targets []*zip.File
	bestSO := map[string]*zip.File{}
	bestSOPrio := map[string]int{}
	for _, f := range files {
		if f.FileInfo().IsDir() {
			continue
		}
		name := f.Name
		if !strings.Contains(name, "/") && strings.HasPrefix(name, "classes") && strings.HasSuffix(name, ".dex") {
			targets = append(targets, f)
			continue
		}
		if strings.HasPrefix(name, "lib/") && strings.HasSuffix(name, ".so") {
			parts := strings.Split(name, "/")
			if len(parts) != 3 {
				continue
			}
			abi, base := parts[1], parts[2]
			prio := abiPriority(abi)
			if cur, ok := bestSOPrio[base]; !ok || prio < cur {
				bestSOPrio[base] = prio
				bestSO[base] = f
			}
		}
	}
	soNames := make([]string, 0, len(bestSO))
	for k := range bestSO {
		soNames = append(soNames, k)
	}
	sort.Strings(soNames)
	for _, k := range soNames {
		targets = append(targets, bestSO[k])
	}

	var totalScanned int64
	for _, f := range targets {
		if totalScanned >= apkDefenseMaxTotalBytes {
			break
		}
		remaining := apkDefenseMaxTotalBytes - totalScanned
		limit := min(int64(apkDefenseMaxFileBytes), remaining)
		data, err := readZipLimited(f, limit)
		if err != nil || len(data) == 0 {
			continue
		}
		totalScanned += int64(len(data))

		fridaHits := matchRules(data, antiFridaStrongRules)
		debugHits := matchRules(data, antiDebugRules)
		if (len(fridaHits) > 0 || len(debugHits) > 0) && bytes.Contains(data, antiFridaContextNeedle) {
			fridaHits = appendUnique(fridaHits, "frida")
		}
		if len(fridaHits) > 0 {
			rep.AntiFrida = append(rep.AntiFrida, formatDefenseHit(f.Name, fridaHits))
		}
		if len(debugHits) > 0 {
			rep.AntiDebug = append(rep.AntiDebug, formatDefenseHit(f.Name, debugHits))
		}
		if hits := matchRules(data, rootDetectionRules); len(hits) > 0 {
			rep.RootDetection = append(rep.RootDetection, formatDefenseHit(f.Name, hits))
		}
		if hits := matchRules(data, antiTamperRules); len(hits) > 0 {
			rep.AntiTamper = append(rep.AntiTamper, formatDefenseHit(f.Name, hits))
		}
		if hits := matchRules(data, sslPinningRules); len(hits) > 0 {
			rep.SSLPinning = append(rep.SSLPinning, formatDefenseHit(f.Name, hits))
		}
		if hits := matchRules(data, emulatorDetectionRules); len(hits) > 0 {
			rep.EmulatorDetection = append(rep.EmulatorDetection, formatDefenseHit(f.Name, hits))
		}
	}

	// Compute recommended frida_script modes from observed defenses.
	if len(rep.AntiFrida) > 0 || len(rep.AntiDebug) > 0 || len(rep.RootDetection) > 0 ||
		len(rep.AntiTamper) > 0 || len(rep.EmulatorDetection) > 0 {
		rep.RecommendedFridaModes = append(rep.RecommendedFridaModes, "bypass")
	}
	if len(rep.SSLPinning) > 0 {
		switch {
		case hasFlutter:
			rep.RecommendedFridaModes = append(rep.RecommendedFridaModes, "flutter_unpin")
		case hasCronet || containsAny(rep.SSLPinning, "SSL_CTX_set_custom_verify"):
			rep.RecommendedFridaModes = append(rep.RecommendedFridaModes, "native_unpin")
		default:
			rep.RecommendedFridaModes = append(rep.RecommendedFridaModes, "unpin")
		}
	}

	return rep
}

func abiPriority(abi string) int {
	switch abi {
	case "arm64-v8a":
		return 0
	case "x86_64":
		return 1
	case "armeabi-v7a":
		return 2
	case "x86":
		return 3
	default:
		return 4
	}
}

func matchRules(data []byte, rules []defenseRule) []string {
	var hits []string
	for _, r := range rules {
		if bytes.Contains(data, r.needle) {
			hits = appendUnique(hits, r.label)
		}
	}
	return hits
}

func appendUnique(items []string, v string) []string {
	for _, x := range items {
		if x == v {
			return items
		}
	}
	return append(items, v)
}

func formatDefenseHit(entry string, markers []string) string {
	return fmt.Sprintf("%s (%s)", path.Clean(entry), strings.Join(markers, ", "))
}

func containsAny(items []string, sub string) bool {
	for _, s := range items {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}
