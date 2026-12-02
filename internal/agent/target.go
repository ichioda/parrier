package agent

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"parrier/internal/policy"
	"parrier/internal/report"
	"parrier/internal/sandbox"
)

// ErrSourceTarget refuses git remotes and local source directories: this
// edition tests running systems and app packages only.
var ErrSourceTarget = errors.New("source-code targets are not supported in this edition; give a URL, host, IP or app file")

// NormalizeTarget classifies a raw target without network probes: URL schemes,
// IP literals, Android packages and files, and dotted scheme-less hosts.
// Anything else (git remotes and directories included) is rejected before a
// run starts.
func NormalizeTarget(raw string) (report.TargetInfo, error) {
	target := strings.TrimSpace(raw)
	if target == "" {
		return report.TargetInfo{}, fmt.Errorf("target is required")
	}
	if strings.HasPrefix(target, "git@") || strings.HasPrefix(target, "git://") {
		return report.TargetInfo{}, ErrSourceTarget
	}
	if strings.Contains(target, "://") {
		scheme := strings.ToLower(target[:strings.Index(target, "://")])
		u, err := url.Parse(target)
		if err != nil || u.Host == "" {
			return report.TargetInfo{}, fmt.Errorf("invalid target URL: %s", target)
		}
		switch scheme {
		case "http", "https":
			if strings.HasSuffix(strings.TrimRight(u.Path, "/"), ".git") {
				return report.TargetInfo{}, ErrSourceTarget
			}
			return report.TargetInfo{Type: "web_application", Details: map[string]any{"target_url": target}, Original: raw}, nil
		case "android":
			return androidPackageTarget(target, u)
		default:
			return report.TargetInfo{}, fmt.Errorf("unsupported target scheme %q (expected http, https, android, or an app file)", scheme)
		}
	}
	if ip := net.ParseIP(target); ip != nil {
		return report.TargetInfo{Type: "ip_address", Details: map[string]any{"target_ip": ip.String()}, Original: raw}, nil
	}
	if path, err := filepath.Abs(target); err == nil {
		if info, statErr := os.Stat(path); statErr == nil {
			if info.IsDir() {
				return report.TargetInfo{}, ErrSourceTarget
			}
			if isAndroidSuffix(path) {
				return report.TargetInfo{Type: "android_app", Details: map[string]any{
					"target_apk": path, "apk_format": strings.ToLower(filepath.Ext(path)[1:]),
				}, Original: raw}, nil
			}
			return report.TargetInfo{}, fmt.Errorf("path exists but is not a supported Android package: %s", target)
		}
	}
	if strings.HasSuffix(target, ".git") {
		return report.TargetInfo{}, ErrSourceTarget
	}
	hostPart := target
	if i := strings.IndexByte(target, '/'); i >= 0 {
		hostPart = target[:i]
	}
	if strings.Contains(hostPart, ".") && !strings.HasPrefix(hostPart, ".") && !strings.ContainsAny(hostPart, " 	") {
		return report.TargetInfo{Type: "web_application", Details: map[string]any{"target_url": "https://" + target}, Original: raw}, nil
	}
	return report.TargetInfo{}, fmt.Errorf("invalid target: %s (expected a URL, host, IP or app file)", target)
}

// supportedTargetType gates a target recorded by an earlier run: a run.json
// from an edition that tested source code must not resume here.
func supportedTargetType(t string) error {
	switch t {
	case "web_application", "ip_address", "android_app", "android_app_dynamic":
		return nil
	}
	return ErrSourceTarget
}

// localTargetSub is the run's local target (an APK) as a path under /targets,
// or "" for remote targets: the sandbox mounts only it.
func localTargetSub(t report.TargetInfo) string {
	if v, ok := t.Details["target_apk"].(string); ok && v != "" {
		return sandbox.TargetSub(v)
	}
	return ""
}

// targetForAdmission returns the string the target-ban policy checks.
func targetForAdmission(t report.TargetInfo) string {
	for _, key := range []string{"target_url", "target_ip", "target_apk"} {
		if v, ok := t.Details[key].(string); ok && v != "" {
			return v
		}
	}
	return t.Original
}

// androidPackageTarget builds the dynamic-instrumentation target for
// android://<package-id>. NormalizeTarget does not probe the device; tool calls
// fail honestly when the package or device is absent.
func androidPackageTarget(raw string, u *url.URL) (report.TargetInfo, error) {
	pkg := strings.TrimSpace(u.Host)
	if pkg == "" || !strings.Contains(pkg, ".") || strings.ContainsAny(pkg, "/ \\\t") || (u.Path != "" && u.Path != "/") {
		return report.TargetInfo{}, fmt.Errorf("invalid android target %q: expected android://<package-id>", raw)
	}
	return report.TargetInfo{Type: "android_app_dynamic", Details: map[string]any{
		"target_package": pkg,
	}, Original: raw}, nil
}

func isAndroidSuffix(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".apk", ".apks", ".xapk", ".apkm":
		return true
	}
	return false
}

// normalizeLiveTargets validates the operator-supplied dynamic follow-up
// targets before any expensive work: a malformed or banned target fails the run.
func normalizeLiveTargets(raw []string, checker *policy.Checker) ([]string, error) {
	out := []string{}
	for _, target := range raw {
		trimmed := strings.TrimSpace(target)
		if trimmed == "" {
			continue
		}
		info, err := NormalizeTarget(trimmed)
		if err != nil {
			return nil, fmt.Errorf("live target %q: %w", trimmed, err)
		}
		switch info.Type {
		case "web_application", "ip_address":
		default:
			return nil, fmt.Errorf("live target %q must be a URL, host or IP", trimmed)
		}
		if checker != nil {
			if verdict := checker.CheckTargetString(targetForAdmission(info)); verdict.Banned && !verdict.Exempt {
				return nil, fmt.Errorf("live target %q is restricted: %s", trimmed, verdict.Refusal(info.Original))
			}
		}
		out = append(out, info.Original)
	}
	return out, nil
}
