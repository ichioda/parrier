package android

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// ProxySettingKeys are the Android global settings a Wi-Fi/dialog proxy (and
// parrier's setup) writes. Clearing only http_proxy leaves the legacy fields
// keeping the device proxied, so a complete unproxy clears all of them.
var ProxySettingKeys = []string{
	"http_proxy", "global_http_proxy_host", "global_http_proxy_port",
	"global_http_proxy_exclusion_list", "global_http_proxy_pac_url",
}

// ClearProxyOptions configures ClearDeviceProxy.
type ClearProxyOptions struct {
	ADB     string
	Device  string // serial; "" picks the first online device
	Runner  Runner
	Timeout time.Duration
}

// ClearProxyResult reports exactly what was cleared, key by key.
type ClearProxyResult struct {
	Device  string
	Cleared []string
	Failed  map[string]string
	// ReverseRemoved lists the adb reverse sockets that were removed.
	ReverseRemoved []string
}

// ClearDeviceProxy is the decontamination verb: it removes every global proxy
// setting and every reverse socket on the device. Safe to run on a clean
// device — deleting an absent setting is not an error — and on a device whose
// proxy belongs to a LIVE run (the operator chose to clear it).
func ClearDeviceProxy(ctx context.Context, opts ClearProxyOptions) (*ClearProxyResult, error) {
	if strings.TrimSpace(opts.ADB) == "" {
		return nil, ErrADBNotFound
	}
	if opts.Runner == nil {
		opts.Runner = ExecRunner
	}
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultTimeout
	}
	serial, err := RecoverDevice(ctx, RecoverOptions{
		ADB: opts.ADB, Device: opts.Device, Runner: opts.Runner, Timeout: opts.Timeout,
	})
	if err != nil {
		return nil, err
	}
	a := &adb{path: opts.ADB, run: opts.Runner, timeout: opts.Timeout}
	out := &ClearProxyResult{Device: serial, Failed: map[string]string{}}

	// Reverse sockets first: while one is alive, apps can still reach it.
	if list, err := a.do(ctx, "-s", serial, "reverse", "--list"); err == nil {
		for _, field := range strings.Fields(string(list)) {
			if !strings.HasPrefix(field, "tcp:") {
				continue
			}
			if _, err := a.do(ctx, "-s", serial, "reverse", "--remove", field); err == nil {
				out.ReverseRemoved = append(out.ReverseRemoved, field)
			}
		}
	}
	for _, key := range ProxySettingKeys {
		if _, err := a.do(ctx, "-s", serial, "shell", "settings", "delete", "global", key); err != nil {
			out.Failed[key] = err.Error()
			continue
		}
		out.Cleared = append(out.Cleared, key)
	}
	return out, nil
}

// Summary is the human one-liner for the CLI.
func (r *ClearProxyResult) Summary() string {
	if len(r.Cleared) == 0 && len(r.ReverseRemoved) == 0 && len(r.Failed) == 0 {
		return fmt.Sprintf("%s: no proxy settings present (already clean)", r.Device)
	}
	parts := []string{fmt.Sprintf("%s: cleared %d setting(s)", r.Device, len(r.Cleared))}
	if n := len(r.ReverseRemoved); n > 0 {
		parts[0] += fmt.Sprintf(", removed %d reverse socket(s)", n)
	}
	if len(r.Failed) > 0 {
		parts = append(parts, fmt.Sprintf("failed: %v", r.Failed))
	}
	return strings.Join(parts, "; ")
}
