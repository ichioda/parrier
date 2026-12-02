package android

import (
	"context"
	"fmt"
	"strings"
	"time"
)

const (
	// defaultDeviceRecoveryTimeout bounds one non-destructive ADB recovery.
	defaultDeviceRecoveryTimeout = 45 * time.Second
	defaultDeviceRecoveryPoll    = time.Second
)

// RecoverOptions configures RecoverDevice. Zero values use production defaults.
type RecoverOptions struct {
	ADB          string
	Device       string        // serial; empty uses PARRIER_ANDROID_DEVICE, then the first online device
	Runner       Runner        // nil uses ExecRunner
	Timeout      time.Duration // per adb call; <=0 uses DefaultTimeout
	ReadyTimeout time.Duration // whole recovery; <=0 uses 45s
	Poll         time.Duration // re-check interval; <=0 uses 1s
}

// RecoverDevice waits for adbd AND a completed Android boot, without
// kill-server (host and Docker share it) and without rebooting the emulator.
// A TCP serial gets one `adb connect`; other serials get one `reconnect
// offline`. Persistent failure means the guest/adbd itself needs operator
// intervention, not another host-side reconnect loop.
func RecoverDevice(ctx context.Context, opts RecoverOptions) (string, error) {
	if strings.TrimSpace(opts.ADB) == "" {
		return "", ErrADBNotFound
	}
	if opts.Runner == nil {
		opts.Runner = ExecRunner
	}
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultTimeout
	}
	if opts.ReadyTimeout <= 0 {
		opts.ReadyTimeout = defaultDeviceRecoveryTimeout
	}
	if opts.Poll <= 0 {
		opts.Poll = defaultDeviceRecoveryPoll
	}
	a := &adb{path: opts.ADB, run: opts.Runner, timeout: opts.Timeout}
	serial := deviceFromEnv(opts.Device)
	ctx, cancel := context.WithTimeout(ctx, opts.ReadyTimeout)
	defer cancel()

	reconnected := false
	var last error
	for {
		if serial == "" {
			found, err := fridaDevice(ctx, a, "")
			if err == nil {
				serial = found // pin the selection; do not hop between devices
				continue
			}
			last = err
		} else if err := deviceBooted(ctx, a, serial); err == nil {
			return serial, nil
		} else {
			last = err
		}

		if !reconnected {
			var err error
			if strings.Contains(serial, ":") {
				_, err = a.do(ctx, "connect", serial)
			} else {
				_, err = a.do(ctx, "reconnect", "offline")
			}
			if err != nil {
				last = err
			}
			reconnected = true
			continue
		}
		select {
		case <-ctx.Done():
			name := serial
			if name == "" {
				name = "selected device"
			}
			return "", fmt.Errorf("adb recovery for %s did not reach a booted device within %s: %v", name, opts.ReadyTimeout, last)
		case <-time.After(opts.Poll):
		}
	}
}

// deviceBooted distinguishes a live adbd transport from a guest that is still
// booting. Frida and proxy mutations need both, not merely `adb devices` saying
// "device" for a few seconds during a reboot.
func deviceBooted(ctx context.Context, a *adb, serial string) error {
	out, err := a.do(ctx, "-s", serial, "get-state")
	if err != nil {
		return err
	}
	if state := strings.TrimSpace(string(out)); state != "device" {
		return fmt.Errorf("device %s is %s", serial, state)
	}
	for _, prop := range []string{"sys.boot_completed", "dev.bootcomplete"} {
		out, err = a.do(ctx, "-s", serial, "shell", "getprop", prop)
		if err == nil && strings.TrimSpace(string(out)) == "1" {
			return nil
		}
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("device %s is online but Android boot is not complete", serial)
}
