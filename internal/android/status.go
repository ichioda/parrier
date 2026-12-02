package android

import (
	"context"
	"os"
	"strings"
	"time"

	"parrier/internal/frida"
)

// Status is the CHECKS-stage health of one device: is root usable, and is the
// pinned frida-server installed and answering. A non-rooted device is a status,
// not an error — the operator has to see it and decide.
type Status struct {
	Serial       string `json:"serial"`
	Root         bool   `json:"root"`
	RootNote     string `json:"root_note,omitempty"`
	Frida        bool   `json:"frida"`
	FridaVersion string `json:"frida_version,omitempty"`
	FridaNote    string `json:"frida_note,omitempty"`
}

// StatusOptions configures CheckStatus. Zero values mean the real host.
type StatusOptions struct {
	ADB     string                          // resolved adb path (see LocateADB)
	Device  string                          // target serial; "" uses PARRIER_ANDROID_DEVICE, else the first online device
	Runner  Runner                          // nil uses ExecRunner
	Timeout time.Duration                   // per adb call; <=0 uses DefaultTimeout
	Ping    func(ctx context.Context) error // nil uses frida.CheckServer
}

// CheckStatus probes one device: root (`su 0 id -u`), then the installed
// frida-server version, then whether it answers RPC. The probe order is the
// dependency order — without root there is nothing to look for.
func CheckStatus(ctx context.Context, opts StatusOptions) (*Status, error) {
	if strings.TrimSpace(opts.ADB) == "" {
		return nil, ErrADBNotFound
	}
	if opts.Runner == nil {
		opts.Runner = ExecRunner
	}
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultTimeout
	}
	if opts.Ping == nil {
		opts.Ping = frida.CheckServer
	}
	a := &adb{path: opts.ADB, run: opts.Runner, timeout: opts.Timeout}

	serial, err := fridaDevice(ctx, a, opts.Device)
	if err != nil {
		return nil, err
	}
	st := &Status{Serial: serial}

	out, err := a.do(ctx, "-s", serial, "shell", "su", "0", "id", "-u")
	if err != nil || strings.TrimSpace(string(out)) != "0" {
		st.RootNote = "`su 0 id -u` did not return 0"
		if err != nil {
			st.RootNote = trimFirstLine(err.Error())
		}
		return st, nil
	}
	st.Root = true

	// su means the version probe needs root too, so it only runs once root is
	// known good; this is the same check EnsureFridaServer makes.
	if version := fridaDeviceVersion(ctx, a, serial); version != "" {
		st.FridaVersion = version
		st.Frida = opts.Ping(ctx) == nil
		if !st.Frida {
			st.FridaNote = "installed at " + fridaServerPath + ", not answering"
		}
	} else {
		st.FridaNote = "no frida-server at " + fridaServerPath
	}
	return st, nil
}

// deviceFromEnv fills an empty serial request from PARRIER_ANDROID_DEVICE, the
// value the TUI device picker records on the spawned run. An explicit Device
// (a --device flag, or the panel's selection) always wins, so the env can only
// ever make the default pick the remembered emulator instead of the first one.
func deviceFromEnv(want string) string {
	if strings.TrimSpace(want) != "" {
		return want
	}
	return strings.TrimSpace(os.Getenv("PARRIER_ANDROID_DEVICE"))
}
