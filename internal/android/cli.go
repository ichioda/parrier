package android

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"parrier/internal/frida"
)

// Env is the CLI's injectable boundary. Zero values mean the real host.
type Env struct {
	Getenv   func(string) string
	LookPath func(string) (string, error)
	Runner   Runner
	Stdout   io.Writer
	Stderr   io.Writer
}

// Run implements `parrier android` / `parrier devices`: list adb devices/emulators
// and their third-party packages, or install/start frida-server with
// `parrier android setup`. Discovery only by default - it never pulls, installs,
// or runs anything.
func Run(ctx context.Context, args []string, env Env) int {
	if len(args) > 0 && args[0] == "setup" {
		return runFridaSetup(ctx, args[1:], env)
	}
	if len(args) > 0 && args[0] == "proxy-clear" {
		return runProxyClear(ctx, args[1:], env)
	}
	if env.Stdout == nil {
		env.Stdout = os.Stdout
	}
	if env.Stderr == nil {
		env.Stderr = os.Stderr
	}
	fs := flag.NewFlagSet("parrier android", flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	fs.Usage = func() {
		fmt.Fprintln(env.Stderr, "usage: parrier android [setup] [--json] [--device <serial>]")
		fmt.Fprintln(env.Stderr, "Lists Android devices/emulators and their third-party packages (discovery only).")
		fmt.Fprintln(env.Stderr, "`parrier android setup` installs and starts the pinned frida-server;")
		fmt.Fprintln(env.Stderr, "`parrier android proxy-clear` clears device proxy settings and reverse sockets.")
		fs.PrintDefaults()
	}
	var asJSON bool
	var device string
	fs.BoolVar(&asJSON, "json", false, "emit the discovery result as JSON")
	fs.StringVar(&device, "device", "", "restrict to one device serial")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(env.Stderr, "parrier android: unexpected argument %q\n", fs.Arg(0))
		fs.Usage()
		return 1
	}

	adbPath, err := LocateADB(env.Getenv, env.LookPath)
	if err != nil {
		fmt.Fprintf(env.Stderr, "parrier android: %v\n", err)
		return 1
	}
	addrs, err := AddrsFromEnv(env.Getenv)
	if err != nil {
		fmt.Fprintf(env.Stderr, "parrier android: %v\n", err)
		return 1
	}
	report, err := Discover(ctx, Options{ADB: adbPath, Device: device, Runner: env.Runner, Addrs: addrs})
	if err != nil {
		fmt.Fprintf(env.Stderr, "parrier android: %v\n", err)
		return 1
	}
	if asJSON {
		enc := json.NewEncoder(env.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintf(env.Stderr, "parrier android: %v\n", err)
			return 1
		}
		return 0
	}
	fmt.Fprintln(env.Stdout, "adb: "+report.ADB)
	writeText(env.Stdout, report)
	return 0
}

// runProxyClear implements `parrier android proxy-clear`: the decontamination
// verb for a device a killed run left proxied — clears every global proxy
// setting and every reverse socket, idempotently.
func runProxyClear(ctx context.Context, args []string, env Env) int {
	if env.Stdout == nil {
		env.Stdout = os.Stdout
	}
	if env.Stderr == nil {
		env.Stderr = os.Stderr
	}
	fs := flag.NewFlagSet("parrier android proxy-clear", flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	fs.Usage = func() {
		fmt.Fprintln(env.Stderr, "usage: parrier android proxy-clear [--json] [--device <serial>]")
		fmt.Fprintln(env.Stderr, "Clears every Android global proxy setting and adb reverse socket (parrier teardown in one verb).")
		fs.PrintDefaults()
	}
	var asJSON bool
	var device string
	fs.BoolVar(&asJSON, "json", false, "emit the result as JSON")
	fs.StringVar(&device, "device", "", "target device serial (default: first online device)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}
	adbPath, err := LocateADB(env.Getenv, env.LookPath)
	if err != nil {
		fmt.Fprintf(env.Stderr, "parrier android proxy-clear: %v\n", err)
		return 1
	}
	res, err := ClearDeviceProxy(ctx, ClearProxyOptions{ADB: adbPath, Device: device, Runner: env.Runner})
	if err != nil {
		fmt.Fprintf(env.Stderr, "parrier android proxy-clear: %v\n", err)
		return 1
	}
	if asJSON {
		enc := json.NewEncoder(env.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			fmt.Fprintf(env.Stderr, "parrier android proxy-clear: %v\n", err)
			return 1
		}
		return 0
	}
	fmt.Fprintln(env.Stdout, res.Summary())
	return 0
}

// runFridaSetup implements `parrier android setup`.
func runFridaSetup(ctx context.Context, args []string, env Env) int {
	if env.Stdout == nil {
		env.Stdout = os.Stdout
	}
	if env.Stderr == nil {
		env.Stderr = os.Stderr
	}
	fs := flag.NewFlagSet("parrier android setup", flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	fs.Usage = func() {
		fmt.Fprintln(env.Stderr, "usage: parrier android setup [--json] [--device <serial>]")
		fmt.Fprintln(env.Stderr, "Installs and starts frida-server "+frida.ServerVersion+" on the device (root required, sha256 verified).")
		fs.PrintDefaults()
	}
	var asJSON bool
	var device string
	fs.BoolVar(&asJSON, "json", false, "emit the setup result as JSON")
	fs.StringVar(&device, "device", "", "target device serial (default: first online device)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(env.Stderr, "parrier android setup: unexpected argument %q\n", fs.Arg(0))
		fs.Usage()
		return 1
	}
	adbPath, err := LocateADB(env.Getenv, env.LookPath)
	if err != nil {
		fmt.Fprintf(env.Stderr, "parrier android setup: %v\n", err)
		return 1
	}
	report, err := EnsureFridaServer(ctx, FridaOptions{ADB: adbPath, Device: device, Runner: env.Runner})
	if err != nil {
		fmt.Fprintf(env.Stderr, "parrier android setup: %v\n", err)
		return 1
	}
	if asJSON {
		enc := json.NewEncoder(env.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintf(env.Stderr, "parrier android setup: %v\n", err)
			return 1
		}
		return 0
	}
	fmt.Fprintf(env.Stdout, "frida-server %s on %s (%s): %s at %s\n",
		report.Version, report.Serial, report.Arch, report.Action, report.Path)
	return 0
}

// writeText prints a pickable listing: one block per device, numbered packages.
func writeText(w io.Writer, r *Report) {
	for _, e := range r.ConnectErrors {
		fmt.Fprintf(w, "adb connect failed: %s\n", e)
	}
	for i := range r.Devices {
		d := &r.Devices[i]
		label := d.Model
		if label == "" {
			label = "unknown model"
		}
		fmt.Fprintf(w, "\n[%d] %s  %s  state=%s\n", i+1, d.Serial, label, d.State)
		if d.Hint != "" {
			fmt.Fprintf(w, "    %s\n", d.Hint)
		}
		if !d.Online() {
			continue
		}
		if d.Error != "" {
			fmt.Fprintf(w, "    cannot list packages: %s\n", d.Error)
			continue
		}
		if len(d.Packages) == 0 {
			fmt.Fprintln(w, "    no third-party packages")
			continue
		}
		fmt.Fprintf(w, "    third-party packages (%d):\n", len(d.Packages)+d.More)
		for j, name := range d.Packages {
			fmt.Fprintf(w, "    %3d. %s\n", j+1, name)
		}
		if d.More > 0 {
			fmt.Fprintf(w, "    ... %d more not listed (capped)\n", d.More)
		}
	}
}
