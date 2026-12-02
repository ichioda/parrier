package tui

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"charm.land/bubbles/v2/spinner"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"parrier/internal/android"
	"parrier/internal/frida"
)

// fakeDevices is the headless device host: two devices, one unselectable, one
// rooted with frida missing, and a configurable set of every seam.
type fakeDevices struct {
	report      *android.Report
	discoverErr error
	status      *android.Status
	checkErr    error
	ensureRep   *android.FridaReport
	ensureErr   error
	apps        []frida.App
	appsErr     error

	// recorded calls, so the panel's bound serial can be asserted
	checkedSerial  string
	ensuredSerial  string
	listAppsCalled bool
	ensureStart    time.Time
}

func (f *fakeDevices) seams() devicesSeams {
	return devicesSeams{
		discover: func(context.Context) (*android.Report, error) {
			return f.report, f.discoverErr
		},
		check: func(_ context.Context, serial string) (*android.Status, error) {
			f.checkedSerial = serial
			if f.checkErr != nil {
				return nil, f.checkErr
			}
			st := *f.status
			st.Serial = serial
			return &st, nil
		},
		ensure: func(_ context.Context, serial string) (*android.FridaReport, error) {
			f.ensuredSerial = serial
			if f.ensureErr != nil {
				return nil, f.ensureErr
			}
			return f.ensureRep, nil
		},
		listApps: func(context.Context) ([]frida.App, error) {
			f.listAppsCalled = true
			return f.apps, f.appsErr
		},
		now: func() time.Time { return f.ensureStart },
	}
}

func sampleReport() *android.Report {
	return &android.Report{ADB: "/usr/bin/adb", Devices: []android.Device{
		{Serial: "emulator-5554", State: "device", Model: "sdk_gphone64_x86_64",
			Packages: []string{"com.example.app", "com.example.other"}},
		{Serial: "R58M12345", State: "unauthorized", Hint: "unauthorized - accept the RSA prompt on the device", Packages: []string{}},
	}}
}

func newFakeDevices() *fakeDevices {
	return &fakeDevices{
		report:    sampleReport(),
		status:    &android.Status{Root: true, Frida: true, FridaVersion: "17.10.1"},
		ensureRep: &android.FridaReport{OK: true, Version: "17.10.1", Action: "installed-and-started"},
		apps: []frida.App{
			{Name: "Zeta Bank", Identifier: "com.zeta.bank"},
			{Name: "Acme Notes", Identifier: "com.acme.notes"},
		},
		ensureStart: time.Now(),
	}
}

// devicesPanelFor builds a panel wired to the fake host, already past discovery.
func devicesPanelFor(t *testing.T, f *fakeDevices) *devicesPanel {
	t.Helper()
	p := newDevicesPanel(newTheme(true), f.seams())
	p.setWidth(72)
	// start() would run the seam; feed the result directly instead.
	p.update(devicesScannedMsg{report: f.report})
	return p
}

// drive runs a command the panel returned and feeds the result back, so a stage
// that hangs on a message nobody sends fails the assert instead of a timeout.
// Spinner and progress ticks are dropped: they re-arm forever by design.
func drive(p *devicesPanel, cmd tea.Cmd) {
	if cmd == nil {
		return
	}
	switch msg := cmd().(type) {
	case nil:
		return
	case tea.BatchMsg:
		for _, sub := range msg {
			drive(p, sub)
		}
	case spinner.TickMsg, deviceEnsureTickMsg:
		return
	default:
		drive(p, p.update(msg))
	}
}

func TestDevicesStageTransitions(t *testing.T) {
	f := newFakeDevices()
	p := devicesPanelFor(t, f)
	if p.stage != stageDeviceList {
		t.Fatalf("stage = %v, want DEVICES", p.stage)
	}
	if len(p.devices) != 2 || p.devices[0].Serial != "emulator-5554" {
		t.Fatalf("devices = %#v", p.devices)
	}

	// Enter on an unauthorized device does not advance: adb already said why.
	p.cursor = 1
	p.handleKey(keyMsg("enter"))
	if p.stage != stageDeviceList || p.serial != "" {
		t.Fatalf("unauthorized device advanced: stage=%v serial=%q", p.stage, p.serial)
	}
	if !strings.Contains(p.note, "unauthorized") {
		t.Fatalf("note = %q, want the adb hint", p.note)
	}

	// Enter on the online device: CHECKS, and the probe is bound to its serial.
	p.cursor = 0
	drive(p, p.handleKey(keyMsg("enter")))
	if p.stage != stageDeviceChecks {
		t.Fatalf("stage = %v, want CHECKS", p.stage)
	}
	if f.checkedSerial != "emulator-5554" {
		t.Fatalf("checked %q, want the selected serial", f.checkedSerial)
	}
	if p.status == nil || !p.status.Root || !p.status.Frida {
		t.Fatalf("status = %#v, want root + frida", p.status)
	}
	if !p.canContinue() {
		t.Fatal("continue blocked although root and frida are both known good")
	}

	// CHECKS → APPS with the named list (frida is up).
	drive(p, p.handleKey(keyMsg("enter")))
	if p.stage != stageDeviceApps || !f.listAppsCalled {
		t.Fatalf("stage = %v listApps=%v, want APPS through the driver", p.stage, f.listAppsCalled)
	}

	// esc walks one level back at a time, then closes.
	p.handleKey(keyMsg("esc"))
	if p.stage != stageDeviceChecks || p.closed {
		t.Fatalf("esc from APPS: stage=%v closed=%v", p.stage, p.closed)
	}
	p.handleKey(keyMsg("esc"))
	if p.stage != stageDeviceList || p.closed {
		t.Fatalf("esc from CHECKS: stage=%v closed=%v", p.stage, p.closed)
	}
	p.handleKey(keyMsg("esc"))
	if !p.closed {
		t.Fatal("esc at DEVICES did not close the panel")
	}
}

// The auto-open fires once: badge android-dynamic plus a bare android intent.
func TestDevicesAutoOpenOnce(t *testing.T) {
	m := panelModel(t)
	m.deviceSeams = newFakeDevices().seams()

	// A bare android intent typed in the one box opens the picker once.
	m.Update(tea.PasteMsg{Content: "android:"})
	if m.devicesPanel == nil {
		t.Fatal("android intent did not auto-open the device picker")
	}

	// Closing it must not re-open on the next keypress.
	press(m, "esc")
	if m.devicesPanel != nil {
		t.Fatal("esc did not close the picker")
	}
	press(m, "a")
	if m.devicesPanel != nil {
		t.Fatal("auto-open nagged a second time")
	}
}

// /devices (bare, from the palette) is the explicit opener; esc closes it.
func TestDevicesOpenShortcuts(t *testing.T) {
	m := panelModel(t)
	m.deviceSeams = newFakeDevices().seams()

	m.ta.SetValue("/devices")
	m.submit()
	if m.devicesPanel == nil {
		t.Fatal("/devices did not open the picker")
	}
	press(m, "esc")
	if m.devicesPanel != nil {
		t.Fatal("esc did not close the picker")
	}
	if !m.ta.Focused() {
		t.Fatal("the box did not regain the cursor after the picker")
	}
}

// Picking an app fills the context strip target, closes the panel and hands the
// cursor back to the box — the engine is never spawned by the panel.
func TestDevicesFillFieldOnAppSelect(t *testing.T) {
	f := newFakeDevices()
	m := panelModel(t)
	m.deviceSeams = f.seams()
	spawned := false
	m.spawn = func(RunConfig) (*Supervisor, error) {
		spawned = true
		return nil, nil
	}

	m.ta.SetValue("/devices")
	m.submit()
	drive(m.devicesPanel, func() tea.Msg { return devicesScannedMsg{report: f.report} })
	press(m, "enter") // → CHECKS
	drive(m.devicesPanel, func() tea.Msg {
		return deviceChecksMsg{status: &android.Status{Serial: f.report.Devices[0].Serial, Root: true, Frida: true, FridaVersion: "17.10.1"}}
	})
	press(m, "enter") // → APPS
	drive(m.devicesPanel, func() tea.Msg { return deviceAppsMsg{apps: f.apps} })

	press(m, "z", "e", "t") // filter to Zeta
	if apps := m.devicesPanel.filteredApps(); len(apps) != 1 || apps[0].Identifier != "com.zeta.bank" {
		t.Fatalf("filtered = %#v", apps)
	}
	press(m, "enter")

	if m.devicesPanel != nil {
		t.Fatal("panel stayed open after a pick")
	}
	if got := m.target; got != "android://com.zeta.bank" {
		t.Fatalf("target = %q, want the picked package", got)
	}
	if m.sugMode != ModeAndroidDynamic {
		t.Fatalf("mode = %q, want android-dynamic", m.sugMode)
	}
	if !m.ta.Focused() {
		t.Fatal("the box did not regain the cursor after the pick")
	}
	if m.androidDevice != "emulator-5554" {
		t.Fatalf("androidDevice = %q, want the selected serial", m.androidDevice)
	}
	if spawned {
		t.Fatal("the panel spawned the engine")
	}
}

// The filter matches the name and the id, case-insensitively.
func TestDevicesAppFilter(t *testing.T) {
	f := newFakeDevices()
	p := devicesPanelFor(t, f)
	p.serial, p.online = "emulator-5554", true
	p.status = f.status
	drive(p, p.enterApps())

	cases := map[string]string{
		"acme":     "com.acme.notes",
		"BANK":     "com.zeta.bank",
		"com.zeta": "com.zeta.bank",
		"zzz":      "",
	}
	for needle, want := range cases {
		p.filter.SetValue(needle)
		apps := p.filteredApps()
		got := ""
		if len(apps) > 0 {
			got = apps[0].Identifier
		}
		if got != want {
			t.Fatalf("filter %q → %#v, want %q", needle, apps, want)
		}
	}
	p.filter.SetValue("")
	if len(p.filteredApps()) != 2 {
		t.Fatalf("cleared filter → %d apps, want 2", len(p.filteredApps()))
	}
}

// Without frida the app stage falls back to the ids adb already listed, and says
// so on screen.
func TestDevicesAppsFallbackLabelled(t *testing.T) {
	f := newFakeDevices()
	p := devicesPanelFor(t, f)
	p.serial, p.online = "emulator-5554", true
	p.status = &android.Status{Serial: "emulator-5554", Root: true, Frida: false, FridaNote: "no frida-server"}
	drive(p, p.enterApps())

	if f.listAppsCalled {
		t.Fatal("called the frida driver without frida")
	}
	if !p.idsOnly {
		t.Fatal("fallback rows are not labelled ids-only")
	}
	apps := p.filteredApps()
	if len(apps) != 2 || apps[0].Name != "" || apps[0].Identifier != "com.example.app" {
		t.Fatalf("fallback rows = %#v, want the adb ids", apps)
	}
	out := stripANSI(p.render())
	if !strings.Contains(out, "ids only · frida skipped") {
		t.Fatalf("render does not label the fallback:\n%s", out)
	}
	if !strings.Contains(out, "com.example.other") {
		t.Fatalf("render is missing the fallback rows:\n%s", out)
	}
}

// A missing adb is a typed error surfaced verbatim with the fix hint; the panel
// stays usable (r retries) instead of hanging on a spinner.
func TestDevicesAdbMissingIsSurfaced(t *testing.T) {
	f := newFakeDevices()
	f.report, f.discoverErr = nil, android.ErrADBNotFound
	p := newDevicesPanel(newTheme(true), f.seams())
	p.setWidth(100)
	drive(p, p.start())

	if p.scanning {
		t.Fatal("scan never finished: the spinner would hang")
	}
	if !p.adbMissing || p.errText != android.ErrADBNotFound.Error() {
		t.Fatalf("errText = %q adbMissing=%v, want the verbatim error", p.errText, p.adbMissing)
	}
	out := stripANSI(p.render())
	if !strings.Contains(out, android.ErrADBNotFound.Error()) {
		t.Fatalf("render hides the error:\n%s", out)
	}
	if !strings.Contains(out, "set ADB=/path/to/adb") {
		t.Fatalf("render hides the adb hint:\n%s", out)
	}
	p.handleKey(keyMsg("enter"))
	if p.stage != stageDeviceList || p.closed {
		t.Fatalf("enter with no devices changed state: stage=%v closed=%v", p.stage, p.closed)
	}
}

// CHECKS gates on a known root state, warns when root is unavailable, and still
// lets the operator continue (esc skips frida).
func TestDevicesContinueGate(t *testing.T) {
	f := newFakeDevices()
	f.status = &android.Status{Root: false, RootNote: "su: not found"}
	p := devicesPanelFor(t, f)
	p.cursor = 0
	p.handleKey(keyMsg("enter")) // starts the check, nothing back yet
	if p.canContinue() {
		t.Fatal("continue unlocked before the root check answered")
	}
	p.handleKey(keyMsg("enter"))
	if p.stage != stageDeviceChecks {
		t.Fatalf("stage = %v, want CHECKS (blocked)", p.stage)
	}
	drive(p, p.runChecks())

	out := stripANSI(p.render())
	if !strings.Contains(out, "root unavailable · dynamic instrumentation needs a rooted device") {
		t.Fatalf("render misses the root warning:\n%s", out)
	}
	// No root ⇒ nothing to settle: continue is honest and available.
	if !p.canContinue() {
		t.Fatal("continue still blocked although root is known")
	}

	// A rooted device with frida missing needs the ensure/skip decision.
	p2 := devicesPanelFor(t, newFakeDevices())
	p2.serial, p2.online = "emulator-5554", true
	p2.stage = stageDeviceChecks
	p2.status = &android.Status{Serial: p2.serial, Root: true, Frida: false}
	if p2.canContinue() {
		t.Fatal("continue unlocked with frida unsettled")
	}
	if !strings.Contains(stripANSI(p2.render()), "[e] ensure") {
		t.Fatalf("no ensure offer:\n%s", stripANSI(p2.render()))
	}
	p2.handleKey(keyMsg("esc")) // esc skips frida here, it does not go back
	if !p2.fridaSkip || p2.stage != stageDeviceChecks {
		t.Fatalf("esc: skip=%v stage=%v, want the skip", p2.fridaSkip, p2.stage)
	}
	if !p2.canContinue() {
		t.Fatal("continue still blocked after skipping frida")
	}
}

// ensure is bound to the selected serial and reports the resulting status.
func TestDevicesEnsureBoundToSelectedDevice(t *testing.T) {
	f := newFakeDevices()
	p := devicesPanelFor(t, f)
	p.cursor = 0
	drive(p, p.handleKey(keyMsg("enter")))
	p.status.Frida, p.status.FridaVersion = false, ""

	drive(p, p.handleKey(keyMsg("e")))
	if f.ensuredSerial != "emulator-5554" {
		t.Fatalf("ensured %q, want the selected serial", f.ensuredSerial)
	}
	if p.ensuring {
		t.Fatal("ensure never completed")
	}
	if p.status == nil || !p.status.Frida || p.status.FridaVersion != "17.10.1" {
		t.Fatalf("status = %#v, want frida running", p.status)
	}
	if !p.canContinue() {
		t.Fatal("continue blocked after a successful ensure")
	}
}

// A failed ensure is on screen verbatim and keeps the ensure/skip choice open.
func TestDevicesEnsureFailure(t *testing.T) {
	f := newFakeDevices()
	f.ensureErr = errors.New("device emulator-5554 is not rooted: `su 0 id -u` did not return 0")
	p := devicesPanelFor(t, f)
	p.stage = stageDeviceChecks
	p.status = &android.Status{Serial: "emulator-5554", Root: true, Frida: false}
	p.serial, p.online = "emulator-5554", true

	drive(p, p.handleKey(keyMsg("e")))
	if !strings.Contains(p.ensureErr, "not rooted") {
		t.Fatalf("ensureErr = %q", p.ensureErr)
	}
	out := stripANSI(p.render())
	if !strings.Contains(out, "ensure failed: device emulator-5554 is not rooted") {
		t.Fatalf("render hides the ensure failure:\n%s", out)
	}
	if p.canContinue() {
		t.Fatal("continue unlocked although ensure failed and frida was not skipped")
	}
}

// No stage may tear the frame open, at any panel width.
func TestDevicesRenderFitsWidth(t *testing.T) {
	f := newFakeDevices()
	for _, width := range []int{44, 64, 90} {
		p := newDevicesPanel(newTheme(true), f.seams())
		p.setWidth(width)
		p.update(devicesScannedMsg{report: &android.Report{ADB: "/very/long/path/to/platform-tools/adb", Devices: []android.Device{
			{Serial: "emulator-5554", State: "device", Model: "sdk_gphone64_x86_64_with_a_very_long_model_name",
				Packages: []string{"com.example.with.a.very.long.package.identifier"}},
			{Serial: "R58M12345", State: "unauthorized", Hint: "unauthorized - accept the RSA prompt on the device"},
		}}})
		stages := []struct {
			name  string
			setup func()
		}{
			{"devices", func() {}},
			{"checks-root", func() {
				p.stage = stageDeviceChecks
				p.serial = "emulator-5554"
				p.status = &android.Status{Serial: p.serial, Root: false, RootNote: "`su 0 id -u` did not return 0"}
			}},
			{"checks-frida", func() {
				p.stage = stageDeviceChecks
				p.status = &android.Status{Serial: p.serial, Root: true, Frida: false, FridaNote: "no frida-server at /data/local/tmp/frida-server"}
			}},
			{"checks-ensure-error", func() {
				p.stage = stageDeviceChecks
				p.ensuring = false
				p.ensureErr = "download https://github.com/frida/frida/releases/download/17.10.1/frida-server-17.10.1-android-x86_64.xz: dial tcp: i/o timeout"
			}},
			{"apps", func() {
				p.stage = stageDeviceApps
				p.apps = []frida.App{{Name: "A very long application display name that overflows", Identifier: "com.example.with.a.very.long.package.identifier"}}
			}},
			{"apps-ids-only", func() {
				p.stage = stageDeviceApps
				p.idsOnly = true
				p.applyScan(devicesScannedMsg{report: sampleReport()})
				p.serial = "emulator-5554"
				p.useDiscoverApps()
			}},
		}
		for _, s := range stages {
			p.stage = stageDeviceList
			p.serial = ""
			p.ensureErr = ""
			p.status = nil
			s.setup()
			for _, line := range strings.Split(p.render(), "\n") {
				if w := lipgloss.Width(line); w > width {
					t.Fatalf("%s at width %d: line is %d cells: %q", s.name, width, w, line)
				}
			}
		}
	}
}

// The selected device rides into the spawned child as PARRIER_ANDROID_DEVICE.
func TestLaunchCarriesAndroidDevice(t *testing.T) {
	m := pricesModel(t, sampleProfile())
	m.androidDevice = "emulator-5554"

	_, env := launchThroughFakeChild(t, m)
	if got := env["PARRIER_ANDROID_DEVICE"]; got != "emulator-5554" {
		t.Fatalf("PARRIER_ANDROID_DEVICE = %q, want the picked serial", got)
	}
}

// No device and no PARRIER_DEVICE_ADDR: the panel says how to enable discovery.
// A failed connect shows which address failed and why.
func TestDevicesEmptyStateCopy(t *testing.T) {
	f := newFakeDevices()
	f.report, f.discoverErr = nil, fmt.Errorf("%w; set PARRIER_DEVICE_ADDR (e.g. host.docker.internal:5555)", android.ErrNoDevices)
	p := newDevicesPanel(newTheme(true), f.seams())
	p.setWidth(100)
	drive(p, p.start())
	if out := stripANSI(p.render()); !strings.Contains(out, "PARRIER_DEVICE_ADDR") {
		t.Fatalf("render hides the enable hint:\n%s", out)
	}

	f.report = &android.Report{ADB: "/fake/adb", Devices: []android.Device{{Serial: "emulator-5554", State: "device"}},
		ConnectErrors: []string{"10.0.0.9:5555: connection refused"}}
	f.discoverErr = nil
	drive(p, p.scan())
	if out := stripANSI(p.render()); !strings.Contains(out, "10.0.0.9:5555: connection refused") {
		t.Fatalf("render hides the failed address:\n%s", out)
	}
}
