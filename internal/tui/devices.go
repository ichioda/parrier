package tui

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"charm.land/bubbles/v2/spinner"
	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"parrier/internal/android"
	"parrier/internal/frida"
)

// devicesStage is the picker's three-stage machine: pick a device, health-check
// it, pick an app off it.
type devicesStage int

const (
	stageDeviceList   devicesStage = iota // DEVICES: adb devices, r rescans
	stageDeviceChecks                     // CHECKS: root + frida-server strip
	stageDeviceApps                       // APPS: filterable app list
)

// adbHint is the actionable line under an adb resolution failure. The raw
// error is shown verbatim above it — never rewritten.
const adbHint = "hint: install Android platform-tools and add adb to PATH, or set ADB=/path/to/adb"

// devicesSeams are the host-side calls the panel makes. Production values run
// adb and the frida driver on the host; tests swap them so nothing headless
// needs a device.
type devicesSeams struct {
	discover func(ctx context.Context) (*android.Report, error)
	check    func(ctx context.Context, serial string) (*android.Status, error)
	ensure   func(ctx context.Context, serial string) (*android.FridaReport, error)
	listApps func(ctx context.Context) ([]frida.App, error)
	now      func() time.Time
}

// hostSeams is the production wiring. ADB is located per call so a PATH or
// $ADB change is picked up by the next rescan instead of at TUI startup.
func hostSeams() devicesSeams {
	return devicesSeams{
		discover: func(ctx context.Context) (*android.Report, error) {
			adbPath, err := android.LocateADB(nil, nil)
			if err != nil {
				return nil, err
			}
			addrs, err := android.AddrsFromEnv(nil)
			if err != nil {
				return nil, err
			}
			return android.Discover(ctx, android.Options{ADB: adbPath, Addrs: addrs})
		},
		check: func(ctx context.Context, serial string) (*android.Status, error) {
			adbPath, err := android.LocateADB(nil, nil)
			if err != nil {
				return nil, err
			}
			return android.CheckStatus(ctx, android.StatusOptions{ADB: adbPath, Device: serial})
		},
		// Ensure runs against the SELECTED serial: FridaOptions.Device exists,
		// so a second emulator is never the one that gets instrumented.
		ensure: func(ctx context.Context, serial string) (*android.FridaReport, error) {
			adbPath, err := android.LocateADB(nil, nil)
			if err != nil {
				return nil, err
			}
			return android.EnsureFridaServer(ctx, android.FridaOptions{ADB: adbPath, Device: serial})
		},
		// ponytail: ListApps drives frida's get_usb_device(), which takes no
		// serial — the app list is whichever USB device frida picks. The device
		// list and every check above are per-serial; add a --serial to
		// driver.py if the app list has to follow the selection too.
		listApps: frida.ListApps,
		now:      time.Now,
	}
}

// withDefaults layers the caller's overrides over the production seams.
func (s devicesSeams) withDefaults() devicesSeams {
	base := hostSeams()
	if s.discover != nil {
		base.discover = s.discover
	}
	if s.check != nil {
		base.check = s.check
	}
	if s.ensure != nil {
		base.ensure = s.ensure
	}
	if s.listApps != nil {
		base.listApps = s.listApps
	}
	if s.now != nil {
		base.now = s.now
	}
	return base
}

// The async results, one message per seam, each carrying its own error so the
// panel renders a failure instead of hanging on a spinner.
type (
	devicesScannedMsg struct {
		report *android.Report
		err    error
	}
	deviceChecksMsg struct {
		status *android.Status
		err    error
	}
	deviceEnsureMsg struct {
		report  *android.FridaReport
		err     error
		elapsed time.Duration
	}
	deviceAppsMsg struct {
		apps []frida.App
		err  error
	}
	// deviceEnsureTickMsg is the honest-progress tick: the frida-server asset is
	// ~32 MB and the install is push + chmod + launch, so the strip shows how
	// long the operation has actually been running.
	deviceEnsureTickMsg struct{}
)

// devicesPanel is the ctrl+d / /devices overlay. It owns DEVICES → CHECKS →
// APPS and hands one package id back to the welcome screen; it never spawns the
// engine.
type devicesPanel struct {
	seams devicesSeams

	stage    devicesStage
	devices  []android.Device
	adbPath  string
	scanning bool
	cursor   int
	// hover is the hit id the pointer is over (set by the model's motion
	// handler); a hovered row underlines, foreground-only (§7).
	hover string

	serial string // selected device serial; "" until a device is picked
	online bool

	errText    string // verbatim host failure (missing adb, discovery refused)
	adbMissing bool   // errText is ErrADBNotFound: the hint line belongs under it
	note       string // transient per-stage note (verbatim adb device hint, etc.)

	checking  bool
	status    *android.Status
	statusErr string
	fridaSkip bool // operator chose [esc] skip: root-only work
	ensuring  bool
	ensureAt  time.Time
	ensureDur time.Duration
	ensureErr string

	apps    []frida.App
	idsOnly bool // rows are adb package ids, not driver app names
	loading bool
	appsErr string
	filter  textinput.Model
	appSel  int

	picked string // android:// package id the operator chose
	closed bool

	spinner spinner.Model
	theme   theme
	width   int
}

func newDevicesPanel(th theme, seams devicesSeams) *devicesPanel {
	p := &devicesPanel{
		seams:   seams.withDefaults(),
		spinner: spinner.New(spinner.WithSpinner(spinner.Line)),
		theme:   th,
		width:   64,
	}
	p.filter = textinput.New()
	p.filter.Placeholder = "type to filter apps"
	p.filter.SetStyles(textinputStyles(th))
	p.setWidth(p.width)
	return p
}

// setTheme rebuilds the styles after a background flip.
func (p *devicesPanel) setTheme(th theme) {
	p.theme = th
	p.filter.SetStyles(textinputStyles(th))
}

func (p *devicesPanel) setWidth(w int) {
	p.width = w
	p.filter.SetWidth(max(w-8, 8))
}

// start is the panel's Init: scan immediately, because the DEVICES stage is the
// only thing it can usefully show first.
func (p *devicesPanel) start() tea.Cmd { return p.scan() }

// scan runs Discover asynchronously. Existing rows stay on screen during a
// rescan so `r` refreshes in place instead of blanking the list.
func (p *devicesPanel) scan() tea.Cmd {
	p.scanning = true
	p.errText, p.adbMissing = "", false
	discover := p.seams.discover
	return tea.Batch(p.spinner.Tick, func() tea.Msg {
		report, err := discover(context.Background())
		return devicesScannedMsg{report: report, err: err}
	})
}

func (p *devicesPanel) applyScan(msg devicesScannedMsg) tea.Cmd {
	p.scanning = false
	if msg.err != nil {
		// Verbatim: an adb that is missing, wedged, or refused says why far
		// better than a paraphrase would.
		p.errText = msg.err.Error()
		p.adbMissing = msg.err == android.ErrADBNotFound
		p.devices = nil
		p.cursor = 0
		return nil
	}
	p.adbPath = msg.report.ADB
	p.devices = msg.report.Devices
	p.errText = ""
	if len(msg.report.ConnectErrors) > 0 {
		p.errText = "adb connect failed: " + strings.Join(msg.report.ConnectErrors, "; ")
	}
	p.clampCursor()
	return nil
}

// update routes every message while the panel is open.
func (p *devicesPanel) update(msg tea.Msg) tea.Cmd {
	switch msg := msg.(type) {
	case spinner.TickMsg:
		if !p.busy() {
			return nil
		}
		var cmd tea.Cmd
		p.spinner, cmd = p.spinner.Update(msg)
		return cmd
	case devicesScannedMsg:
		return p.applyScan(msg)
	case deviceChecksMsg:
		p.checking = false
		if msg.err != nil {
			p.status, p.statusErr = nil, msg.err.Error()
			return nil
		}
		p.status, p.statusErr = msg.status, ""
		return nil
	case deviceEnsureMsg:
		return p.applyEnsure(msg)
	case deviceEnsureTickMsg:
		if !p.ensuring {
			return nil
		}
		p.ensureDur = p.seams.now().Sub(p.ensureAt)
		return p.ensureTick()
	case deviceAppsMsg:
		p.loading = false
		if msg.err != nil {
			// The ids Discover already pulled are still good enough to pick
			// from: show why the named list failed and fall back to them.
			p.appsErr = "frida list failed: " + msg.err.Error()
			p.useDiscoverApps()
			return nil
		}
		p.appsErr = ""
		p.apps = msg.apps
		sort.SliceStable(p.apps, func(i, j int) bool {
			return strings.ToLower(p.apps[i].Name) < strings.ToLower(p.apps[j].Name)
		})
		p.appSel = 0
		return nil
	case tea.PasteMsg:
		if p.stage == stageDeviceApps {
			var cmd tea.Cmd
			p.filter, cmd = p.filter.Update(msg)
			p.appSel = 0
			return cmd
		}
		return nil
	case tea.KeyPressMsg:
		return p.handleKey(msg)
	}
	return nil
}

func (p *devicesPanel) busy() bool { return p.scanning || p.checking || p.ensuring || p.loading }

func (p *devicesPanel) clampCursor() {
	p.cursor = min(max(p.cursor, 0), max(len(p.devices)-1, 0))
}

func (p *devicesPanel) handleKey(msg tea.KeyPressMsg) tea.Cmd {
	key := msg.Keystroke()
	switch p.stage {
	case stageDeviceApps:
		return p.handleAppsKey(msg, key)
	}

	switch p.stage {
	case stageDeviceList:
		switch key {
		case "esc":
			p.closed = true
		case "up":
			p.cursor--
			p.clampCursor()
		case "down":
			p.cursor++
			p.clampCursor()
		case "r":
			return p.scan()
		case "enter":
			return p.selectDevice(p.cursor)
		}
		return nil
	case stageDeviceChecks:
		switch key {
		case "e":
			return p.runEnsure()
		case "esc":
			// Spec: [esc] skips frida while the ensure offer is up, and is
			// otherwise "back one level". The offer wins on the first press so
			// root-only work stays one keystroke away.
			if p.offerEnsure() {
				p.fridaSkip = true
				p.note = "frida skipped · root-only work"
				return nil
			}
			p.stage, p.note = stageDeviceList, ""
			p.clampCursor()
			return nil
		case "enter":
			if !p.canContinue() {
				return nil
			}
			return p.enterApps()
		}
		return nil
	}
	return nil
}

// selectDevice moves DEVICES → CHECKS and kicks the probe. A device adb does not
// consider usable cannot be probed, so its own hint says why instead of a
// doomed scan.
func (p *devicesPanel) selectDevice(i int) tea.Cmd {
	if i < 0 || i >= len(p.devices) {
		return nil
	}
	d := p.devices[i]
	if !d.Online() {
		p.note = d.Hint
		if p.note == "" {
			p.note = "device state: " + d.State
		}
		return nil
	}
	p.serial, p.online = d.Serial, true
	p.stage = stageDeviceChecks
	p.status, p.statusErr, p.fridaSkip, p.ensureErr = nil, "", false, ""
	p.ensureDur = 0
	p.note = ""
	return p.runChecks()
}

func (p *devicesPanel) runChecks() tea.Cmd {
	p.checking = true
	check, serial := p.seams.check, p.serial
	return tea.Batch(p.spinner.Tick, func() tea.Msg {
		st, err := check(context.Background(), serial)
		return deviceChecksMsg{status: st, err: err}
	})
}

// runEnsure installs and launches the pinned frida-server on the selected
// device. The download is large, so the tick keeps an honest elapsed count on
// screen instead of a bare spinner that could be stuck.
func (p *devicesPanel) runEnsure() tea.Cmd {
	if p.ensuring {
		return nil
	}
	p.ensuring, p.ensureErr, p.ensureDur = true, "", 0
	p.ensureAt = p.seams.now()
	ensure, serial := p.seams.ensure, p.serial
	return tea.Batch(p.spinner.Tick, p.ensureTick(), func() tea.Msg {
		start := time.Now()
		report, err := ensure(context.Background(), serial)
		return deviceEnsureMsg{report: report, err: err, elapsed: time.Since(start)}
	})
}

func (p *devicesPanel) ensureTick() tea.Cmd {
	return tea.Tick(time.Second, func(time.Time) tea.Msg { return deviceEnsureTickMsg{} })
}

func (p *devicesPanel) applyEnsure(msg deviceEnsureMsg) tea.Cmd {
	p.ensuring = false
	p.ensureDur = msg.elapsed
	if msg.err != nil {
		p.ensureErr = msg.err.Error()
		return nil
	}
	if p.status == nil {
		p.status = &android.Status{Serial: p.serial}
	}
	p.status.Frida, p.status.FridaVersion = msg.report.OK, msg.report.Version
	p.status.FridaNote = msg.report.Action
	p.fridaSkip, p.ensureErr = false, ""
	p.note = fmt.Sprintf("frida-server %s %s in %s", msg.report.Version, msg.report.Action, msg.elapsed.Round(time.Second))
	return nil
}

// offerEnsure is the "[e] ensure · esc skip" state: frida cannot work and the
// operator has not decided yet.
func (p *devicesPanel) offerEnsure() bool {
	if p.ensuring || p.fridaSkip || p.ensuringFailed() {
		return false
	}
	return p.status != nil && p.status.Root && !p.status.Frida
}

// ensuringFailed keeps the offer off after a failed ensure: the error is on
// screen and [esc] skip is the way out.
func (p *devicesPanel) ensuringFailed() bool { return p.ensureErr != "" }

// canContinue gates CHECKS → APPS on a known root state. Frida is optional once
// it is running or skipped; without root it can never work, so there is nothing
// left to settle and the operator may continue with the warning on screen.
func (p *devicesPanel) canContinue() bool {
	if p.status == nil || p.checking {
		return false
	}
	return !p.status.Root || p.status.Frida || p.fridaSkip
}

// enterApps moves to APPS: named apps through the frida driver when frida is
// answering, otherwise the third-party ids Discover already read via adb.
func (p *devicesPanel) enterApps() tea.Cmd {
	p.stage = stageDeviceApps
	p.apps, p.appsErr, p.idsOnly, p.appSel = nil, "", false, 0
	p.filter.SetValue("")
	_ = p.filter.Focus()
	if p.status != nil && p.status.Frida {
		p.loading = true
		list := p.seams.listApps
		return tea.Batch(p.spinner.Tick, textinput.Blink, func() tea.Msg {
			apps, err := list(context.Background())
			return deviceAppsMsg{apps: apps, err: err}
		})
	}
	p.useDiscoverApps()
	return textinput.Blink
}

// useDiscoverApps is the ids-only fallback: the packages Discover already
// fetched for this serial, labelled so nobody mistakes them for app names.
func (p *devicesPanel) useDiscoverApps() {
	p.idsOnly = true
	p.apps = nil
	for _, d := range p.devices {
		if d.Serial != p.serial {
			continue
		}
		if d.Error != "" && p.appsErr == "" {
			p.appsErr = "pm list packages: " + d.Error
		}
		for _, id := range d.Packages {
			p.apps = append(p.apps, frida.App{Identifier: id})
		}
	}
	p.appSel = 0
}

func (p *devicesPanel) handleAppsKey(msg tea.KeyPressMsg, key string) tea.Cmd {
	switch key {
	case "esc":
		p.stage, p.note = stageDeviceChecks, ""
		p.filter.Blur()
		return nil
	case "up":
		if p.appSel > 0 {
			p.appSel--
		}
		return nil
	case "down":
		if p.appSel+1 < len(p.filteredApps()) {
			p.appSel++
		}
		return nil
	case "enter":
		apps := p.filteredApps()
		if p.appSel < len(apps) && apps[p.appSel].Identifier != "" {
			p.picked = apps[p.appSel].Identifier
			p.closed = true
		}
		return nil
	}
	var cmd tea.Cmd
	p.filter, cmd = p.filter.Update(msg)
	p.appSel = 0
	return cmd
}

// filteredApps is the type-to-filter view: case-insensitive substring over both
// the app name and its package id.
func (p *devicesPanel) filteredApps() []frida.App {
	needle := strings.ToLower(strings.TrimSpace(p.filter.Value()))
	if needle == "" {
		return p.apps
	}
	out := make([]frida.App, 0, len(p.apps))
	for _, a := range p.apps {
		if strings.Contains(strings.ToLower(a.Name), needle) || strings.Contains(strings.ToLower(a.Identifier), needle) {
			out = append(out, a)
		}
	}
	return out
}

// render draws one stage inside the shared box.
func (p *devicesPanel) render() string {
	s, _ := p.draw()
	return s
}

// draw renders one stage and records the clickable rows. The box carries a
// rounded border and one cell of padding on each side, so its content starts at
// box cell (2,1) — placeBox only adds the screen offset (see hits.go). Every row
// goes through plain/muted/row so a long device model or a raw adb error cannot
// tear the frame open.
func (p *devicesPanel) draw() (string, []hitRect) {
	st := p.theme
	inner := p.width - 4
	lines := []string{st.wordmark.Render("devices")}
	if p.errText != "" {
		for _, ln := range wrapIndent(p.errText, max(p.width-8, 16)) {
			lines = append(lines, p.muted(ln))
		}
		if p.adbMissing {
			lines = append(lines, p.muted(adbHint))
		}
	}
	if p.note != "" {
		for _, ln := range wrapIndent(p.note, max(p.width-8, 16)) {
			lines = append(lines, p.plain(ln))
		}
	}
	lines = append(lines, "")

	var (
		rows []string
		hits []hitRect
	)
	switch p.stage {
	case stageDeviceList:
		rows, hits = p.listStage(len(lines), inner)
	case stageDeviceChecks:
		rows, hits = p.checksStage(len(lines), inner)
	case stageDeviceApps:
		rows, hits = p.appsStage(len(lines), inner)
	}
	lines = append(lines, rows...)
	box := p.theme.box.Width(p.width).Render(lipgloss.JoinVertical(lipgloss.Left, lines...))
	return box, hits
}

// listStage is DEVICES. Every drawn device row is one click band: the first
// click selects it, the second probes it (selectDevice), like ↑↓ then enter.
func (p *devicesPanel) listStage(top, inner int) ([]string, []hitRect) {
	out := make([]string, 0, len(p.devices)+4)
	var hits []hitRect
	switch {
	case p.scanning:
		out = append(out, p.plain(p.spinner.View()+" scanning adb devices…"))
	case len(p.devices) == 0 && p.errText == "":
		out = append(out, p.muted("no devices · start an emulator, then press r"))
	}
	for i, d := range p.devices {
		model := d.Model
		if model == "" {
			model = "unknown model"
		}
		row := fmt.Sprintf("%s · %s · %s", d.Serial, model, d.State)
		switch {
		case i == p.cursor:
			out = append(out, p.row(true, false, row))
		case !d.Online():
			// Offline/unauthorized stay visible but dim: they are the reason a
			// device that "should" be there is not selectable.
			st := p.theme.dim
			if p.hover == hitDeviceRow+strconv.Itoa(i) {
				st = st.Underline(true) // hover: foreground-only (§7)
			}
			out = append(out, "  "+st.Render(p.plain(row)))
		default:
			out = append(out, p.row(false, p.hover == hitDeviceRow+strconv.Itoa(i), row))
		}
		// An offline device's row is clickable too: selectDevice reports its own
		// hint instead of starting a probe.
		hits = append(hits, boxRow(hitDeviceRow+strconv.Itoa(i), top+len(out)-1, inner))
	}
	if p.adbPath != "" {
		out = append(out, p.muted("adb: "+p.adbPath))
	}
	out = append(out, "", p.muted("↑↓ select · enter choose · r rescan · esc close"))
	return out, hits
}

// checksStage is CHECKS. The three action rows the stage offers are clickable
// and dispatch their own key, so a click can never mean something else.
func (p *devicesPanel) checksStage(top, inner int) ([]string, []hitRect) {
	out := []string{p.plain("device · " + p.serial), ""}
	var hits []hitRect
	addRow := func(id string, row string) {
		out = append(out, row)
		hits = append(hits, boxRow(id, top+len(out)-1, inner))
	}
	if p.checking {
		out = append(out, p.plain(p.spinner.View()+" checking root and frida-server…"))
	}
	if p.statusErr != "" {
		for _, ln := range wrapIndent(p.statusErr, max(p.width-8, 16)) {
			out = append(out, p.muted(ln))
		}
	}
	if p.status != nil {
		out = append(out, p.rootLine(), p.fridaLine())
		if !p.status.Root {
			out = append(out, p.theme.styleWarn.Render(p.plain("root unavailable · dynamic instrumentation needs a rooted device")))
		}
	}
	if p.offerEnsure() {
		out = append(out, "")
		addRow(hitDeviceEnsure, p.accent("[e]", "ensure · install pinned frida-server (large download)"))
		addRow(hitDeviceSkip, p.accent("[esc]", "skip · root-only work"))
	}
	if p.ensuring {
		out = append(out, "", p.plain(fmt.Sprintf("%s ensuring frida-server… %s elapsed",
			p.spinner.View(), p.ensureDur.Round(time.Second))))
	}
	if p.ensureErr != "" {
		for _, ln := range wrapIndent("ensure failed: "+p.ensureErr, max(p.width-8, 16)) {
			out = append(out, p.theme.styleErr.Render(p.plain(ln)))
		}
		addRow(hitDeviceEnsure, p.accent("[e]", "retry ensure"))
		addRow(hitDeviceSkip, p.accent("[esc]", "skip · root-only work"))
	}
	out = append(out, "")
	switch {
	case p.canContinue():
		addRow(hitDeviceContinue, p.accent("[enter]", "continue"))
	case p.checking:
		out = append(out, p.muted("[enter] continue · waiting for the root check"))
	default:
		out = append(out, p.muted("[enter] continue · settle frida first ([e] ensure · [esc] skip)"))
	}
	out = append(out, p.muted("esc back"))
	return out, hits
}

func (p *devicesPanel) rootLine() string {
	if p.status.Root {
		return p.theme.styleOK.Render("root") + p.plain(" available")
	}
	note := p.status.RootNote
	if note == "" {
		note = "su not available"
	}
	return p.theme.styleWarn.Render("root") + p.plain(" · "+note)
}

func (p *devicesPanel) fridaLine() string {
	switch {
	case p.fridaSkip:
		return p.muted("frida · skipped (root-only work)")
	case p.status.Frida:
		return p.theme.styleOK.Render("frida") + p.plain(" running "+p.status.FridaVersion)
	case !p.status.Root:
		return p.muted("frida · unavailable without root")
	}
	note := p.status.FridaNote
	if note == "" {
		note = "not running"
	}
	if p.status.FridaVersion != "" {
		note = "installed " + p.status.FridaVersion + " · not answering"
	}
	return p.theme.styleWarn.Render("frida") + p.plain(" · "+note)
}

func (p *devicesPanel) appsStage(top, inner int) ([]string, []hitRect) {
	apps := p.filteredApps()
	out := []string{p.plain("apps · " + p.serial), "", p.filter.View(), ""}
	var hits []hitRect

	state := fmt.Sprintf("%d of %d", len(apps), len(p.apps))
	if needle := strings.TrimSpace(p.filter.Value()); needle != "" {
		state += " · filter: " + needle
	}
	if p.idsOnly {
		// The label is the honest part: an id list is not an app list.
		if p.status != nil && p.status.Frida {
			state += " · ids only · frida list unavailable"
		} else {
			state += " · ids only · frida skipped"
		}
	}
	out = append(out, p.muted(state))
	if p.loading {
		out = append(out, p.plain(p.spinner.View()+" listing apps with frida…"))
	}
	if p.appsErr != "" {
		for _, ln := range wrapIndent(p.appsErr, max(p.width-8, 16)) {
			out = append(out, p.muted(ln))
		}
	}
	if len(p.apps) == 0 && !p.loading && p.appsErr == "" {
		out = append(out, p.muted("no apps on this device"))
	}
	if len(apps) == 0 && len(p.apps) > 0 {
		out = append(out, p.muted("no match · backspace widens the filter"))
	}
	for i, a := range apps {
		row := a.Identifier
		if a.Name != "" && a.Name != a.Identifier {
			row = a.Name + " (" + a.Identifier + ")"
		}
		if i == p.appSel {
			out = append(out, p.row(true, false, row))
		} else {
			out = append(out, p.row(false, p.hover == hitDeviceApp+strconv.Itoa(i), row))
		}
		hits = append(hits, boxRow(hitDeviceApp+strconv.Itoa(i), top+len(out)-1, inner))
	}
	out = append(out, "", p.muted("enter set target · esc back"))
	return out, hits
}

// click is the mouse path for the picker: a row selects on the first click and
// activates on the second; the three CHECKS action rows run their own key.
func (p *devicesPanel) click(id string) tea.Cmd {
	switch {
	case id == hitDeviceEnsure, id == hitDeviceSkip, id == hitDeviceContinue:
		if p.stage != stageDeviceChecks {
			return nil
		}
		switch id {
		case hitDeviceEnsure:
			return p.handleKey(tea.KeyPressMsg{Code: 'e'})
		case hitDeviceSkip:
			return p.handleKey(tea.KeyPressMsg{Code: tea.KeyEscape})
		}
		return p.handleKey(tea.KeyPressMsg{Code: tea.KeyEnter})
	case strings.HasPrefix(id, hitDeviceRow):
		n, ok := hitIndex(id, hitDeviceRow)
		if !ok || p.stage != stageDeviceList || n >= len(p.devices) {
			return nil
		}
		if p.cursor == n {
			return p.selectDevice(n)
		}
		p.cursor = n
	case strings.HasPrefix(id, hitDeviceApp):
		n, ok := hitIndex(id, hitDeviceApp)
		if !ok || p.stage != stageDeviceApps {
			return nil
		}
		if n >= len(p.filteredApps()) {
			return nil
		}
		if p.appSel == n {
			return p.handleKey(tea.KeyPressMsg{Code: tea.KeyEnter}) // pick this app
		}
		p.appSel = n
	}
	return nil
}

// wheel scrolls the device list or the app list three rows a notch.
func (p *devicesPanel) wheel(delta int) {
	switch p.stage {
	case stageDeviceList:
		if n := len(p.devices); n > 0 {
			p.cursor = wrapIndex(p.cursor+delta, n)
		}
	case stageDeviceApps:
		if n := len(p.filteredApps()); n > 0 {
			p.appSel = wrapIndex(p.appSel+delta, n)
		}
	}
}

// plain truncates a line to the panel's inner width; muted is its dim twin.
func (p *devicesPanel) plain(s string) string {
	return truncate(s, max(p.width-6, 8))
}

func (p *devicesPanel) muted(s string) string { return p.theme.muted.Render(p.plain(s)) }

// accent renders "key label", the key plain and the label accented.
func (p *devicesPanel) accent(key, label string) string {
	return p.plain(key+" ") + p.theme.selected.Render(p.plain(label))
}

func (p *devicesPanel) row(sel, hot bool, text string) string {
	text = truncate(text, max(p.width-6, 8))
	if sel {
		return p.theme.selected.Render("› " + text)
	}
	st := p.theme.base
	if hot {
		st = st.Underline(true) // hover: foreground-only (§7)
	}
	return "  " + st.Render(text)
}
