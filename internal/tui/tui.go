// Package tui implements Parrier's chat-first operator console.
//
// The welcome screen is UI v2 (the keymap overlay "UI v2 brief"): ONE chat box, a
// clickable context strip under it (target · model · budget), a slash palette,
// an inline target ask inside the conversation, and ONE runs pill in the
// footer area (⟳ spinner while a run screen is live, click or `r` opens the
// runs panel). There are no focus modes, no Tab cycling and no target field.
package tui

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"charm.land/bubbles/v2/spinner"
	"charm.land/bubbles/v2/textarea"
	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
	"image/color"

	"parrier/internal/agent"
	"parrier/internal/config"
	"parrier/internal/proxy"
	"parrier/internal/report"
)

const (
	footerLine    = "enter send · / commands · ctrl+r runs · esc interrupt · ? keys"
	askTargetLine = "add a target: URL, host, android://pkg, or an app file"
	askEmptyErr   = "enter a target: URL, host, android://pkg, or an app file"

	maxChips         = 4  // rendered inline; the rest collapse into "+N more"
	recentRunsLimit  = 12 // the recent-runs read budget: the panel is the run history
	maxRunsPanelRows = 16 // the runs list's visible-row budget
	promptMaxRows    = 5  // the prompt box grows to five wrapped rows, then scrolls
	maxPaletteRows   = 8
)

// Run starts the welcome console. It refuses to start without a TTY so piped
// or CI invocations exit instead of hanging on an interactive program.
func Run(args []string) int {
	if len(args) > 0 {
		fmt.Fprintf(os.Stderr, "parrier: chat takes no arguments (got %q)\n", args[0])
		return 1
	}
	if !isTTY(os.Stdin) {
		fmt.Fprintln(os.Stderr, "parrier: chat needs an interactive terminal (stdin is not a TTY)")
		return 1
	}
	// Sixel is a standalone command (`parrier logo`): a bubbletea UI repaints
	// over raw images and re-emitting on resize races the renderer, so the TUI
	// keeps the in-frame half-block logo.
	p := tea.NewProgram(newModel(runsRootDefault()))
	final, err := p.Run()
	if err != nil && !errors.Is(err, tea.ErrInterrupted) {
		fmt.Fprintf(os.Stderr, "parrier: chat: %v\n", err)
		return 1
	}
	// Leaving the running screen never kills the run: print how to come back. A
	// finished run is not alive, and a replay left nothing alive, so neither gets
	// a hint.
	if m, ok := final.(*model); ok && m.running != nil && !m.running.replay && !m.running.snapshot().Finished {
		fmt.Printf("\nrun left alive · attach with: parrier --attach %s\n", m.running.runName())
	}
	return 0
}

func isTTY(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// theme holds every style; rebuilt when the terminal background is known.
type theme struct {
	wordmark lipgloss.Style
	// markBlade and markStrike colour the brand mark: the bone blade and the
	// red strike with its spark.
	markBlade  lipgloss.Style
	markStrike lipgloss.Style
	muted      lipgloss.Style
	selected   lipgloss.Style
	box        lipgloss.Style
	chip       lipgloss.Style
	border     lipgloss.Style
	ta         textarea.Styles
	ti         textinput.Styles
	dark       bool

	// phase 2b render palette: one style per meaning, so a row's kind is read
	// from the color before the words.
	base          lipgloss.Style
	body          lipgloss.Style
	dim           lipgloss.Style
	dimItalic     lipgloss.Style
	styleLead     lipgloss.Style
	styleWorker   lipgloss.Style
	styleReviewer lipgloss.Style
	styleOK       lipgloss.Style
	styleErr      lipgloss.Style
	styleWarn     lipgloss.Style
	sevColor      map[string]color.Color
}

func newTheme(isDark bool) theme {
	lightDark := lipgloss.LightDark(isDark)
	// The palette is the Parrier mark: a bone blade parrying a strike-red
	// beam on black, with warm ash glow. The strike #FE422E (#B42E1D on light)
	// stays bright in the logo only. The UI accent is a pastel red: #F28B82 on
	// dark (≈7:1 on #1e1e1e), a dusty #B04A40 on light (≈5.5:1 on white, a
	// true pastel would fail contrast there). Bone is the blade, and becomes
	// ink on a light background.
	strike := lightDark(lipgloss.Color("#B42E1D"), lipgloss.Color("#FE422E"))
	accent := lightDark(lipgloss.Color("#B03A2E"), lipgloss.Color("#E05A47"))
	bone := lightDark(lipgloss.Color("#2A2724"), lipgloss.Color("#F0EDE5"))
	// Dim carries real content (labels, hints, footer), so it must still clear
	// WCAG 4.5:1: warm ash #6E6A63 on white ≈ 5.4:1, #8E8A82 on #1e1e1e ≈ 4.8:1.
	dim := lightDark(lipgloss.Color("#6E6A63"), lipgloss.Color("#8E8A82"))
	border := lightDark(lipgloss.Color("#D6D1C7"), lipgloss.Color("#3A3733"))

	var t theme
	t.dark = isDark
	t.wordmark = lipgloss.NewStyle().Foreground(bone).Bold(true)
	t.markBlade = lipgloss.NewStyle().Foreground(bone)
	t.markStrike = lipgloss.NewStyle().Foreground(strike)
	t.muted = lipgloss.NewStyle().Foreground(dim)
	t.border = lipgloss.NewStyle().Foreground(border)
	t.selected = lipgloss.NewStyle().Foreground(accent).Bold(true)
	t.box = lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(border).
		Padding(0, 1)
	t.chip = lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(border).
		Foreground(accent).
		Padding(0, 1).
		MarginRight(1)

	ta := textarea.DefaultStyles(isDark)
	ta.Focused.CursorLine = lipgloss.NewStyle()
	ta.Focused.Placeholder = lipgloss.NewStyle().Foreground(dim)
	ta.Focused.Selection = lipgloss.NewStyle().Underline(true)
	ta.Focused.Text = lipgloss.NewStyle()
	ta.Focused.Prompt = lipgloss.NewStyle().Foreground(accent)
	ta.Blurred.CursorLine = lipgloss.NewStyle()
	ta.Blurred.Selection = lipgloss.NewStyle().Underline(true)
	ta.Blurred.Prompt = lipgloss.NewStyle().Foreground(dim)
	ta.Cursor.Color = accent
	ta.Cursor.Shape = tea.CursorBar
	ta.Cursor.Blink = true
	t.ta = ta

	ti := textinput.DefaultStyles(isDark)
	ti.Focused.Placeholder = lipgloss.NewStyle().Foreground(dim)
	ti.Blurred.Placeholder = lipgloss.NewStyle().Foreground(dim)
	ti.Focused.Prompt = lipgloss.NewStyle().Foreground(accent)
	ti.Blurred.Prompt = lipgloss.NewStyle().Foreground(dim)
	ti.Cursor.Color = accent
	ti.Cursor.Shape = tea.CursorBar
	ti.Cursor.Blink = true
	t.ti = ti

	// Phase 2b families. Lead is the strike accent, reviewer emerald, the
	// worker family cold steel-cyan, system dim; ok/err/warn are reserved for
	// verdicts and gates.
	lead := accent
	green := lightDark(lipgloss.Color("#237A4B"), lipgloss.Color("#73C991"))
	worker := lightDark(lipgloss.Color("#2B5B84"), lipgloss.Color("#7DC4E4"))
	red := lightDark(lipgloss.Color("#B42318"), lipgloss.Color("#F14C4C"))
	amber := lightDark(lipgloss.Color("136"), lipgloss.Color("214"))

	t.base = lipgloss.NewStyle()
	t.body = lipgloss.NewStyle()
	t.dim = t.muted
	t.dimItalic = lipgloss.NewStyle().Foreground(dim).Italic(true)
	t.styleLead = lipgloss.NewStyle().Foreground(lead)
	t.styleWorker = lipgloss.NewStyle().Foreground(worker)
	t.styleReviewer = lipgloss.NewStyle().Foreground(green)
	t.styleOK = lipgloss.NewStyle().Foreground(green)
	t.styleErr = lipgloss.NewStyle().Foreground(red)
	t.styleWarn = lipgloss.NewStyle().Foreground(amber)
	t.sevColor = map[string]color.Color{
		"critical":      red,
		"high":          lightDark(lipgloss.Color("166"), lipgloss.Color("208")),
		"medium":        amber,
		"low":           lightDark(lipgloss.Color("33"), lipgloss.Color("75")),
		"info":          dim,
		"informational": dim,
	}
	return t
}

type model struct {
	width, height int
	contentW      int
	lineW         int // the context strip / recent list can be wider than the box
	theme         theme

	ta    textarea.Model
	chips []string

	target       string // the resolved target (drop, /target, devices pick)
	modeOverride Mode   // explicit override; "" follows ResolveTarget
	sugMode      Mode   // ResolveTarget(target), refreshed on every write
	ask          *targetAsk

	// The slash palette is derived from the box content starting with "/":
	// palSel is the highlighted row, palTop the scroll window, palClosed the
	// esc override that hides it without touching the text.
	palSel    int
	palTop    int
	palClosed bool

	// runsPanel is the recent-runs popup (same floating contract as the
	// providers and devices panels); nil while closed.
	runsPanel *runsPanel
	// The runs pill's spinner: ticks only while a run screen is tracked
	// (liveRuns transitions 0↔n start/stop the tick loop — no idle timer).
	runsSpinner spinner.Model
	// Docker gate: the TUI probes the daemon on start; while it is down a
	// modal asks the operator to start Docker Desktop and re-checks every
	// second instead of letting runs die on a late config_error.
	dockerWait   bool
	dockerErr    string
	dockerSpin   spinner.Model
	dockerChecks int
	// version is this build; updateLatest is a newer published release while
	// its popup is up ("" once dismissed or when there is none).
	version      string
	updateLatest string
	// focused tracks the terminal's focus (ReportFocus): a blurred window
	// stops the spinner tick so an unfocused console does not redraw.
	focused  bool
	runsSpin bool // the tick loop is running
	// pendingReplay is the run DIRECTORY chosen inside the runs panel; the main
	// Update consumes it right after updatePanels and opens the replay. It is a
	// path, not an index into m.runs: a liveness sweep rebuilds that list while
	// the panel is open, so an index picked earlier would open a different run.
	pendingReplay string

	runs []runInfo
	// runsLive is the last liveness sweep (run dir name → state); sweptAt is
	// when it ran, the throttle for riding the existing spinner tick. The
	// pill's live count reads this map, so it counts engines, not screens —
	// a foreign engine an earlier TUI instance spawned included.
	runsLive map[string]report.LiveState
	sweptAt  time.Time
	// liveRuns holds every run screen launched this session that has not been
	// released: multiple engagements run concurrently, m.running is just the
	// one being viewed. Inactive screens idle (their poll catches up on
	// activation) and their engine children are detached process groups.
	liveRuns []*runScreen
	feedback string

	// km is the `?` keymap overlay (see keymap.go): the one place the whole key
	// surface is written down. While it is open it owns the keys and the frame.
	km keymapState

	// hits is the clickable cells of the last render (see hits.go).
	hits hitTable
	// hoverID is the hit id the pointer moved over (welcome screen only; a
	// running screen keeps its own). Renderers style the matching clickable;
	// inputs (the prompt box, the ask field) never style on it.
	hoverID string

	// providers: the store path is fixed under ~/.parrier; the panel is nil
	// while the welcome screen owns the keys.
	providersPath string
	profiles      []providerProfile
	selID         string
	roleModels    map[string]roleModelAssignment
	posture       string
	privacy       bool // mask target data from the model provider
	// autoRun is the per-engagement launch choice: true runs the child
	// headless (no approvals/decisions) while this TUI monitors it.
	autoRun bool
	// coverageProfile is the per-engagement class-coverage gate; "light"
	// disables it. Set by the `coverage` settings row or /coverage.
	coverageProfile string
	// stopWhenDone makes the instruction in the box the goal: the run ends
	// once the agent accomplishes it. A preference like run mode: it survives
	// launches and is session-only (never persisted). Toggled by the box's
	// bottom border or /stop-when-done.
	stopWhenDone  bool
	eng           engineSettings
	panel         *providersPanel
	settingsPanel *settingsPanel

	// proxies: outbound proxy pool, injected and tested from the home /proxy panel.
	proxiesPath string
	proxyPool   *proxy.Pool
	proxyPanel  *proxyPanel

	// devices: the android picker overlay (/devices, the palette, or the
	// one-time auto-open when the box holds a bare android intent).
	// deviceSeams lets tests swap adb/frida for fakes; zero runs the host.
	deviceSeams   devicesSeams
	devicesPanel  *devicesPanel
	androidDevice string // serial picked last; forwarded as PARRIER_ANDROID_DEVICE
	extendDir     string // a run dir armed for extension: enter relaunches it with --resume
	// Prompt history (shell-style): ↑ on the box's first line recalls the
	// previous submitted prompt, ↓ walks forward. histIdx == len(history)
	// means "the live draft"; histDraft preserves it while browsing.
	promptHistory     []string
	histIdx           int
	histDraft         string
	devicesAutoOpened bool // the auto-open never nags twice
	// Depth: scanMode is the confirmed choice (empty = deep default); the
	// depthPanel is the scan-depth popup (same floating contract as the runs
	// panel), nil while closed.
	scanMode   string
	depthPanel *depthPanel

	runsRoot string
	budget   float64
	spawn    func(RunConfig) (*Supervisor, error) // tests swap this out
	running  *runScreen
}

// targetAsk is the inline missing-target reply: a system chat line plus its own
// mini input, drawn inside the conversation above the context strip. It owns
// the cursor while it is up; esc drops it and the directive stays in the box.
type targetAsk struct {
	input textinput.Model
	err   string
}

func newTargetAsk(th theme) *targetAsk {
	ti := textinput.New()
	ti.Prompt = "> "
	ti.Placeholder = "URL, host, android://pkg, or an app file"
	ti.SetStyles(th.ti)
	return &targetAsk{input: ti}
}

func newModel(runsRoot string) *model {
	th := newTheme(false)
	ta := newPromptBox("describe the task…", th.ta)

	m := &model{
		width:           80,
		height:          24,
		posture:         "balanced",
		theme:           th,
		ta:              ta,
		providersPath:   defaultProvidersPath(),
		proxiesPath:     proxy.DefaultPath(),
		runsRoot:        runsRoot,
		budget:          defaultBudget,
		runsSpinner:     spinner.New(spinner.WithSpinner(spinner.MiniDot)),
		focused:         true,
		dockerSpin:      spinner.New(spinner.WithSpinner(spinner.MiniDot)),
		autoRun:         true, // full auto is the default; interactive is opt-in per launch
		coverageProfile: "light",
		version:         agent.Version,
	}
	m.ta.SetStyles(m.theme.ta) // on m.ta, not the local copy: textarea.Model is a value
	m.syncTarget()
	m.refreshRuns()
	// A broken store only shows itself in the panel: the welcome strip it feeds
	// is decoration, so it must not turn startup into a hard failure.
	if f, err := (providerStore{path: m.providersPath}).load(); err == nil {
		m.profiles, m.selID = f.Profiles, f.Selected
		m.roleModels = copyRoleAssignments(f.RoleModels)
		if f.Posture != "" {
			m.posture = f.Posture
		}
		m.privacy = f.Privacy
		m.eng = f.engineSettings
	}
	m.proxyPool, _ = proxy.Load(m.proxiesPath)
	m.layout()
	return m
}

// newPromptBox is the shared prompt textarea for both screens. Its height is
// owned by the widget: DynamicHeight grows it to the wrapped row count it
// renders itself, clamped to promptMaxRows, and the viewport scrolls past that.
// Counting wrapped rows by hand would have to re-implement the widget's wrap.
func newPromptBox(placeholder string, st textarea.Styles) textarea.Model {
	ta := textarea.New()
	ta.Prompt = "› "
	ta.Placeholder = placeholder
	ta.ShowLineNumbers = false
	ta.KeyMap.InsertNewline.SetEnabled(false)
	ta.DynamicHeight = true
	ta.MinHeight = 1
	ta.MaxHeight = promptMaxRows
	// MaxHeight alone would also block new logical lines at five; the content
	// cap stays visual-row based so a multi-line paste is not eaten.
	ta.MaxContentHeight = 10000
	ta.SetStyles(st)
	return ta
}

// promptUpdate feeds the prompt textarea and keeps the cursor on screen.
func promptUpdate(ta textarea.Model, msg tea.Msg) (textarea.Model, tea.Cmd) {
	ta, cmd := ta.Update(msg)
	return promptAnchor(ta), cmd
}

// promptAnchor re-anchors the prompt's scroll on the cursor after new content
// arrived (paste, InsertString). textarea clamps its viewport against the
// previously rendered content, so a paste that grows past the box height would
// otherwise leave the cursor below the box until the next keystroke.
func promptAnchor(ta textarea.Model) textarea.Model {
	_ = ta.View()             // refresh the viewport's wrapped content
	ta.SetHeight(ta.Height()) // re-run the widget's cursor repositioning
	return ta
}

// Init focuses the one box and starts the cursor blink loop. The blink tick is
// what makes the cursor animate: Focus alone shows it once and stalls.
func (m *model) Init() tea.Cmd {
	cmds := []tea.Cmd{m.ta.Focus(), textarea.Blink, func() tea.Msg { return tea.RequestBackgroundColor() }}
	// Probe Docker up front: a dead daemon opens the gate modal instead of
	// letting a run die on a late config_error.
	cmds = append(cmds, probeDockerCmd(), checkUpdateCmd(m.version))
	return tea.Batch(cmds...)
}

func (m *model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if sc, ok := msg.(selCopiedMsg); ok {
		if sc.err != nil {
			m.feedback = "copy failed: " + sc.err.Error()
		} else {
			m.feedback = fmt.Sprintf("copied draft (%d chars)", sc.n)
		}
		return m, nil
	}
	// The Docker gate owns its probe/retry messages and its spinner ticks.
	switch msg.(type) {
	case dockerProbeMsg, dockerRetryMsg:
		return m, m.dockerGateUpdate(msg)
	}
	if u, ok := msg.(updateMsg); ok {
		m.updateLatest = u.latest
		return m, nil
	}
	// The update popup is modal while it shows: a key or click dismisses it
	// (ctrl+c still quits, which is how the operator goes to run the update).
	if m.updateLatest != "" && m.running == nil && !m.dockerWait {
		switch k := msg.(type) {
		case tea.KeyPressMsg:
			if k.Keystroke() == "ctrl+c" {
				return m, tea.Quit
			}
			m.updateLatest = ""
			return m, nil
		case tea.MouseClickMsg:
			m.updateLatest = ""
			return m, nil
		}
	}
	if tick, ok := msg.(spinner.TickMsg); ok && tick.ID == m.dockerSpin.ID() {
		var cmd tea.Cmd
		m.dockerSpin, cmd = m.dockerSpin.Update(msg)
		return m, cmd
	}
	if size, ok := msg.(tea.WindowSizeMsg); ok {
		m.width, m.height = size.Width, size.Height
		m.layout()
		if m.running != nil {
			m.running.setSize(size.Width, size.Height)
		}
		return m, nil
	}

	// The runs pill's spinner tick. Handled before every screen switch so the
	// loop survives while a run screen or panel is up; only this model's own
	// tick id is consumed (a closed panel's stray tick falls through to
	// nothing and its chain ends harmlessly).
	// Focus reporting (View.ReportFocus): blur drops the spinner loop, focus
	// re-arms it — an unfocused console must not spin.
	if _, ok := msg.(tea.BlurMsg); ok {
		m.focused = false
		if m.running != nil {
			m.running.focused = false
		}
		return m, nil
	}
	if _, ok := msg.(tea.FocusMsg); ok {
		m.focused = true
		if m.running != nil {
			m.running.focused = true
		}
		return m, m.syncRunsSpinner()
	}

	if tick, ok := msg.(spinner.TickMsg); ok && tick.ID == m.runsSpinner.ID() {
		if len(m.liveRuns) == 0 || !m.focused {
			m.runsSpin = false // idle or blurred: drop the loop, no timer runs
			return m, nil
		}
		// The liveness sweep rides the existing tick (no extra timer loop),
		// throttled so a spinning pill does not become a directory poller.
		if time.Since(m.sweptAt) >= sweepEvery {
			m.refreshRuns()
		}
		var cmd tea.Cmd
		m.runsSpinner, cmd = m.runsSpinner.Update(msg)
		return m, cmd
	}

	// Engine exits route by supervisor, not by whichever screen is active:
	// a background run finishing must mark ITS screen, and only that one.
	if em, ok := msg.(exitMsg); ok && em.sup != nil {
		for _, r := range m.liveRuns {
			if r.sup == em.sup {
				r.exited = &em.res
				r.poll(true)
			}
		}
		if m.running != nil && m.running.sup == em.sup {
			return m, m.running.Update(msg)
		}
		return m, nil
	}

	// Hover: pointer motion hit-tests the last frame's table and stores the id
	// the renderers style on (inputs are excluded at the styling sites, not
	// here). A running screen owns the frame and handles its own motion below.
	if mo, ok := msg.(tea.MouseMotionMsg); ok && m.running == nil {
		id, _ := m.hits.pick(mo.X, mo.Y)
		m.hoverID = id
		if m.runsPanel != nil {
			m.runsPanel.hover = id
		}
		if m.depthPanel != nil {
			m.depthPanel.hover = id
		}
		if m.devicesPanel != nil {
			m.devicesPanel.hover = id
		}
		if m.proxyPanel != nil {
			m.proxyPanel.hover = id
		}
		if m.settingsPanel != nil {
			m.settingsPanel.hover = id
		}
		if m.panel != nil {
			m.panel.hover = id
		}
		return m, nil
	}

	// The running screen owns every key while it is up.
	if m.running != nil {
		if bg, ok := msg.(tea.BackgroundColorMsg); ok {
			m.theme = newTheme(bg.IsDark())
			m.ta.SetStyles(m.theme.ta)
		}
		cmd := m.running.Update(msg)
		if r := m.running; r.detachView {
			r.detachView = false
			m.running = nil // the run keeps going: it stays in liveRuns
			// Detaching returns to a CLEAN welcome: the previous directive and
			// target must not linger — the run they launched already exists.
			m.resetWelcome()
			cmd = tea.Batch(cmd, m.focusBox())
			if r.openRuns {
				r.openRuns = false
				m.openRunsPanel()
			} else {
				m.feedback = liveRunName(r) + " keeps running · ctrl+r switches back"
			}
		}
		if m.running != nil && m.running.quitScreen {
			// /extend on a finished run: launch the -extended variation (fresh
			// dir, prior knowledge staged) before the screen goes away.
			var extend tea.Cmd
			dir, followUp := m.running.runDir, m.running.extendInstruction
			m.dropRun(m.running)
			m.running = nil
			m.resetWelcome()
			if followUp != "" && dir != "" {
				extend = m.extendRun(dir, followUp)
			}
			cmd = tea.Batch(cmd, extend, m.syncRunsSpinner())
		}
		return m, cmd
	}

	if m.runsPanel != nil {
		if bg, ok := msg.(tea.BackgroundColorMsg); ok {
			m.theme = newTheme(bg.IsDark())
			m.ta.SetStyles(m.theme.ta)
			m.runsPanel.setTheme(m.theme)
			return m, nil
		}
		if key, ok := msg.(tea.KeyPressMsg); ok && key.Keystroke() == "ctrl+c" {
			return m, tea.Quit
		}
		cmd := m.panelMouse(msg) // may pick a row and nil the panel
		if m.runsPanel == nil {
			// The click already chose: consume the replay it recorded (a live
			// switch navigates directly inside the click path).
			if dir := m.pendingReplay; dir != "" {
				m.pendingReplay = ""
				return m, tea.Batch(cmd, m.openReplay(dir))
			}
			return m, cmd
		}
		if t := m.runsPanel.switchTo; t != nil {
			m.runsPanel = nil
			return m, tea.Batch(cmd, m.switchToRun(t))
		}
		if dir := m.pendingReplay; dir != "" {
			m.pendingReplay = ""
			m.runsPanel = nil
			return m, tea.Batch(cmd, m.openReplay(dir))
		}
		if m.runsPanel != nil && m.runsPanel.closed {
			if x := m.runsPanel.extendIdx; x >= 0 {
				return m, tea.Batch(cmd, m.armExtend(x))
			}
			m.runsPanel = nil
			return m, tea.Batch(cmd, m.focusBox())
		}
		return m, cmd
	}
	if m.depthPanel != nil {
		if bg, ok := msg.(tea.BackgroundColorMsg); ok {
			m.theme = newTheme(bg.IsDark())
			m.ta.SetStyles(m.theme.ta)
			m.depthPanel.setTheme(m.theme)
			return m, nil
		}
		if key, ok := msg.(tea.KeyPressMsg); ok && key.Keystroke() == "ctrl+c" {
			return m, tea.Quit
		}
		cmd := m.panelMouse(msg) // may confirm a row and nil the panel
		if m.depthPanel != nil && m.depthPanel.picked >= 0 {
			m.confirmDepth()
			return m, tea.Batch(cmd, m.focusBox())
		}
		if m.depthPanel != nil && m.depthPanel.closed {
			m.depthPanel = nil
			return m, tea.Batch(cmd, m.focusBox())
		}
		return m, cmd
	}
	if m.settingsPanel != nil {
		if bg, ok := msg.(tea.BackgroundColorMsg); ok {
			m.theme = newTheme(bg.IsDark())
			m.ta.SetStyles(m.theme.ta)
			m.settingsPanel.setTheme(m.theme)
			return m, nil
		}
		if key, ok := msg.(tea.KeyPressMsg); ok && key.Keystroke() == "ctrl+c" {
			return m, tea.Quit
		}
		cmd := m.panelMouse(msg)
		if p := m.settingsPanel; p != nil && p.closed {
			m.settingsPanel = nil
			cmd = tea.Batch(cmd, m.openSettingsAt(p.goTab))
		}
		return m, cmd
	}
	if m.proxyPanel != nil {
		if bg, ok := msg.(tea.BackgroundColorMsg); ok {
			m.theme = newTheme(bg.IsDark())
			m.ta.SetStyles(m.theme.ta)
			m.proxyPanel.setTheme(m.theme)
			return m, nil
		}
		if key, ok := msg.(tea.KeyPressMsg); ok && key.Keystroke() == "ctrl+c" {
			return m, tea.Quit
		}
		cmd := m.panelMouse(msg)
		if p := m.proxyPanel; p != nil && p.closed {
			m.closeProxyPanel()
			return m, tea.Batch(cmd, m.openSettingsAt(p.goTab))
		}
		return m, cmd
	}
	if m.devicesPanel != nil {
		if bg, ok := msg.(tea.BackgroundColorMsg); ok {
			m.theme = newTheme(bg.IsDark())
			m.ta.SetStyles(m.theme.ta)
			m.devicesPanel.setTheme(m.theme)
			return m, nil
		}
		if key, ok := msg.(tea.KeyPressMsg); ok && key.Keystroke() == "ctrl+c" {
			return m, tea.Quit
		}
		cmd := m.panelMouse(msg)
		if id := m.devicesPanel.picked; id != "" {
			m.devicesPanel.picked = ""
			m.closeDevicesPanel()
			// The panel only fills the target: Enter still launches.
			m.setTargetField("android://" + id)
			m.feedback = "target: android://" + id + " · press enter to launch"
			return m, tea.Batch(cmd, m.focusBox())
		}
		if m.devicesPanel.closed {
			m.closeDevicesPanel()
			return m, tea.Batch(cmd, m.focusBox())
		}
		return m, cmd
	}

	if m.panel != nil {
		if bg, ok := msg.(tea.BackgroundColorMsg); ok {
			m.theme = newTheme(bg.IsDark())
			m.ta.SetStyles(m.theme.ta)
			m.panel.setTheme(m.theme)
			return m, nil
		}
		cmd := m.panelMouse(msg)
		if p := m.panel; p != nil && p.closed {
			m.closePanel()
			return m, tea.Batch(cmd, m.openSettingsAt(p.goTab))
		}
		return m, cmd
	}

	// Mouse on the welcome screen. Panels dispatched their own rows above, so a
	// click there flows through the same close/pick handling a key does.
	switch msg := msg.(type) {
	case tea.MouseClickMsg:
		return m, m.onClick(msg)
	case tea.MouseWheelMsg:
		return m, m.onWheel(msg)
	}

	switch msg := msg.(type) {
	case tea.BackgroundColorMsg:
		m.theme = newTheme(msg.IsDark())
		m.ta.SetStyles(m.theme.ta)
		if m.ask != nil {
			m.ask.input.SetStyles(m.theme.ti)
		}
		return m, nil
	case tea.PasteMsg:
		logKeyEvent("welcome", msg, true)
		if m.km.open {
			return m, nil // the keymap hides the box: a paste has nowhere to land
		}
		return m.hoistPaste(msg.Content)
	case tea.KeyPressMsg:
		if cmd, handled := m.handleKey(msg); handled {
			return m, cmd
		}
	}

	// Unhandled input goes to whatever holds the cursor: the inline target ask
	// while it is up, otherwise the one box. Typing re-opens a palette the
	// operator closed with esc.
	var cmd tea.Cmd
	if m.ask != nil {
		m.ask.input, cmd = m.ask.input.Update(msg)
		m.ask.err = ""
		return m, cmd
	}
	m.palClosed = false
	m.ta, cmd = promptUpdate(m.ta, msg)
	if auto := m.maybeAutoOpenDevices(); auto != nil {
		return m, auto
	}
	return m, cmd
}

func (m *model) View() tea.View {
	if m.running != nil {
		return m.running.View()
	}
	// The Docker gate is modal: it covers the home until the daemon answers.
	if m.dockerWait {
		v := tea.NewView(m.dockerGateView())
		v.AltScreen = true
		v.WindowTitle = "parrier · docker offline"
		return v
	}
	if m.updateLatest != "" {
		v := tea.NewView(m.updateView())
		v.AltScreen = true
		v.MouseMode = tea.MouseModeCellMotion // a click dismisses
		v.WindowTitle = "parrier · update available"
		return v
	}
	v := tea.NewView(m.render())
	v.AltScreen = true
	v.MouseMode = tea.MouseModeAllMotion // hover needs motion without buttons (audit #1)
	v.WindowTitle = "parrier"
	if t := strings.TrimSpace(m.target); t != "" {
		v.WindowTitle = "parrier · " + t
	}
	v.ReportFocus = true // blur pauses the spinner tick
	return v
}

// handleKey consumes the keys the console owns; everything else goes to the
// box (or to the inline target ask while it is up). There is one focus, so no
// key has to guess which widget owns it.
func (m *model) handleKey(msg tea.KeyPressMsg) (cmd tea.Cmd, handled bool) {
	defer func() { logKeyEvent("welcome", msg, handled) }()
	key := msg.Keystroke()

	if key == "ctrl+c" {
		return tea.Quit, true
	}
	// The keymap overlay is modal: nothing underneath it takes keys.
	if m.km.open {
		m.km.handleKey(msg)
		return nil, true
	}
	if m.ask != nil {
		return m.askKey(key)
	}
	if m.paletteOpen() {
		switch key {
		case "up":
			m.movePalSel(-1)
			return nil, true
		case "down":
			m.movePalSel(1)
			return nil, true
		case "enter":
			return m.paletteEnter(), true
		case "esc":
			m.palClosed = true // back to plain text, the typed command stays
			return nil, true
		case "tab":
			return nil, true // reserved: tab never cycles anything on welcome
		}
		return nil, false // typing filters the palette (the box takes the keys)
	}

	switch key {
	case "enter":
		return m.submit(), true
	case "up":
		// Shell-style prompt history: only on the box's FIRST line, so ↑
		// still moves the cursor through a multi-line draft everywhere else.
		if m.ta.Line() == 0 && m.histPrev() {
			return nil, true
		}
	case "down":
		if m.histNext() {
			return nil, true
		}
	case "ctrl+l":
		// Toggle the per-engagement run mode: the settings row's keyboard half
		// (click is the other). ctrl+l is free on welcome — the textarea binds
		// no chord with that letter and no other screen does either.
		m.toggleRunMode()
		return nil, true
	case "ctrl+y":
		// Copy the draft: prompts must be copyable (no transcript selection
		// exists on welcome, so the chord is the copy mechanism).
		draft := m.ta.Value()
		if strings.TrimSpace(draft) == "" {
			m.feedback = "nothing to copy"
			return nil, true
		}
		return func() tea.Msg {
			err := writeClipboard(draft)
			return selCopiedMsg{n: len(draft), err: err}
		}, true
	case "esc":
		return nil, true // nothing to interrupt on welcome; panels own their esc
	case "tab", "shift+tab":
		return nil, true // reserved (principle 1: one box, no mode cycling)
	case "backspace":
		if strings.TrimSpace(m.ta.Value()) == "" && len(m.chips) > 0 {
			return m.popChip(), true
		}
	}
	if key == "?" && strings.TrimSpace(m.ta.Value()) == "" {
		// `?` opens the keymap instead of printing a hint line; with a draft typed
		// it stays a character in the box.
		m.km.show()
		return nil, true
	}
	// `ctrl+r` is the runs pill's keyboard half (the pill is its click half). A
	// plain `r` is ALWAYS a character: a bare-key gate on "empty box" still
	// swallows the first letter of drafts like "review ...", and first letters
	// are common text. A chord never collides, so no gate is needed.
	if key == "ctrl+r" {
		m.openRunsPanel()
		return nil, true
	}
	return nil, false
}

// askKey handles the keys the inline target ask owns. Anything else falls
// through to the mini input.
func (m *model) askKey(key string) (tea.Cmd, bool) {
	switch key {
	case "enter":
		return m.answerAsk(), true
	case "esc":
		m.ask = nil // the directive stayed in the box all along
		m.feedback = ""
		return m.focusBox(), true
	case "/":
		// An empty mini row may hold a path (/tmp/app.apk on unix), so only an
		// empty one routes to the command palette; after a character, / is text.
		if m.ask.input.Value() == "" {
			m.ask = nil
			m.ta.SetValue("/")
			m.ta = promptAnchor(m.ta)
			return m.focusBox(), true
		}
	case "tab", "shift+tab":
		return nil, true
	}
	return nil, false
}

// panelMouse routes a mouse message to the open overlay: the table's ids name
// the row, the panel owns what a click on it means. Everything else goes to the
// panel's own update.
func (m *model) panelMouse(msg tea.Msg) tea.Cmd {
	switch msg := msg.(type) {
	case tea.MouseClickMsg:
		if msg.Button != tea.MouseLeft {
			return nil
		}
		id, ok := m.hits.pick(msg.X, msg.Y)
		if !ok {
			return nil
		}
		logFlow("panel", "click x=%d y=%d id=%q", msg.X, msg.Y, id)
		if m.depthPanel != nil {
			return m.depthPanel.click(id)
		}
		if m.runsPanel != nil {
			cmd := m.runsPanel.click(id)
			if t := m.runsPanel.switchTo; t != nil {
				m.runsPanel = nil
				return m.switchToRun(t)
			}
			if p := m.runsPanel.picked; p >= 0 {
				m.runsPanel.picked = -1
				m.pendingReplay = m.runsPanel.pickedDir
				m.runsPanel.pickedDir = ""
			}
			if m.runsPanel != nil && m.runsPanel.closed {
				m.runsPanel = nil
			}
			return cmd
		}
		if m.devicesPanel != nil {
			return m.devicesPanel.click(id)
		}
		if m.settingsPanel != nil {
			return m.settingsPanel.click(id)
		}
		if m.proxyPanel != nil {
			return m.proxyPanel.click(id)
		}
		return m.panel.click(id)
	case tea.MouseWheelMsg:
		delta := wheelDelta(msg)
		if m.depthPanel != nil {
			m.depthPanel.wheel(delta)
			return nil
		}
		if m.runsPanel != nil {
			m.runsPanel.wheel(delta)
			return nil
		}
		if m.devicesPanel != nil {
			m.devicesPanel.wheel(delta)
			return nil
		}
		if m.settingsPanel != nil {
			m.settingsPanel.wheel(delta)
			return nil
		}
		if m.proxyPanel != nil {
			m.proxyPanel.wheel(delta)
			return nil
		}
		m.panel.wheel(delta)
		return nil
	}
	if m.depthPanel != nil {
		return m.depthPanel.update(msg)
	}
	if m.runsPanel != nil {
		m.runsPanel.setTheme(m.theme)
		cmd := m.runsPanel.update(msg)
		if t := m.runsPanel.switchTo; t != nil {
			m.runsPanel = nil
			return tea.Batch(cmd, m.switchToRun(t))
		}
		if p := m.runsPanel.picked; p >= 0 {
			m.runsPanel.picked = -1
			m.pendingReplay = m.runsPanel.pickedDir
			m.runsPanel.pickedDir = ""
			m.runsPanel = nil
			return cmd
		}
		if x := m.runsPanel.extendIdx; x >= 0 {
			return tea.Batch(cmd, m.armExtend(x))
		}
		if m.runsPanel != nil && m.runsPanel.closed {
			m.runsPanel = nil
		}
		return cmd
	}
	if m.devicesPanel != nil {
		return m.devicesPanel.update(msg)
	}
	if m.settingsPanel != nil {
		return m.settingsPanel.update(msg)
	}
	if m.proxyPanel != nil {
		return m.proxyPanel.update(msg)
	}
	if m.panel != nil {
		return m.panel.update(msg)
	}
	return nil
}

// dropRun stops tracking a screen (the run is finished and released).
func (m *model) dropRun(r *runScreen) {
	for i, x := range m.liveRuns {
		if x == r {
			m.liveRuns = append(m.liveRuns[:i], m.liveRuns[i+1:]...)
			return
		}
	}
}

// switchToRun views a live run screen again: it keeps its supervisor and event
// state; the poll tail catches up from where it stopped.
func (m *model) switchToRun(r *runScreen) tea.Cmd {
	m.running = r
	r.setSize(m.width, m.height)
	return r.Init()
}

// onClick runs the keyboard action a clicked cell stands for. Ids come from the
// last render, so every id names a widget that really is on screen.
func (m *model) onClick(msg tea.MouseClickMsg) tea.Cmd {
	if msg.Button != tea.MouseLeft {
		return nil
	}
	id, ok := m.hits.pick(msg.X, msg.Y)
	if !ok {
		return nil
	}
	logFlow("welcome", "click x=%d y=%d id=%q", msg.X, msg.Y, id)
	switch {
	case id == hitWelcomePrompt:
		// Clicking the box dismisses a pending ask: the cursor the operator
		// clicked is the one that gets the keys.
		m.ask = nil
		return m.focusBox()
	case id == hitWelcomeAsk:
		if m.ask != nil {
			return m.ask.input.Focus()
		}
	case strings.HasPrefix(id, hitWelcomePal):
		if i, ok := hitIndex(id, hitWelcomePal); ok {
			return m.clickPaletteRow(i)
		}
	case strings.HasPrefix(id, hitWelcomeChip):
		if i, ok := hitIndex(id, hitWelcomeChip); ok {
			return m.removeChip(i)
		}
	case id == hitRecentToggle:
		if m.runsPanel == nil {
			m.openRunsPanel()
		} else {
			m.runsPanel = nil
		}
		return nil
	case strings.HasPrefix(id, hitKeyGroup):
		m.km.click(id)
	case strings.HasPrefix(id, hitWelcomeStrip):
		return m.clickStrip(strings.TrimPrefix(id, hitWelcomeStrip))
	}
	return nil
}

// clickStrip is what a context-strip segment stands for: the target segment
// cycles the mode override (or starts a target when there is none), model opens
// the provider panel, budget prefills the inline budget input.
func (m *model) clickStrip(seg string) tea.Cmd {
	switch seg {
	case "target":
		if strings.TrimSpace(m.target) == "" {
			// A draft that IS a single resolvable target is adopted directly —
			// the operator pasted a URL and clicked it: inject, don't make them
			// retype it behind a /target prefix.
			if res, ok := singleTarget(m.ta.Value()); ok {
				m.setTargetField(res.Target)
				m.ta.Reset()
				m.ta = promptAnchor(m.ta)
				mode, overridden := m.modeState()
				m.feedback = fmt.Sprintf("target: %s · mode: %s%s", res.Target, mode, overrideNote(overridden))
				return m.maybeAutoOpenDevices()
			}
			return m.prefill("target")
		}
		m.cycleMode(false)
		return m.maybeAutoOpenDevices()
	case "settings":
		return m.openSettingsAt(setModel)
	case "model":
		return m.openPanel()
	case "budget":
		return m.prefill("budget")
	case "depth":
		m.openDepth()
		return nil
	case "posture":
		return m.cyclePosture()
	case "privacy":
		return m.togglePrivacy()
	case "coverage":
		m.cycleCoverage()
		return nil
	case "stopdone":
		m.setStopWhenDone(!m.stopWhenDone)
		return nil
	case "runmode":
		m.toggleRunMode()
		return nil
	case "proxy":
		return m.openProxyPanel()
	case "effort":
		return m.setEffort("")
	}
	return nil
}

// onWheel scrolls the palette selection when the pointer is over its rows (one
// row a notch). The recent runs have no selection: a click opens the run.
func (m *model) onWheel(msg tea.MouseWheelMsg) tea.Cmd {
	delta := wheelDelta(msg)
	if delta == 0 {
		return nil
	}
	if m.km.open {
		m.km.scrollBy(delta)
		return nil
	}
	if id, ok := m.hits.pick(msg.X, msg.Y); ok && strings.HasPrefix(id, hitWelcomePal) {
		step := 1
		if delta < 0 {
			step = -1
		}
		m.movePalSel(step)
	}
	return nil
}

// clickPaletteRow executes the filtered row the click landed on. The rows are
// regenerated here, so the index is validated against what is on screen now.
func (m *model) clickPaletteRow(i int) tea.Cmd {
	rows := m.paletteRows()
	if i < 0 || i >= len(rows) {
		return nil
	}
	m.palSel = i
	return m.paletteEnter()
}

func (m *model) movePalSel(n int) {
	rows := m.paletteRows()
	if len(rows) == 0 {
		return
	}
	m.palSel = max(0, min(m.palSel+n, len(rows)-1))
}

// removeChip drops one attachment chip by index; backspace drops the last.
func (m *model) removeChip(i int) tea.Cmd {
	if i < 0 || i >= len(m.chips) {
		return nil
	}
	m.chips = append(m.chips[:i], m.chips[i+1:]...)
	m.feedback = plural(len(m.chips), "attachment", "attachments") + " left"
	return nil
}

// focusBox hands the cursor back to the one box.
func (m *model) focusBox() tea.Cmd {
	return tea.Batch(m.ta.Focus(), textarea.Blink)
}

// popChip drops the last attachment chip.
func (m *model) popChip() tea.Cmd {
	m.chips = m.chips[:len(m.chips)-1]
	m.feedback = plural(len(m.chips), "attachment", "attachments") + " left"
	return nil
}

// openPanel draws the provider configurator over the welcome screen. The
// store is re-read on open so a file edited outside the TUI is picked up.
func (m *model) openPanel() tea.Cmd {
	m.panel = newProvidersPanel(providerStore{path: m.providersPath}, m.theme)
	m.panel.setWidth(m.contentW)
	m.ta.Blur() // no second cursor behind the panel
	return textinput.Blink
}

// closePanel hands the panel's list back to the welcome screen.
func (m *model) closePanel() {
	if m.panel != nil {
		m.profiles, m.selID = m.panel.profiles, m.panel.selected
		m.roleModels = copyRoleAssignments(m.panel.roleModels)
		m.posture = m.panel.posture
		m.privacy = m.panel.privacy
		m.eng = m.panel.eng
	}
	m.panel = nil
}

// openSettingsAt opens the /settings surface that owns tab n: the model
// panel (model, roles), the proxy panel, or the settings panel for the rest.
// n < 0 is "closed for good": the cursor goes back to the box.
func (m *model) openSettingsAt(n int) tea.Cmd {
	if n < 0 {
		return m.focusBox()
	}
	switch n = wrapIndex(n, len(settingsTabs)); n {
	case setModel, setRoles:
		cmd := m.openPanel()
		m.panel.gotoTab(n)
		return cmd
	case setProxy:
		return m.openProxyPanel()
	}
	cmd := m.openSettingsPanel()
	m.settingsPanel.setTab(n)
	return cmd
}

// openSettingsPanel draws the /settings tabs over the welcome screen.
func (m *model) openSettingsPanel() tea.Cmd {
	m.settingsPanel = newSettingsPanel(m)
	m.ta.Blur()
	return textinput.Blink
}

// openProxyPanel draws the outbound proxy pool editor and health checker.
func (m *model) openProxyPanel() tea.Cmd {
	m.proxyPanel = newProxyPanel(m.proxyPool, m.theme)
	m.proxyPanel.setWidth(m.contentW)
	m.ta.Blur()
	return textinput.Blink
}

func (m *model) closeProxyPanel() {
	m.proxyPanel = nil
}

// openDevicesPanel draws the android device/app picker over the welcome screen
// and starts its adb scan. The scan is async: the panel is usable (and
// cancellable) while adb answers.
func (m *model) openDevicesPanel() tea.Cmd {
	if m.devicesPanel != nil {
		return nil
	}
	m.devicesPanel = newDevicesPanel(m.theme, m.deviceSeams)
	m.devicesPanel.setWidth(m.contentW)
	m.ta.Blur() // no second cursor behind the panel
	return m.devicesPanel.start()
}

// closeDevicesPanel remembers the selected device. The launch env carries it so
// an in-run ensure_frida targets the same emulator the operator picked.
func (m *model) closeDevicesPanel() {
	if p := m.devicesPanel; p != nil && p.serial != "" {
		m.androidDevice = p.serial
	}
	m.devicesPanel = nil
}

// maybeAutoOpenDevices opens the picker once per session when the box holds a
// bare android intent (`android://`, `android:`) and no target is set yet. Once
// only: a hint is not a nag.
func (m *model) maybeAutoOpenDevices() tea.Cmd {
	if m.devicesAutoOpened || m.devicesPanel != nil || m.panel != nil || m.ask != nil {
		return nil
	}
	switch strings.ToLower(strings.TrimSpace(m.ta.Value())) {
	case "android://", "android:":
	default:
		return nil
	}
	m.devicesAutoOpened = true
	return m.openDevicesPanel()
}

// openReplay hands one recent run to the read-only replay screen: the same
// transcript/rail/header a live run renders, built from events.ndjson on disk.
// A missing log is an inline error on that screen, never a broken welcome.
func (m *model) openReplay(dir string) tea.Cmd {
	if dir == "" {
		return nil
	}
	logFlow("welcome", "replay dir=%s", dir)
	m.ta.Blur()
	m.running = newReplayScreen(dir, m.theme, m.width, m.height)
	return m.running.Init()
}

// hoistPaste routes a bracketed paste. FILES the operator throws in
// (APK/archive/dir paths; Windows Terminal drag&drop arrives as "C:\path")
// are targets: one fills an empty target (a drop while the inline ask is up
// answers it), an occupied target chips them. URLs, hosts and android://
// intents stay PROSE in the box — target adoption is explicit (/target,
// the target knob), never passive detection.
func (m *model) hoistPaste(content string) (tea.Model, tea.Cmd) {
	// A pasted command is text, not a path: extractPaths would read "/budget" as
	// an absolute path.
	if c, ok := parseSlash(content); ok {
		if _, known := paletteLookup(c.name); known {
			m.ta.InsertString(strings.TrimSpace(content))
			m.ta = promptAnchor(m.ta)
			return m, m.focusBox()
		}
	}
	pastedPaths, _ := extractPaths(content)
	if res, ok := singleTarget(content); ok && (m.ask != nil || len(pastedPaths) > 0) {
		if strings.TrimSpace(m.target) == "" || m.ask != nil {
			m.setTargetField(res.Target)
			if m.ask != nil {
				m.ask = nil // the drop answered the inline ask
				m.ta.Focus()
			}
			mode, overridden := m.modeState()
			m.feedback = fmt.Sprintf("target: %s · mode: %s%s", res.Target, mode, overrideNote(overridden))
			return m, nil
		}
		// The target is taken: a second FILE is an attachment, not a replace.
		m.addChip(res.Target)
		m.feedback = "target already set · added as an attachment"
		return m, nil
	}

	// While the ask is up the cursor is in its mini input, so a non-target paste
	// belongs there (it will be validated on enter like typed text).
	if m.ask != nil {
		m.ask.input.SetValue(m.ask.input.Value() + content)
		m.ask.input.CursorEnd()
		return m, nil
	}

	paths, rest := extractPaths(content)
	for _, p := range paths {
		m.addChip(p)
	}
	if rest != "" {
		m.ta.InsertString(rest)
		m.ta = promptAnchor(m.ta)
	}
	if len(paths) > 0 {
		m.feedback = fmt.Sprintf("attached %s · backspace removes the last", plural(len(paths), "path", "paths"))
	}
	return m, m.maybeAutoOpenDevices()
}

// singleTarget reports the paste as one target when it holds exactly one path
// or one non-path token that ResolveTarget can classify. Multiple paths and
// path+prose stay attachments (chips + draft), exactly as before.
func singleTarget(content string) (TargetResult, bool) {
	paths, rest := extractPaths(content)
	switch {
	case len(paths) > 1:
		return TargetResult{}, false
	case len(paths) == 1 && strings.TrimSpace(rest) != "":
		return TargetResult{}, false
	case len(paths) == 0 && len(strings.Fields(rest)) != 1:
		return TargetResult{}, false
	}
	res := ResolveTarget(content, nil)
	return res, res.Found
}

func (m *model) addChip(p string) {
	for _, existing := range m.chips {
		if existing == p {
			return
		}
	}
	m.chips = append(m.chips, p)
}

// submit handles Enter in the one box: slash commands run locally, and anything
// else launches once the target is known. With no target it opens the inline
// ask in the conversation and keeps the directive exactly where it is.
func (m *model) submit() tea.Cmd {
	raw := strings.TrimSpace(m.ta.Value())
	logFlow("welcome", "submit raw=%d target=%q", len(raw), m.target)

	if raw != "" && strings.HasPrefix(raw, "/") {
		cmd, ok := parseSlash(raw)
		if !ok {
			m.ta.Reset()
			m.feedback = "commands: " + paletteNames()
			return nil
		}
		return m.runSlash(cmd)
	}

	if raw == "" {
		if m.extendDir != "" {
			m.feedback = "extension ready · type the instruction first (/clear cancels)"
			return nil
		}
		if m.target == "" && len(m.chips) == 0 {
			return nil // silent: nothing to act on
		}
		if m.target == "" {
			m.feedback = "attachments waiting · describe the task"
			return nil
		}
	}

	// No target yet and the whole box IS one target (the placeholder asks for
	// exactly that): enter adopts it instead of treating it as a task and then
	// asking for a target. Nothing launches — the next enter does.
	if strings.TrimSpace(m.target) == "" && m.extendDir == "" && len(m.chips) == 0 {
		if res, ok := singleTarget(raw); ok {
			m.recordPrompt(raw)
			m.setTargetField(res.Target)
			m.ta.Reset()
			m.ta = promptAnchor(m.ta)
			mode, overridden := m.modeState()
			m.feedback = fmt.Sprintf("target set: %s (%s%s) · describe the task or press enter", res.Target, mode, overrideNote(overridden))
			return m.maybeAutoOpenDevices()
		}
	}

	res := m.resolved()
	if m.extendDir != "" {
		// Extension: same run dir (--resume), fresh instruction. The engine
		// restores target, findings, coverage and agent history.
		dir := m.extendDir
		m.extendDir = ""
		return m.extendRun(dir, raw)
	}
	if res.Target == "" {
		return m.openAsk()
	}
	return m.launch(res, raw)
}

// resolved is the target this launch would use, mode override included. An
// empty Target means the operator has not given one yet.
func (m *model) resolved() TargetResult {
	if strings.TrimSpace(m.target) == "" {
		return TargetResult{}
	}
	if m.modeOverride != "" {
		return TargetResult{Target: m.target, Mode: m.modeOverride, Found: true}
	}
	return TargetResult{Target: m.target, Mode: m.sugMode, Found: true}
}

// openAsk draws the inline missing-target reply: a system chat line plus its own
// mini input, above the context strip. The draft stays in the box, visibly.
func (m *model) openAsk() tea.Cmd {
	if m.ask == nil {
		m.ask = newTargetAsk(m.theme)
		m.layout()
	}
	m.ask.err = ""
	m.ta.Blur() // the mini row owns the cursor while it is up
	return tea.Batch(m.ask.input.Focus(), textinput.Blink)
}

// answerAsk validates the mini input and launches with the preserved directive
// on success. A bad answer is an inline error on that same row.
func (m *model) answerAsk() tea.Cmd {
	res, err := m.validateTarget(m.ask.input.Value())
	if err != nil {
		m.ask.err = err.Error()
		return nil
	}
	m.setTargetField(res.Target)
	m.ask = nil
	m.feedback = fmt.Sprintf("target: %s · mode: %s%s%s", res.Target, res.Mode, overrideNote(m.modeOverride != ""), m.launchTags())
	return tea.Batch(m.focusBox(), m.launch(res, strings.TrimSpace(m.ta.Value())))
}

// launchTags names the non-default engagement choices at launch time so the
// operator sees them without opening anything: interactive (full auto is the
// default and stays silent) and a non-light coverage gate. One composed
// suffix, reused by the ask feedback and the retry line.
func (m *model) launchTags() string {
	var tags string
	if !m.autoRun {
		tags += " · interactive"
	}
	if p := m.coverageName(); p != "light" {
		tags += " · cov " + p
	}
	if m.stopWhenDone {
		tags += " · stop when done"
	}
	return tags
}

// validateTarget is ResolveTarget as the target validator. An explicit mode
// override (a click on the target segment) forces the mode the operator asked
// for — the only way an internal hostname gets in.
func (m *model) validateTarget(content string) (TargetResult, error) {
	content = strings.TrimSpace(content)
	if content == "" {
		return TargetResult{}, errors.New(askEmptyErr)
	}
	res := ResolveTarget(content, nil)
	if res.Err != nil {
		return TargetResult{}, res.Err // a mode override never unlocks a refused target
	}
	if m.modeOverride != "" {
		target := res.Target
		if target == "" {
			target = content
		}
		return TargetResult{Target: target, Mode: m.modeOverride, Found: true}, nil
	}
	if !res.Found {
		return TargetResult{}, fmt.Errorf("no target in %q · tried URL, host[:port], android://pkg, existing .apk/.zip · click the target segment to force a mode", content)
	}
	return res, nil
}

// syncTarget re-derives the suggested mode from the target value: the strip
// badge is ResolveTarget's answer for the target that is set right now.
func (m *model) syncTarget() {
	if strings.TrimSpace(m.target) == "" {
		m.sugMode = ModeWeb // the documented default before anything is set
		return
	}
	if res := ResolveTarget(m.target, nil); res.Found {
		m.sugMode = res.Mode
		return
	}
	m.sugMode = ModeUnknown
}

// modeState is the mode the launch will use plus whether it is an override.
func (m *model) modeState() (Mode, bool) {
	if m.modeOverride != "" {
		return m.modeOverride, true
	}
	return m.sugMode, false
}

func overrideNote(overridden bool) string {
	if overridden {
		return " (forced)"
	}
	return ""
}

// modeCycle is the click order on the target segment; empty = follow the
// suggestion. web -> android-dynamic -> static -> auto -> …
var modeCycle = []Mode{"", ModeWeb, ModeAndroidDynamic, ModeStatic}

func (m *model) cycleMode(back bool) {
	at := 0
	for i, mode := range modeCycle {
		if mode == m.modeOverride {
			at = i
		}
	}
	if back {
		at += len(modeCycle) - 1
	} else {
		at++
	}
	m.modeOverride = modeCycle[at%len(modeCycle)]
	mode, overridden := m.modeState()
	m.feedback = fmt.Sprintf("mode: %s%s · click the target segment to change it", mode, overrideNote(overridden))
}

// setTargetField writes the target (paste routing, /target, devices pick) and
// refreshes the suggestion the strip shows.
func (m *model) setTargetField(v string) {
	m.target = strings.TrimSpace(v)
	m.syncTarget()
}

// defaultBudget is the cap a TUI-launched run starts with; /budget 0 turns it
// off and an explicit /budget replaces it.
const defaultBudget = 10.0

// selectedProfile is the operator's chosen provider, if any.
func (m *model) selectedProfile() (providerProfile, bool) {
	for _, pr := range m.profiles {
		if pr.ID == m.selID {
			return pr, true
		}
	}
	return providerProfile{}, false
}

// modelChoice is what the context strip and the launch line show: the selected
// profile and model, or the env fallback, or an honest "connect a provider".
func (m *model) modelChoice() string {
	if pr, ok := m.selectedProfile(); ok {
		if strings.TrimSpace(pr.DefaultModel) == "" {
			return pr.Label + " · no model · /model"
		}
		return pr.Label + " · " + pr.DefaultModel
	}
	if env := strings.TrimSpace(os.Getenv("PARRIER_MODEL")); env != "" {
		return "env · " + env
	}
	return "no model · /model or PARRIER_MODEL"
}

// launchLine is the inline retry line: the resolved target, mode, model and
// budget, shown after a launch failed. Enter retries it — the field still holds
// the target, nothing else is remembered.
func (m *model) launchLine(res TargetResult) string {
	budget := "unbudgeted"
	if m.capEffective() {
		budget = "budget: " + formatUSD(m.budget)
	}
	return fmt.Sprintf("target: %s (mode: %s) · model: %s · %s · posture: %s%s · enter to launch",
		res.Target, res.Mode, m.modelChoice(), budget, m.posture, m.launchTags())
}

// capEffective reports whether this launch can carry a budget at all: a positive
// cap AND complete pricing for the model that will run. Partial prices count as
// unknown — the engine refuses budget>0 without all three and dies on
// config_error, which is exactly what the TUI must never spawn.
func (m *model) capEffective() bool {
	if m.budget <= 0 {
		return false
	}
	_, incomplete, err := resolveRoleModels(m.roleModels, m.profiles)
	if err != nil || incomplete {
		return false
	}
	if pr, ok := m.selectedProfile(); ok {
		return pr.Prices.complete()
	}
	return pricesFromEnv() != nil
}

// runConfig builds the child configuration from the selected profile, falling
// back to the documented env vars when no profile is selected. An empty
// directive is passed through: the supervisor then omits --instruction and the
// engine runs its default instruction.
func (m *model) runConfig(res TargetResult, directive string) (RunConfig, error) {
	cfg := RunConfig{
		Target:          res.Target,
		Instruction:     strings.TrimSpace(directive),
		RunName:         tuiRunName(res.Target),
		Budget:          m.budget,
		RunsDir:         m.runsRoot,
		AndroidDevice:   m.androidDevice,
		ProxyPoolPath:   m.proxiesPath,
		Posture:         m.posture,
		Privacy:         m.privacy,
		Engine:          m.eng,
		MaxTurns:        m.eng.MaxTurns,
		ScanMode:        m.depthStrip(),
		Attachments:     append([]string(nil), m.chips...),
		Auto:            m.autoRun,
		CoverageProfile: m.coverageName(),
		StopWhenDone:    m.stopWhenDone && strings.TrimSpace(directive) != "",
	}
	roleModels, incompletePricing, err := resolveRoleModels(m.roleModels, m.profiles)
	if err != nil {
		return cfg, err
	}
	cfg.RoleModels = roleModels
	if incompletePricing {
		cfg.Budget = 0
	}
	if pr, ok := m.selectedProfile(); ok {
		if strings.TrimSpace(pr.DefaultModel) == "" {
			return cfg, fmt.Errorf("%s has no model · /model to pick one", pr.Label)
		}
		cfg.Model = pr.DefaultModel
		cfg.APIKey = pr.APIKey
		cfg.BaseURL = pr.BaseURL
		cfg.Protocol = pr.Protocol
		cfg.Prices = pr.Prices
		if !cfg.Prices.complete() {
			// No complete pricing: a budget>0 run would die before its first
			// event. Drop both the cap and the partial env, and say so at launch.
			cfg.Prices = nil
			cfg.Budget = 0
		}
		return cfg, nil
	}

	cfg.Model = os.Getenv("PARRIER_MODEL")
	cfg.APIKey = os.Getenv("PARRIER_API_KEY")
	cfg.BaseURL = os.Getenv("LLM_API_BASE")
	cfg.Protocol = os.Getenv("PARRIER_PROTOCOL")
	cfg.Prices = pricesFromEnv()
	if cfg.Prices == nil {
		cfg.Budget = 0 // same rule as the profile path: no pricing, no cap
	}
	if strings.TrimSpace(cfg.Model) == "" {
		return cfg, errors.New("no model · connect a provider (/model) or set PARRIER_MODEL")
	}
	return cfg, nil
}

// pricesFromEnv reads the PARRIER_PRICE_* overrides the engine already honors.
// Partial env pricing is unknown, not half-known: it yields nil so the launch
// goes unbudgeted instead of dying on config_error.
func pricesFromEnv() *Prices {
	get := func(key string) float64 {
		v, err := strconv.ParseFloat(strings.TrimSpace(os.Getenv(key)), 64)
		if err != nil || v <= 0 {
			return 0
		}
		return v
	}
	p := &Prices{
		InputMtok:       get("PARRIER_PRICE_INPUT_PER_MTOK"),
		CachedInputMtok: get("PARRIER_PRICE_CACHED_INPUT_PER_MTOK"),
		OutputMtok:      get("PARRIER_PRICE_OUTPUT_PER_MTOK"),
	}
	if !p.complete() {
		return nil
	}
	return p
}

// tuiRunName is the run directory name for a TUI-launched run. The base keeps
// the target readable; the random suffix keeps two launches against one target
// apart, because the engine refuses a directory that already holds a run and
// the screen would otherwise replay the previous run's events.
func tuiRunName(target string) string {
	base := target
	if i := strings.LastIndexAny(base, "/\\"); i >= 0 && i < len(base)-1 {
		base = base[i+1:]
	}
	base = strings.TrimSuffix(base, filepath.Ext(base))
	return "tui-" + sanitizeRunName(base) + "-" + randomRunSuffix()
}

// launch spawns the child, starts the running screen, and returns its first
// command. Every failure lands inline on the welcome screen — never a panic.
func (m *model) launch(res TargetResult, directive string) tea.Cmd {
	logFlow("welcome", "launch target=%q mode=%s model=%q budget=%.2f directive=%d",
		res.Target, res.Mode, m.modelChoice(), m.budget, len(directive))
	cfg, err := m.runConfig(res, directive)
	if err != nil {
		logFlow("welcome", "launch config error: %v", err)
		m.feedback = err.Error()
		return nil
	}
	// The cap the operator typed cannot be enforced without complete pricing, so
	// the launch is unbudgeted — and says so, instead of dying on config_error.
	warn := ""
	if m.budget > 0 && cfg.Budget == 0 {
		warn = "some models are unpriced · launched unbudgeted (set prices in /model)"
		logFlow("welcome", "launch unbudgeted: %s", warn)
	}
	if m.stopWhenDone && !cfg.StopWhenDone {
		if warn != "" {
			warn += "\n"
		}
		warn += "stop when done ignored · no task"
	}
	spawn := m.spawn
	if spawn == nil {
		spawn = func(c RunConfig) (*Supervisor, error) {
			sup := NewSupervisor(c)
			if err := sup.Start(); err != nil {
				return nil, err
			}
			return sup, nil
		}
	}
	sup, err := spawn(cfg)
	if err != nil {
		logFlow("welcome", "launch spawn error: %v", err)
		// The target is still set, so this Enter retries with no state.
		m.feedback = "launch failed: " + err.Error() + "\n" + m.launchLine(res)
		if warn != "" {
			m.feedback = warn + "\n" + m.feedback
		}
		return nil
	}
	m.recordPrompt(directive)
	m.startRun(cfg, sup, warn)
	logFlow("welcome", "launched run=%s", cfg.RunName)
	return tea.Batch(m.running.Init(), m.syncRunsSpinner())
}

// startRun wires one spawned supervisor into a fresh run screen. Both the
// welcome launch and the /extend relaunch land here.
func (m *model) startRun(cfg RunConfig, sup *Supervisor, warn string) {
	m.chips = nil
	m.running = newRunScreen(cfg, sup, m.theme)
	m.liveRuns = append(m.liveRuns, m.running)
	m.running.setSize(m.width, m.height)
	if warn != "" {
		m.running.notice(warn)
		m.feedback = warn
	}
}

// armExtend consumes the runs panel's x pick: the welcome enters extension
// mode — the target knob shows the run's target, the box takes the follow-up
// instruction, and enter relaunches the SAME directory with --resume.
func (m *model) armExtend(idx int) tea.Cmd {
	if m.runsPanel != nil {
		m.runsPanel.extendIdx = -1
		m.runsPanel = nil
	}
	if idx < 0 || idx >= len(m.runs) {
		return m.focusBox()
	}
	info := m.runs[idx]
	m.extendDir = info.Dir
	if strings.TrimSpace(info.Target) != "" {
		m.setTargetField(info.Target) // the extension launches against it
	}
	m.feedback = "extending " + info.Name + " · type the instruction and press enter (/clear cancels)"
	m.ta.Reset()
	return m.focusBox()
}

// histPrev recalls the previous submitted prompt. The first step back saves
// the live draft so ↓ can return to it.
func (m *model) histPrev() bool {
	if len(m.promptHistory) == 0 || m.histIdx == 0 {
		return false
	}
	if m.histIdx == len(m.promptHistory) {
		m.histDraft = m.ta.Value()
	}
	m.histIdx--
	m.ta.SetValue(m.promptHistory[m.histIdx])
	m.ta.CursorEnd()
	return true
}

// histNext walks forward through history; past the newest it restores the
// draft the operator was typing.
func (m *model) histNext() bool {
	if m.histIdx >= len(m.promptHistory) {
		return false
	}
	m.histIdx++
	if m.histIdx == len(m.promptHistory) {
		m.ta.SetValue(m.histDraft)
	} else {
		m.ta.SetValue(m.promptHistory[m.histIdx])
	}
	m.ta.CursorEnd()
	return true
}

// recordPrompt appends a submitted prompt to the history (deduped against the
// immediately previous one) and resets the browser to the live-draft slot.
func (m *model) recordPrompt(text string) {
	text = strings.TrimSpace(text)
	if text == "" {
		return
	}
	if n := len(m.promptHistory); n > 0 && m.promptHistory[n-1] == text {
	} else {
		m.promptHistory = append(m.promptHistory, text)
	}
	m.histIdx = len(m.promptHistory)
	m.histDraft = ""
}

// extendRun relaunches a finished run directory with a fresh instruction:
// --resume restores findings, coverage and agent history, and the instruction
// refocuses them instead of replaying the old objective.
func (m *model) extendRun(dir, instruction string) tea.Cmd {
	logFlow("welcome", "extend dir=%s instruction=%d", dir, len(instruction))
	res := m.resolved()
	if !res.Found {
		// The /extend path arrives AFTER resetWelcome (the run screen is
		// gone), so the target knob is empty — the prior run's own record is
		// the authority here, not the welcome state.
		if rec, rerr := report.ReadRunRecord(dir); rerr == nil && len(rec.TargetsInfo) > 0 && strings.TrimSpace(rec.TargetsInfo[0].Original) != "" {
			res = TargetResult{Target: rec.TargetsInfo[0].Original, Found: true}
		}
	}
	if !res.Found {
		m.feedback = "extend failed · the prior run has no target"
		return m.focusBox()
	}
	cfg, err := m.runConfig(res, instruction)
	if err != nil {
		m.feedback = "extend failed: " + err.Error()
		return m.focusBox()
	}
	// A NEW run, never the same directory: the previous engagement's dir is
	// read-only input now, staged into this run's workspace via --prior.
	cfg.PriorRun = dir
	cfg.RunName = sanitizeRunName(filepath.Base(dir)) + "-extended-" + randomRunSuffix()
	spawn := m.spawn
	if spawn == nil {
		spawn = func(c RunConfig) (*Supervisor, error) {
			sup := NewSupervisor(c)
			if err := sup.Start(); err != nil {
				return nil, err
			}
			return sup, nil
		}
	}
	sup, err := spawn(cfg)
	if err != nil {
		m.feedback = "extend failed: " + err.Error()
		return m.focusBox()
	}
	m.startRun(cfg, sup, "")
	m.running.notice("extended from " + filepath.Base(dir) + " · prior findings staged in this run's workspace")
	logFlow("welcome", "extended run=%s", cfg.RunName)
	return tea.Batch(m.running.Init(), m.syncRunsSpinner())
}

// sweepEvery is the liveness sweep throttle while the spinner tick already
// runs; the sweep also fires on panel open and on 0↔n live transitions.
const sweepEvery = 5 * time.Second

// refreshRuns re-reads the recent runs and the liveness sweep together: the
// panel rows and the pill's live count must come from one consistent view.
func (m *model) refreshRuns() {
	m.runs = readRecentRuns(m.runsRoot, recentRunsLimit)
	m.runsLive = report.SweepLiveness(m.runsRoot)
	m.sweptAt = time.Now()
	annotateLiveness(m.runs, m.runsLive)
}

// liveRunCount is the pill's L: Live dirs from the sweep — engines, not
// in-memory screens.
func (m *model) liveRunCount() int {
	n := 0
	for _, st := range m.runsLive {
		if st == report.Live {
			n++
		}
	}
	return n
}

// syncRunsSpinner starts the pill's tick loop when a run screen is being
// tracked and marks it stopped when the last one is gone. The loop itself
// lives in Update's spinner.TickMsg case: it returns nil (dropping the
// continuation) the moment liveRuns is empty. Every 0↔n transition also
// refreshes the liveness sweep — the live count must follow reality, not
// the screen list.
func (m *model) syncRunsSpinner() tea.Cmd {
	m.refreshRuns()
	if len(m.liveRuns) > 0 && !m.runsSpin {
		m.runsSpin = true
		return m.runsSpinner.Tick
	}
	if len(m.liveRuns) == 0 {
		m.runsSpin = false
	}
	return nil
}

// resetWelcome returns the console to its first screen (after /new).
func (m *model) resetWelcome() {
	m.modeOverride = ""
	m.target = ""
	m.ask = nil
	m.chips = nil
	m.feedback = ""
	m.extendDir = ""
	m.km.hide()
	m.palSel, m.palTop, m.palClosed = 0, 0, false
	m.androidDevice = ""
	m.syncTarget()
	m.ta.Reset()
	m.ta.Placeholder = "describe the task…"
	m.refreshRuns()
	m.layout()
	m.focusBox()
}

// cyclePosture changes traffic/active-testing intensity only. It never changes
// model effort, scan mode, target scope or the stop conditions.
func (m *model) cyclePosture() tea.Cmd {
	switch m.posture {
	case "balanced":
		m.posture = "loud"
	case "loud":
		m.posture = "quiet"
	default:
		m.posture = "balanced"
	}
	if err := m.saveSettings(); err != nil {
		m.feedback = "posture save failed: " + err.Error()
		return nil
	}
	m.feedback = "posture: " + m.posture
	return nil
}

// togglePrivacy switches the LLM privacy gateway for the next launch.
func (m *model) togglePrivacy() tea.Cmd {
	m.privacy = !m.privacy
	if err := m.saveSettings(); err != nil {
		m.privacy = !m.privacy
		m.feedback = "privacy save failed: " + err.Error()
		return nil
	}
	m.feedback = "privacy: " + privacyLine(m.privacy)
	return nil
}

// effortLevels is the /effort cycle; "" is auto (the provider's default).
var effortLevels = []string{"", "none", "low", "medium", "high", "max"}

// setEffort sets the model reasoning effort: a named level ("/effort high",
// "auto" for the default), or with no argument the next level in the cycle.
func (m *model) setEffort(arg string) tea.Cmd {
	prev := m.eng.ReasoningEffort
	arg = strings.ToLower(strings.TrimSpace(arg))
	switch {
	case arg == "":
		next := 0
		for i, l := range effortLevels {
			if l == prev {
				next = (i + 1) % len(effortLevels)
			}
		}
		m.eng.ReasoningEffort = effortLevels[next]
	case arg == "auto":
		m.eng.ReasoningEffort = ""
	default:
		valid := false
		for _, l := range effortLevels[1:] {
			valid = valid || l == arg
		}
		if !valid {
			m.feedback = "usage: /effort auto|none|low|medium|high|max"
			return nil
		}
		m.eng.ReasoningEffort = arg
	}
	if err := m.saveSettings(); err != nil {
		m.eng.ReasoningEffort = prev
		m.feedback = "effort save failed: " + err.Error()
		return nil
	}
	m.feedback = "effort: " + effortLine(m.eng.ReasoningEffort)
	return nil
}

// effortLine is the reasoning effort in words.
func effortLine(e string) string {
	switch e {
	case "none":
		return "none · no thinking (low on OpenAI-style APIs)"
	case "low":
		return "low · brief thinking"
	case "medium":
		return "medium · balanced thinking"
	case "high":
		return "high · deep thinking, slower"
	case "max":
		return "max · longest thinking (high on OpenAI-style APIs)"
	}
	return "auto · the provider's default"
}

// saveSettings writes every welcome-owned setting in one place, so a save
// for one setting can never reset another.
func (m *model) saveSettings() error {
	return (providerStore{path: m.providersPath}).save(providerStoreFile{
		Selected: m.selID, Profiles: m.profiles, RoleModels: m.roleModels,
		Posture: m.posture, Privacy: m.privacy, engineSettings: m.eng,
	})
}

// runSlash executes one local command. Names are the palette's canonical ones;
// aliases resolve first so /providers and /model are the same action.
func (m *model) runSlash(c slashCmd) tea.Cmd {
	if pc, ok := paletteLookup(c.name); ok {
		c.name = pc.name
	}
	raw := m.ta.Value() // untrimmed: a trailing space means "prefilled, value pending"
	m.ta.Reset()
	m.palClosed = false
	switch c.name {
	case "help":
		// /help and `?` are the same thing: the searchable keymap. The command
		// list stays in the feedback line for the moment it closes.
		m.km.show()
		m.feedback = footerLine + " · commands: " + paletteNames()
	case "clear":
		m.chips = nil
		m.extendDir = ""
		m.feedback = "draft cleared"
	case "model":
		return m.openPanel()
	case "devices":
		return m.openDevicesPanel()
	case "proxy":
		return m.openProxyPanel()
	case "settings":
		return m.openSettingsAt(setModel)
	case "extend":
		// Extending starts from a past run: the history tab, where e arms it.
		m.openRunsPanel()
		if p := m.runsPanel; p != nil {
			p.setTab(runsTabHistory)
			p.note = "pick a run, then press e to extend it"
		}
		return nil
	case "posture":
		return m.cyclePosture()
	case "privacy":
		return m.togglePrivacy()
	case "coverage":
		if strings.TrimSpace(c.args) == "" {
			m.cycleCoverage()
		} else {
			m.setCoverage(c.args)
		}
	case "stop-when-done":
		switch strings.ToLower(strings.TrimSpace(c.args)) {
		case "":
			m.setStopWhenDone(!m.stopWhenDone)
		case "on":
			m.setStopWhenDone(true)
		case "off":
			m.setStopWhenDone(false)
		default:
			m.feedback = "usage: /stop-when-done [on|off] · bare toggles"
		}
	case "runmode":
		switch strings.ToLower(strings.TrimSpace(c.args)) {
		case "":
			m.toggleRunMode()
		case "auto", "full", "full-auto", "on":
			m.autoRun = true
			m.feedback = "run mode: " + m.runModeLine()
		case "interactive", "hitl", "off":
			m.autoRun = false
			m.feedback = "run mode: " + m.runModeLine()
		default:
			m.feedback = "usage: /runmode [auto|interactive] · bare toggles"
		}
	case "effort":
		return m.setEffort(c.args)
	case "depth":
		m.openDepth()
	case "quit":
		return tea.Quit
	case "target":
		if strings.TrimSpace(c.args) == "" {
			if strings.TrimSpace(raw) == "/target" && !strings.HasSuffix(raw, " ") {
				m.prefill("target") // the operator types the value next
				break
			}
			m.feedback = "usage: /target <url | host[:port] | android://pkg | file.apk>"
			break
		}
		res, err := m.validateTarget(c.args)
		if err != nil {
			m.feedback = err.Error()
			break
		}
		m.setTargetField(res.Target)
		m.ask = nil // /target answers the inline ask
		mode, overridden := m.modeState()
		m.feedback = fmt.Sprintf("target: %s · mode: %s%s", m.target, mode, overrideNote(overridden))
	case "budget":
		if strings.TrimSpace(c.args) == "" {
			if strings.TrimSpace(raw) == "/budget" && !strings.HasSuffix(raw, " ") {
				m.prefill("budget") // same inline input the budget segment opens
				break
			}
			m.feedback = "usage: /budget <usd> (0 = no cap)"
			break
		}
		v, err := strconv.ParseFloat(strings.TrimSpace(c.args), 64)
		if err != nil || v < 0 {
			m.feedback = "enter a positive USD amount, or 0 for no cap"
			break
		}
		m.budget = v
		m.feedback = "budget: " + m.budgetLabel()
	case "runs":
		m.feedback = "runs · enter opens · d artifacts · esc closes"
		m.openRunsPanel()
	case "report":
		m.feedback = "/report opens from a finished run"
	default:
		m.feedback = "/" + c.name + " is not available on the welcome screen"
	}
	return nil
}

// prefill starts an argument-taking command in the box: "/target " with the
// cursor after the space. The palette closes because the text now has a space.
func (m *model) prefill(name string) tea.Cmd {
	// SetValue REPLACES the whole box: prefills must keep the operator's
	// draft, not wipe it (clicking the target knob with a pasted URL in the
	// box used to delete the URL instead of adopting it).
	if draft := strings.TrimSpace(m.ta.Value()); draft != "" {
		m.ta.SetValue("/" + name + " " + draft)
	} else {
		m.ta.SetValue("/" + name + " ")
	}
	m.ta.CursorEnd()
	m.ta = promptAnchor(m.ta)
	m.palClosed = false
	return m.focusBox()
}

func (m *model) budgetLabel() string {
	if m.budget <= 0 {
		return "unbudgeted"
	}
	if !m.capEffective() {
		return formatUSD(m.budget) + " (unbudgeted · no prices set)"
	}
	return formatUSD(m.budget)
}

// layout recomputes the centred column for the current terminal size.
func (m *model) layout() {
	w := m.width
	if w <= 0 {
		w = 80
	}
	cw := w - 8
	if cw < 24 {
		cw = w - 2
	}
	if cw < 12 {
		cw = 12
	}
	if cw > 76 {
		cw = 76
	}
	m.contentW = cw
	// The status lines (context strip, recent runs) are read at a glance, so
	// they get the room instead of being cut to the box width.
	m.lineW = max(min(w-2, 110), 24)
	if m.panel != nil {
		m.panel.setWidth(cw)
	}
	if m.devicesPanel != nil {
		m.devicesPanel.setWidth(cw)
	}
	if m.proxyPanel != nil {
		m.proxyPanel.setWidth(cw)
	}
	if m.settingsPanel != nil {
		m.settingsPanel.setWidth(cw)
	}
	if m.depthPanel != nil {
		m.depthPanel.setWidth(cw)
	}
	m.ta.SetWidth(cw - 4) // box border (2) + horizontal padding (2)
	if m.ask != nil {
		m.ask.input.SetWidth(max(cw-4-lipgloss.Width(m.ask.input.Prompt)-1, 8))
	}
}

func (m *model) render() string {
	if m.km.open {
		return m.km.draw(m.width, m.height, m.theme, &m.hits)
	}
	st := m.theme
	if m.depthPanel != nil {
		box, local := m.depthPanel.draw()
		return placeBox(m.width, m.height, box, local, &m.hits)
	}
	if m.runsPanel != nil {
		box, local := m.runsPanel.draw()
		return placeBox(m.width, m.height, box, local, &m.hits)
	}
	if m.devicesPanel != nil {
		box, local := m.devicesPanel.draw()
		return placeBox(m.width, m.height, box, local, &m.hits)
	}
	if m.settingsPanel != nil {
		box, local := m.settingsPanel.draw()
		return placeBox(m.width, m.height, box, local, &m.hits)
	}
	if m.proxyPanel != nil {
		box, local := m.proxyPanel.draw()
		return placeBox(m.width, m.height, box, local, &m.hits)
	}
	if m.panel != nil {
		box, local := m.panel.draw()
		return placeBox(m.width, m.height, box, local, &m.hits)
	}
	// The parts are composed by composeParts, which applies the same centring
	// lipgloss does and records the clickable rects at the cells it placed.
	// Three zones, each with its own look: the brand (accent), the run being
	// composed (the box, titled with its target, and the settings grid aligned
	// under it), and what just happened. The key legend is pinned to the last
	// row, apart from all of them.
	parts := make([]screenPart, 0, 20)
	parts = append(parts, textPart(""))
	parts = append(parts, m.promptPart())
	if chips := m.chipsPart(); chips.text != "" {
		parts = append(parts, chips)
	}
	if ask := m.askPart(); ask.text != "" {
		parts = append(parts, ask)
	}
	if pal := m.palettePart(); pal.text != "" {
		parts = append(parts, pal)
	} else {
		parts = append(parts, m.settingsPart())
		if pill := m.runsPillPart(); pill.text != "" {
			parts = append(parts, textPart(""), pill)
		}
	}
	if status := m.statusArea(); status != "" {
		parts = append(parts, textPart(""), textPart(status))
	}
	bodyH := max(m.height-1, 1)
	// The ASCII wordmark replaces the text wordmark when it fits; on a
	// terminal too small for either art, the text wordmark is the brand.
	if brand := m.brandPart(parts, bodyH); brand.text != "" {
		parts = append([]screenPart{brand}, parts...)
	} else {
		parts = append([]screenPart{textPart(st.wordmark.Render("PARRIER"))}, parts...)
	}
	body := composeParts(m.width, bodyH, parts, &m.hits)
	return body + "\n" + lipgloss.PlaceHorizontal(max(m.width, 1), lipgloss.Center, truncate(m.footerLine(), max(m.width, 1)))
}

// brandPart is the largest ASCII wordmark that fits above the rest of the
// stack, drawn in the accent; composeParts centres it. An empty part means
// the terminal is too small for any art, and render falls back to the text
// wordmark.
func (m *model) brandPart(rest []screenPart, height int) screenPart {
	art := pickLogo(m.theme, m.width-4, height-blockHeight(rest))
	if art == "" {
		return screenPart{}
	}
	return textPart(art)
}

func (m *model) promptBox() string { return m.promptPart().text }

// footerItems is the key legend for THIS state: the one next step first,
// then the escape hatches. An empty key is a plain instruction.
func (m *model) footerItems() [][2]string {
	switch {
	case m.ask != nil:
		return [][2]string{{"enter", "launch"}, {"esc", "cancel"}, {"?", "keys"}}
	case m.paletteOpen():
		return [][2]string{{"↑↓", "choose"}, {"enter", "run"}, {"esc", "hide"}}
	case m.noModel():
		return [][2]string{{"/model", "connect a provider"}, {"/", "commands"}, {"?", "keys"}}
	case strings.TrimSpace(m.target) == "" && m.extendDir == "":
		return [][2]string{{"", "paste a target to begin"}, {"/", "commands"}, {"?", "keys"}}
	}
	return [][2]string{{"enter", "launch"}, {"/", "commands"}, {"?", "keys"}}
}

// footerText is the legend as plain text (tests, narrow fallbacks).
func (m *model) footerText() string {
	items := m.footerItems()
	parts := make([]string, len(items))
	for i, it := range items {
		parts[i] = strings.TrimSpace(it[0] + " " + it[1])
	}
	return strings.Join(parts, " · ")
}

// footerLine is the styled legend: keys in the body color, words dim, wide
// gaps instead of dots so it reads as a row of keycaps.
func (m *model) footerLine() string {
	var b strings.Builder
	for i, it := range m.footerItems() {
		if i > 0 {
			b.WriteString("    ")
		}
		if it[0] != "" {
			b.WriteString(m.theme.body.Bold(true).Render(it[0]) + " ")
		}
		b.WriteString(m.theme.dim.Render(it[1]))
	}
	return b.String()
}

// noModel reports that a launch would have no model to talk to.
func (m *model) noModel() bool {
	if pr, ok := m.selectedProfile(); ok {
		return strings.TrimSpace(pr.DefaultModel) == ""
	}
	return strings.TrimSpace(os.Getenv("PARRIER_MODEL")) == ""
}

// promptQuestion is the contextual prompt above the box: the copy tells the
// operator what THIS state expects, instead of a fixed enigmatic tagline.
func (m *model) promptQuestion() string {
	if m.extendDir != "" {
		return "extend the run: what should parrier check next?"
	}
	if strings.TrimSpace(m.target) == "" {
		if n := m.liveRunCount(); n > 0 {
			return fmt.Sprintf("start another run · %d already running", n)
		}
		return "what are we testing? (target or instruction)"
	}
	return "what should parrier do?"
}

// promptPlaceholder is the ghost text: it says what to type in THIS state.
func (m *model) promptPlaceholder() string {
	switch {
	case m.extendDir != "":
		return "what should parrier check next?"
	case strings.TrimSpace(m.target) == "":
		return "paste a URL, host, android://pkg, or path"
	}
	return "describe the task, or press enter for a full scan"
}

// promptPart is the directive box, titled with the target it will run
// against: "what" and "the input" are one object. The border is accent while
// the box has the cursor. The whole textarea band is one click target for
// focus; the title is the target's click target.
func (m *model) promptPart() screenPart {
	m.ta.Placeholder = m.promptPlaceholder()
	boxSt := m.theme.box
	borderSt := m.theme.dim
	if m.ta.Focused() {
		boxSt = boxSt.BorderForeground(m.theme.selected.GetForeground())
		borderSt = m.theme.styleLead
	}
	box := boxSt.Width(m.contentW).Render(m.ta.View())
	title, titleW := m.targetTitle(max(m.contentW-8, 8))
	lines := strings.Split(box, "\n")
	fill := max(m.contentW-5-titleW, 0)
	lines[0] = borderSt.Render("╭─ ") + title + borderSt.Render(" "+strings.Repeat("─", fill)+"╮")
	// The bottom border is the stop-when-done toggle: the box reads target /
	// instruction / toggle, top to bottom.
	last := len(lines) - 1
	doneLine, doneHits := m.stopWhenDoneBorder(borderSt)
	lines[last] = doneLine
	hits := []hitRect{
		{id: hitWelcomePrompt, x: 2, y: 1, w: m.contentW - 4, h: max(len(lines)-2, 1)},
		{id: hitWelcomeStrip + "target", x: 3, y: 0, w: titleW, h: 1},
	}
	for _, h := range doneHits {
		h.y = last
		hits = append(hits, h)
	}
	return screenPart{text: strings.Join(lines, "\n"), hits: hits}
}

// chipsPart is the attachment row. The chip cells are only recorded while the
// row fits: lipgloss.MaxWidth wraps a longer row, and a wrapped row has no
// single cell a chip could be pinned to.
func (m *model) chipsPart() screenPart {
	if len(m.chips) == 0 {
		return screenPart{}
	}
	parts := make([]string, 0, maxChips+1)
	for i, p := range m.chips {
		if i == maxChips {
			parts = append(parts, m.theme.muted.Render(fmt.Sprintf("+%d more", len(m.chips)-maxChips)))
			break
		}
		chipSt := m.theme.chip
		if m.hoverID == hitWelcomeChip+strconv.Itoa(i) {
			chipSt = chipSt.Underline(true) // hover: foreground-only (§7)
		}
		parts = append(parts, chipSt.Render(filepath.Base(p)))
	}
	joined := lipgloss.JoinHorizontal(lipgloss.Center, parts...)
	if lipgloss.Width(joined) > m.contentW {
		// ponytail: a wrapped chip row is keyboard-only (backspace removes);
		// unwrap by truncating chips instead if clicking a chip matters more.
		return screenPart{text: lipgloss.NewStyle().MaxWidth(m.contentW).Render(joined)}
	}
	// JoinHorizontal(Center) pads each block to its own width and aligns equal
	// heights without padding, so the row is a plain concatenation: the offsets
	// are running widths.
	hits := make([]hitRect, 0, maxChips)
	x := 0
	for i, p := range parts {
		w := lipgloss.Width(p)
		if i < len(m.chips) {
			// A chip is a bordered block: the whole block is the target, not
			// just its first row.
			hits = append(hits, hitRect{id: hitWelcomeChip + strconv.Itoa(i), x: x, w: w, h: lipgloss.Height(p)})
		}
		x += w
	}
	return screenPart{text: joined, hits: hits}
}

// askPart is the inline missing-target reply: a system chat line plus its own
// mini input, inside the conversation above the context strip.
func (m *model) askPart() screenPart {
	if m.ask == nil {
		return screenPart{}
	}
	head := m.theme.styleWarn.Render("which target should this run use?")
	rows := []string{m.ask.input.View()}
	if m.ask.err != "" {
		rows = append(rows, m.theme.styleErr.Render(wrapLine(m.ask.err, max(m.contentW-4, 12))))
	}
	box := m.theme.box.Width(m.contentW).Render(lipgloss.JoinVertical(lipgloss.Left, rows...))
	return screenPart{text: head + "\n" + box, hits: []hitRect{{
		id: hitWelcomeAsk, x: 2, y: 1, w: max(m.contentW-4, 12), h: 1,
	}}}
}

// depthModes is the slider's stop order (quick left, deep right).
var depthModes = []string{"quick", "standard", "deep"}

// depthStrip is the strip segment value: the confirmed scan mode.
func (m *model) depthStrip() string {
	mode := m.scanMode
	if mode == "" {
		mode = "deep"
	}
	return mode
}

// configEffort maps a depth name to the engine effort value.
func configEffort(mode string) config.Effort {
	switch mode {
	case "quick":
		return config.EffortLite
	case "standard":
		return config.EffortStandard
	default:
		return config.EffortHigh
	}
}

// openDepth shows the depth popup positioned on the confirmed mode.
func (m *model) openDepth() {
	m.depthPanel = newDepthPanel(m.theme, m.depthStrip())
	m.depthPanel.setWidth(m.contentW)
}

// confirmDepth applies the picked mode and closes the popup.
func (m *model) confirmDepth() {
	p := m.depthPanel
	if p == nil || p.picked < 0 || p.picked >= len(depthModes) {
		return
	}
	m.scanMode = depthModes[p.picked]
	m.depthPanel = nil
}

// summarySeg is one clickable piece of the home summary line.
type summarySeg struct {
	id, text string
	st       lipgloss.Style
}

// settingsPart is the "how" of the run, compact: one summary line under the box
// (model, depth, budget and run mode always; effort, traffic, privacy, proxy
// and coverage only when they are off their default) with "settings ›" at the
// right edge, plus a line per problem in amber. Every segment is the click
// target for its own editor; /settings is where everything is changed. Lines
// are padded to contentW so composeParts keeps them aligned with the box. When
// the line does not fit, optional segments go first (from the right), then the
// model shortens; it never wraps.
func (m *model) settingsPart() screenPart {
	const indent, tail = 2, "settings ›"
	w := m.contentW
	warn, body, dim := m.theme.styleWarn, m.theme.body, m.theme.dim

	budget, budgetSt := "no budget", body
	if m.budget > 0 {
		budget = "$" + strconv.FormatFloat(m.budget, 'f', -1, 64) + " cap"
	}
	unenforced := m.budget > 0 && !m.noModel() && !m.capEffective()
	if unenforced {
		budgetSt = warn
	}
	model, modelSt := m.modelStrip(), body
	if m.noModel() {
		model, modelSt = "no model", warn
	}
	segs := []summarySeg{
		{"model", model, modelSt},
		{"depth", m.depthStrip(), body},
		{"budget", budget, budgetSt},
		{"runmode", m.runModeLine(), body},
	}
	required := len(segs)
	// Optional segments, most consequential first: what leaves the machine,
	// then how loud it is, then what it takes to finish. Overflow drops from
	// the end, so effort is the first to fold into "+N".
	if m.privacy {
		segs = append(segs, summarySeg{"privacy", "privacy on", body})
	}
	if m.proxyPool != nil && len(m.proxyPool.Entries()) > 0 {
		segs = append(segs, summarySeg{"proxy", "proxy on", body})
	}
	if m.posture != "" && m.posture != "balanced" {
		segs = append(segs, summarySeg{"posture", m.posture, body})
	}
	if c := m.coverageName(); c != "light" {
		segs = append(segs, summarySeg{"coverage", "cov " + strings.TrimSuffix(c, "-default"), body})
	}
	if e := m.eng.ReasoningEffort; e != "" && e != "auto" {
		segs = append(segs, summarySeg{"effort", "effort " + e, body})
	}

	const sep, sepW = " · ", 3                             // sepW: cells (len counts bytes)
	room := max(w-indent-lipgloss.Width(tail)-indent-2, 4) // 2: the gap before the tail
	total := func() int {
		n := 0
		for _, s := range segs {
			n += lipgloss.Width(s.text) + sepW
		}
		return n - sepW
	}
	// Hidden segments fold into a "+N" marker (opens /settings), so a
	// non-default setting never disappears without a trace.
	hidden := 0
	fit := func() int {
		if hidden == 0 {
			return total()
		}
		return total() + sepW + len("+"+strconv.Itoa(hidden))
	}
	// A non-default setting outranks the model's full name: shorten the model
	// (not below 12 cells) before folding anything into "+N".
	if fit() > room && !m.noModel() {
		// The model id is the part worth keeping: drop the provider prefix
		// ("env·anthropic/claude-x" → "claude-x") before cutting characters.
		t := segs[0].text
		if i := strings.LastIndexAny(t, "/·"); i >= 0 {
			_, size := utf8.DecodeRuneInString(t[i:])
			segs[0].text = t[i+size:]
		}
	}
	if over := fit() - room; over > 0 && len(segs) > required {
		segs[0].text = truncate(segs[0].text, max(lipgloss.Width(segs[0].text)-over, 12))
	}
	for len(segs) > required && fit() > room {
		segs, hidden = segs[:len(segs)-1], hidden+1
	}
	if over := fit() - room; over > 0 {
		segs[0].text = truncate(segs[0].text, max(lipgloss.Width(segs[0].text)-over, 4))
	}
	for len(segs) > 1 && fit() > room {
		segs, hidden = segs[:len(segs)-1], hidden+1
	}
	if total() > room {
		segs[0].text = truncate(segs[0].text, room)
	}
	if hidden > 0 {
		segs = append(segs, summarySeg{"settings", "+" + strconv.Itoa(hidden), dim})
	}

	hover := func(id string, st lipgloss.Style) lipgloss.Style {
		if m.hoverID == hitWelcomeStrip+id {
			return st.Underline(true) // hover: foreground-only (§7)
		}
		return st
	}
	var hits []hitRect
	line := strings.Repeat(" ", indent)
	x := indent
	for i, s := range segs {
		if i > 0 {
			line += dim.Render(sep)
			x += sepW
		}
		line += hover(s.id, s.st).Render(s.text)
		sw := lipgloss.Width(s.text)
		hits = append(hits, hitRect{id: hitWelcomeStrip + s.id, x: x, y: 0, w: sw, h: 1})
		x += sw
	}
	tailX := max(w-indent-lipgloss.Width(tail), x)
	line += strings.Repeat(" ", tailX-x) + hover("settings", dim).Render(tail) + strings.Repeat(" ", max(w-tailX-lipgloss.Width(tail), 0))
	hits = append(hits, hitRect{id: hitWelcomeStrip + "settings", x: tailX, y: 0, w: lipgloss.Width(tail), h: 1})
	lines := []string{line}

	// Problems: one amber line each, clickable to the editor that fixes them.
	problem := func(id, msg string) {
		msg = truncate("⚠ "+msg, max(w-2*indent, 4))
		lines = append(lines, padRight(strings.Repeat(" ", indent)+hover(id, warn).Render(msg), w))
		hits = append(hits, hitRect{id: hitWelcomeStrip + id, x: indent, y: len(lines) - 1, w: lipgloss.Width(msg), h: 1})
	}
	if m.noModel() {
		problem("model", "no model · connect a provider")
	}
	if unenforced {
		problem("budget", "budget not enforced · no prices set for this model")
	}
	return screenPart{text: strings.Join(lines, "\n"), hits: hits}
}

// privacyLine is the privacy gateway in words.
func privacyLine(on bool) string {
	if on {
		return "on · hosts, emails and keys hidden from the provider"
	}
	return "off · the provider sees target data"
}

// runModeLine is the per-engagement HITL choice as a one-word feedback
// sentence: full auto or interactive. This is the short confirmation after a toggle.
func (m *model) runModeLine() string {
	if m.autoRun {
		return "full auto"
	}
	return "interactive"
}

// toggleRunMode flips the next launch between full auto and interactive. The
// child still accepts pause/seize/steer/stop/extend through the control pipe;
// only the decision/approval channel is disabled in auto. Reachable by click
// (the settings row), ctrl+l, or /runmode.
func (m *model) toggleRunMode() {
	m.autoRun = !m.autoRun
	m.feedback = "run mode: " + m.runModeLine()
}

// coverageProfiles are the selectable class-coverage gates, in cycle order.
var coverageProfiles = []string{"light", "web-default", "api-default", "android"}

var coverageHints = map[string]string{
	"light":       "no class checklist to finish",
	"web-default": "must cover 11 web classes to finish",
	"api-default": "must cover 8 API classes to finish",
	"android":     "must cover 5 Android classes to finish",
}

func (m *model) coverageName() string {
	if strings.TrimSpace(m.coverageProfile) == "" {
		return "light"
	}
	return m.coverageProfile
}

func (m *model) coverageLine() string {
	name := m.coverageName()
	return name + " · " + coverageHints[name]
}

// setStopWhenDone is the one place the toggle changes (click, /stop-when-done).
func (m *model) setStopWhenDone(on bool) {
	m.stopWhenDone = on
	if on {
		m.feedback = "stop when done · the run ends when parrier accomplishes the task"
	} else {
		m.feedback = "stop when done off · full scan"
	}
}

// stopWhenDoneBorder is the box's bottom border: the stop-when-done toggle,
// one click target. It keeps exactly the width of the top border. The rect is
// relative to the line.
func (m *model) stopWhenDoneBorder(borderSt lipgloss.Style) (string, []hitRect) {
	st := m.theme.dim
	box, label := "☐ ", "stop when done"
	if m.stopWhenDone {
		box, st = "☑ ", m.theme.selected
	}
	if m.hoverID == hitWelcomeStrip+"stopdone" {
		st = st.Underline(true) // hover: foreground-only (§7)
	}
	body := st.Render(box + label)
	toggleW := lipgloss.Width(box + label)
	room := max(m.contentW-8, 8)
	if hint := " · write a task above"; m.stopWhenDone && strings.TrimSpace(m.ta.Value()) == "" && toggleW+lipgloss.Width(hint) <= room {
		body += m.theme.dim.Render(hint) // dropped, not cut, when it does not fit
	}
	body = ansi.Truncate(body, room, "…")
	fill := max(m.contentW-5-lipgloss.Width(body), 0)
	return borderSt.Render("╰─ ") + body + borderSt.Render(" "+strings.Repeat("─", fill)+"╯"),
		[]hitRect{{id: hitWelcomeStrip + "stopdone", x: 3, w: min(toggleW, lipgloss.Width(body)), h: 1}}
}

// cycleCoverage advances to the next profile. The row click and bare
// /coverage use this; /coverage <name> sets one explicitly.
func (m *model) cycleCoverage() {
	cur := m.coverageName()
	next := "light"
	for i, p := range coverageProfiles {
		if p == cur {
			next = coverageProfiles[(i+1)%len(coverageProfiles)]
			break
		}
	}
	m.coverageProfile = next
	m.feedback = "coverage: " + m.coverageLine()
}

func (m *model) setCoverage(arg string) {
	arg = strings.ToLower(strings.TrimSpace(arg))
	for _, p := range coverageProfiles {
		if p == arg {
			m.coverageProfile = p
			m.feedback = "coverage: " + m.coverageLine()
			return
		}
	}
	m.feedback = "use: /coverage light | web-default | api-default | android"
}

// targetTitle is the box's title: the target and its mode, or the honest
// empty state. Returns the styled text and its width.
func (m *model) targetTitle(maxW int) (string, int) {
	if strings.TrimSpace(m.target) == "" {
		t := truncate("target: none", maxW)
		return m.theme.dim.Render(t), lipgloss.Width(t)
	}
	mode, overridden := m.modeState()
	badge := " · mode: " + modeShort(mode) + " ▾"
	if overridden {
		badge += " (forced)" // not by color alone
	}
	identity := ansi.Truncate("target: "+m.target, max(maxW-lipgloss.Width(badge), 8), "…")
	tSt := m.theme.selected
	if m.hoverID == hitWelcomeStrip+"target" {
		tSt = tSt.Underline(true) // hover: foreground-only (§7)
	}
	badgeSt := m.theme.dim
	if overridden {
		badgeSt = m.theme.selected
	}
	return tSt.Render(identity) + badgeSt.Render(badge), lipgloss.Width(identity + badge)
}

// modelStrip is the short model form for the strip: provider·model, the env
// fallback, or the honest empty state. The launch line keeps the long form.
func (m *model) modelStrip() string {
	if pr, ok := m.selectedProfile(); ok {
		if strings.TrimSpace(pr.DefaultModel) == "" {
			return shortLabel(pr.Label) + "·no model · /model"
		}
		return shortLabel(pr.Label) + "·" + pr.DefaultModel
	}
	if env := strings.TrimSpace(os.Getenv("PARRIER_MODEL")); env != "" {
		return "env·" + env
	}
	return "no model · /model or PARRIER_MODEL"
}

// shortLabel drops the protocol parenthetical from a provider label.
func shortLabel(label string) string {
	if i := strings.Index(label, " ("); i > 0 {
		return strings.TrimSpace(label[:i])
	}
	return label
}

// targetValue is the target text, or the honest empty state.
func (m *model) targetValue() string {
	if strings.TrimSpace(m.target) == "" {
		return "none · /target or drop a file"
	}
	return m.target
}

// splitWidths divides total cells across values by lowering the widest ones
// together (water-filling), so a short value is never cut while a long one keeps
// its full width. This is what keeps all three strip segments readable.
func splitWidths(vals []int, total int) []int {
	n := len(vals)
	out := make([]int, n)
	if n == 0 || total <= 0 {
		return out
	}
	sum := 0
	widest := 0
	for _, v := range vals {
		sum += v
		widest = max(widest, v)
	}
	if sum <= total {
		copy(out, vals)
		return out
	}
	// The highest water level that still fits.
	level := 0
	for level < widest {
		need := 0
		for _, v := range vals {
			need += min(v, level+1)
		}
		if need > total {
			break
		}
		level++
	}
	used := 0
	for i, v := range vals {
		out[i] = min(v, level)
		used += out[i]
	}
	for i, v := range vals { // hand out the leftover row by row
		if used >= total {
			break
		}
		if out[i] < v {
			out[i]++
			used++
		}
	}
	return out
}

// modeShort is the badge spelling: the long android word would eat the strip.
func modeShort(mode Mode) string {
	switch mode {
	case ModeAndroidDynamic:
		return "dyn"
	case ModeUnknown:
		return "?"
	}
	return string(mode)
}

// runsPillPart is the footer area's ONE runs status pill: "⟳ runs · <L> live
// · <R>" with a live spinner frame while a run screen is tracked, a static dot
// otherwise, hidden entirely when there is nothing to show. It is the runs
// panel's click half (`r` is the keyboard half).
func (m *model) runsPillPart() screenPart {
	live, recent := m.liveRunCount(), len(m.runs)
	if live == 0 && recent == 0 && len(m.liveRuns) == 0 {
		return screenPart{}
	}
	glyph := "●"
	if live > 0 || len(m.liveRuns) > 0 {
		glyph = strings.TrimSpace(m.runsSpinner.View())
	}
	var labels []string
	if live > 0 {
		labels = append(labels, fmt.Sprintf("%d running", live))
	}
	if recent > 0 {
		labels = append(labels, "history: "+plural(recent, "run", "runs"))
	}
	raw := glyph + " " + strings.Join(labels, " · ") + " · ctrl+r"
	st := m.theme.base
	if m.hoverID == hitRecentToggle {
		st = st.Underline(true) // hover: foreground-only (§7)
	}
	line := st.Render(raw)
	return screenPart{
		text: line,
		hits: []hitRect{{id: hitRecentToggle, x: 0, y: 0, w: lipgloss.Width(line), h: 1}},
	}
}

// openRunsPanel draws the runs panel over the welcome screen. A silent no-op
// when there is nothing to list — the pill hides in that state too.
func (m *model) openRunsPanel() {
	m.refreshRuns() // opening is the freshest look the pill's count advertises
	if m.runsPanel != nil || (len(m.liveRuns) == 0 && len(m.runs) == 0) {
		return
	}
	m.runsPanel = newRunsPanel(m.liveRuns, m.runs, m.theme)
	m.runsPanel.setWidth(m.contentW + 8)
	m.runsPanel.spinFrame = func() string { return m.runsSpinner.View() }
}

func runGlyph(status string, th theme) (string, lipgloss.Style) {
	switch strings.ToLower(status) {
	case "completed", "finished", "clean":
		return "✓", th.styleOK
	case "failed", "error":
		return "✗", th.styleErr
	case "paused":
		return "❚❚", th.styleWarn
	case "seized", "stopped":
		return "■", th.styleWarn
	case "running", "live":
		return "●", th.styleLead
	}
	return "·", th.dim
}

// palettePart is the slash palette above the footer: the fuzzy-filtered command
// rows, the selected one accented. Each drawn row is one click target.
func (m *model) palettePart() screenPart {
	if !m.paletteOpen() {
		return screenPart{}
	}
	rows := m.paletteRows()
	if len(rows) == 0 {
		q := strings.TrimPrefix(strings.TrimSpace(m.ta.Value()), "/")
		return screenPart{text: m.theme.dim.Render(truncate("no command matches /"+q, m.contentW))}
	}
	sel := max(0, min(m.palSel, len(rows)-1))
	top := max(0, min(m.palTop, len(rows)-maxPaletteRows))
	if sel < top {
		top = sel
	}
	if sel >= top+maxPaletteRows {
		top = sel - maxPaletteRows + 1
	}
	m.palTop = top

	lines := make([]string, 0, maxPaletteRows)
	hits := make([]hitRect, 0, maxPaletteRows)
	for i := top; i < min(top+maxPaletteRows, len(rows)); i++ {
		c := paletteCommands[rows[i]]
		desc := truncate(c.desc, max(m.contentW-11, 8))
		line := fmt.Sprintf("%-7s  %s", c.name, desc)
		if i == sel {
			line = m.theme.selected.Render("› " + line)
		} else if m.hoverID == hitWelcomePal+strconv.Itoa(i) {
			line = "  " + m.theme.base.Underline(true).Render(line) // hover (§7)
		} else {
			line = "  " + line
		}
		hits = append(hits, hitRect{id: hitWelcomePal + strconv.Itoa(i), y: len(lines), w: lipgloss.Width(line), h: 1})
		lines = append(lines, line)
	}
	if more := len(rows) - (top + maxPaletteRows); more > 0 {
		lines = append(lines, m.theme.dim.Render(fmt.Sprintf("  ↓ %d more", more)))
	}
	return screenPart{text: lipgloss.JoinVertical(lipgloss.Left, lines...), hits: hits}
}

// paletteOpen reports whether the box content is a command being typed: a
// leading slash with no space yet (a space means the argument is being typed
// and the palette has done its job). esc hides it without touching the text.
func (m *model) paletteOpen() bool {
	if m.ask != nil || m.palClosed {
		return false
	}
	body, ok := strings.CutPrefix(strings.TrimLeft(m.ta.Value(), " "), "/")
	if !ok {
		return false
	}
	return !strings.ContainsAny(body, " \t\n")
}

// paletteRows is the filtered command indices for the current "/filter".
func (m *model) paletteRows() []int {
	body, _ := strings.CutPrefix(strings.TrimLeft(m.ta.Value(), " "), "/")
	return paletteFilter(body)
}

// paletteEnter runs the highlighted command. A typed full command wins (muscle
// memory); an argument-taking command prefills the box instead of running.
func (m *model) paletteEnter() tea.Cmd {
	if c, ok := parseSlash(m.ta.Value()); ok && c.args == "" {
		if pc, known := paletteLookup(c.name); known {
			if pc.arg {
				// The typed text here is palette FILTER residue, not a draft:
				// replace it with the command prefill (prefill alone would keep it).
				m.ta.SetValue("/" + pc.name + " ")
				m.ta.CursorEnd()
				m.ta = promptAnchor(m.ta)
				m.palClosed = false
				return m.focusBox()
			}
			return m.runSlash(slashCmd{name: pc.name})
		}
	}
	rows := m.paletteRows()
	if len(rows) == 0 {
		return nil
	}
	pc := paletteCommands[rows[max(0, min(m.palSel, len(rows)-1))]]
	if pc.arg {
		// Same as the typed-command path: the box holds filter residue, not a
		// draft — replace it with the selected command's prefill.
		m.ta.SetValue("/" + pc.name + " ")
		m.ta.CursorEnd()
		m.ta = promptAnchor(m.ta)
		m.palClosed = false
		return m.focusBox()
	}
	return m.runSlash(slashCmd{name: pc.name})
}

// statusArea is the result of the last action, and nothing else: target and
// settings already have their own rows, so it is empty until something happens.
func (m *model) statusArea() string {
	last := strings.TrimSpace(strings.ReplaceAll(m.feedback, "\n", " "))
	if last == "" {
		return ""
	}
	icon, st := "·", m.theme.muted
	if feedbackIsError(last) {
		icon, st = "✗", m.theme.styleErr
	}
	// A fixed-width, left-aligned paragraph: centred per line, a wrapped
	// message would zigzag.
	return st.Width(m.contentW).Padding(0, 1).Render(icon + " " + last)
}

// feedbackIsError tells a failure from a plain result by its words: the
// feedback strings are this file's own, so the vocabulary is closed.
func feedbackIsError(s string) bool {
	s = strings.ToLower(s)
	for _, w := range []string{"failed", "must be", "is not a", "not available", "cannot", "no target in", "no model", "required", "usage:", "error"} {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

// wrapLine hard-wraps one status line, including its ANSI styling.
func wrapLine(s string, w int) string {
	return ansi.Wrap(s, max(w, 16), "")
}

func formatCost(cost float64) string {
	if cost <= 0 {
		return "—"
	}
	return formatUSD(cost)
}

// truncate shortens s to w terminal cells, ellipsis included. It is the
// cell-width-aware ansi.Truncate (wide glyphs count 2) — the audit caught the
// old rune-count version breaking on CJK/emoji.
func truncate(s string, w int) string {
	if w <= 0 {
		return ""
	}
	return ansi.Truncate(s, w, "…")
}

// runsRootDefault is where runs live: PARRIER_RUNS_DIR (the container sets /runs),
// else ./parrier_runs for a checkout run directly on the host.
func runsRootDefault() string {
	if v := strings.TrimSpace(os.Getenv("PARRIER_RUNS_DIR")); v != "" {
		return v
	}
	return "parrier_runs"
}
