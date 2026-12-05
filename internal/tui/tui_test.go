package tui

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"charm.land/bubbles/v2/textarea"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"parrier/internal/events"
)

func keyPress(code rune) tea.KeyPressMsg { return tea.KeyPressMsg{Code: code} }

// retryLineInView matches the failed-launch retry line however the view wraps it.
var retryLineInView = regexp.MustCompile(`(?i)enter\s+to\s+launch`)

func TestWelcomeFlow(t *testing.T) {
	m := newModel(t.TempDir())
	// Hermetic: never read the developer's real provider store or env.
	m.providersPath = filepath.Join(t.TempDir(), "providers.json")
	m.profiles, m.selID = nil, ""
	t.Setenv("PARRIER_MODEL", "test/model")
	// This test walks the welcome state machine only: nothing may ever spawn.
	spawns := 0
	var lastCfg RunConfig
	m.spawn = func(cfg RunConfig) (*Supervisor, error) {
		spawns++
		lastCfg = cfg
		return nil, errors.New("test: no spawn")
	}
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 40})

	// A dropped APK path is a TARGET: it fills the context strip, never the chips.
	apk := writeFile(t, "app.apk", "x")
	m.Update(tea.PasteMsg{Content: `"` + apk + `"`})
	if m.target != apk || len(m.chips) != 0 {
		t.Fatalf("target = %q chips = %#v, want the apk as the target", m.target, m.chips)
	}
	if m.ta.Value() != "" {
		t.Fatalf("draft = %q, want empty", m.ta.Value())
	}
	if m.sugMode != ModeStatic || m.modeOverride != "" {
		t.Fatalf("suggested mode = %q override = %q, want a suggested static", m.sugMode, m.modeOverride)
	}
	frame := stripANSI(m.View().Content)
	if !strings.Contains(frame, "target: ") || !strings.Contains(frame, "mode: static ▾") {
		t.Fatalf("context strip missing the target/badge:\n%s", frame)
	}

	// The directive Enter is the launch: one key, no second Enter, no target
	// field to walk through first.
	m.ta.SetValue("audit this app")
	m.Update(keyPress(tea.KeyEnter))
	if spawns != 1 {
		t.Fatalf("spawns = %d after the directive Enter, want the launch", spawns)
	}
	if lastCfg.Target != apk || lastCfg.Instruction != "audit this app" {
		t.Fatalf("run config = %#v, want the target and the directive", lastCfg)
	}
	// A failed spawn keeps the target and the directive so the next Enter retries.
	if !strings.Contains(m.feedback, "launch failed") {
		t.Fatalf("feedback = %q, want the retry line", m.feedback)
	}
	if !retryLineInView.MatchString(stripANSI(m.View().Content)) {
		t.Fatalf("retry line missing from the view:\n%s", stripANSI(m.View().Content))
	}
	m.Update(keyPress(tea.KeyEnter))
	if spawns != 2 {
		t.Fatalf("spawns = %d, want the retry launch", spawns)
	}

	// /target writes the strip; the next Enter uses it.
	m.resetWelcome()
	m.ta.SetValue("/target https://shop.example/y")
	m.Update(keyPress(tea.KeyEnter))
	if m.target != "https://shop.example/y" || m.sugMode != ModeWeb {
		t.Fatalf("target = %q mode = %q, want the /target write", m.target, m.sugMode)
	}
	m.ta.SetValue("hunt IDOR in the cart")
	m.Update(keyPress(tea.KeyEnter))
	if spawns != 3 || lastCfg.Target != "https://shop.example/y" {
		t.Fatalf("spawns = %d target = %q, want the /target target", spawns, lastCfg.Target)
	}

	// /budget still adjusts the launch.
	m.resetWelcome()
	m.Update(tea.PasteMsg{Content: "https://shop.example/y"})
	m.ta.SetValue("/budget 0")
	m.Update(keyPress(tea.KeyEnter))
	if m.budget != 0 || !strings.Contains(m.feedback, "budget: unbudgeted") {
		t.Fatalf("budget = %v feedback = %q, want unbudgeted", m.budget, m.feedback)
	}

	// Chips: backspace on an empty box pops the last one.
	m.resetWelcome()
	a, b := writeFile(t, "a.md", "x"), writeFile(t, "b.md", "y")
	m.Update(tea.PasteMsg{Content: a + " " + b})
	if len(m.chips) != 2 {
		t.Fatalf("chips = %#v, want 2", m.chips)
	}
	m.Update(keyPress(tea.KeyBackspace))
	if len(m.chips) != 1 || m.chips[0] != a {
		t.Fatalf("chips after backspace = %#v", m.chips)
	}

	// Slash commands stay local, and an unknown phase still says so honestly.
	m.ta.SetValue("/help")
	m.Update(keyPress(tea.KeyEnter))
	if !strings.Contains(m.feedback, "commands:") {
		t.Fatalf("feedback = %q, want the command list", m.feedback)
	}
	if !m.km.open {
		t.Fatal("/help did not open the keymap")
	}
	m.Update(keyPress(tea.KeyEscape)) // the overlay is modal: close it first
	m.ta.SetValue("/resume dvba")
	m.Update(keyPress(tea.KeyEnter))
	if !strings.Contains(m.feedback, "not available on the welcome screen") {
		t.Fatalf("feedback = %q, want the phase note", m.feedback)
	}

	// Rendering the shell must not panic and must show the brand slot.
	if view := m.View(); !strings.Contains(view.Content, "target: none") {
		t.Fatalf("view missing wordmark:\n%s", view.Content)
	}
}

// writeFile creates a real file so ResolveTarget's only probe (existence) can
// classify it.
func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return path
}

// Paste routing: one target fills an empty target, an occupied target chips
// paths, multiple targets stay chips, and prose always stays prose.
func TestPasteRouting(t *testing.T) {
	apk := writeFile(t, "app.apk", "x")
	other := writeFile(t, "lib.zip", "x")

	m := newModel(t.TempDir())
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})

	// A URL paste is PROSE: no passive adoption, no pill — the target is set
	// explicitly (/target, the knob) or by answering the inline ask.
	m.Update(tea.PasteMsg{Content: "https://shop.example/api"})
	if m.target != "" || len(m.chips) != 0 {
		t.Fatalf("target = %q chips = %#v, want the URL as plain text", m.target, m.chips)
	}
	if got := m.ta.Value(); !strings.Contains(got, "https://shop.example/api") {
		t.Fatalf("box = %q, want the link as text", got)
	}
	m.ta.Reset()

	// With a target set, a pasted URL is prose in the box — never a chip pill.
	m.Update(tea.PasteMsg{Content: "https://shop.example/other"})
	if got := m.ta.Value(); !strings.Contains(got, "https://shop.example/other") {
		t.Fatalf("box = %q, want the link as text", got)
	}
	if len(m.chips) != 0 {
		t.Fatalf("chips = %#v, want no pill for a link", m.chips)
	}
	m.ta.Reset()

	// With a target set, a dropped FILE becomes a chip.
	m.setTargetField("https://shop.example/api")
	m.Update(tea.PasteMsg{Content: `"` + apk + `"`})
	if m.target != "https://shop.example/api" {
		t.Fatalf("target = %q, want the URL kept", m.target)
	}
	if len(m.chips) != 1 || m.chips[0] != apk {
		t.Fatalf("chips = %#v, want the occupied-target drop chipped", m.chips)
	}

	// android:// is prose too: no passive adoption.
	m.resetWelcome()
	m.Update(tea.PasteMsg{Content: "android://com.example.app"})
	if m.target != "" || !strings.Contains(m.ta.Value(), "android://com.example.app") {
		t.Fatalf("target = %q box = %q, want the intent as text", m.target, m.ta.Value())
	}

	// Multiple paths stay chips, never a target.
	m.resetWelcome()
	m.Update(tea.PasteMsg{Content: apk + " " + other})
	if len(m.chips) != 2 || m.target != "" {
		t.Fatalf("chips = %#v target = %q, want two chips and no target", m.chips, m.target)
	}

	// Prose goes to the box, never the target.
	m.resetWelcome()
	m.Update(tea.PasteMsg{Content: "audit the checkout flow"})
	if m.ta.Value() != "audit the checkout flow" || m.target != "" {
		t.Fatalf("draft = %q target = %q, want the prose in the box", m.ta.Value(), m.target)
	}
	if !m.ta.Focused() {
		t.Fatal("the pasted prose did not keep the cursor")
	}

	// A path+prose paste keeps the path as a chip and the prose as the draft.
	m.resetWelcome()
	m.Update(tea.PasteMsg{Content: "review " + apk + " now"})
	if len(m.chips) != 1 || m.chips[0] != apk || strings.TrimSpace(m.ta.Value()) != "review now" {
		t.Fatalf("chips = %#v draft = %q, want the path hoisted out", m.chips, m.ta.Value())
	}

	// A second target with the target already set never replaces it: a URL
	// lands in the box as prose (no pill), a path lands as a chip.
	m.resetWelcome()
	m.setTargetField("https://a.example")
	m.Update(tea.PasteMsg{Content: "https://b.example"})
	if m.target != "https://a.example" || len(m.chips) != 0 {
		t.Fatalf("target = %q chips = %#v, want the first target kept", m.target, m.chips)
	}
	if !strings.Contains(m.ta.Value(), "https://b.example") {
		t.Fatalf("box = %q, want the second link as prose", m.ta.Value())
	}

	// A pasted command is prose, not an absolute path (/budget would otherwise
	// become a chip called "/budget").
	m.resetWelcome()
	m.Update(tea.PasteMsg{Content: "/budget 20"})
	if m.ta.Value() != "/budget 20" || len(m.chips) != 0 || m.budget != defaultBudget {
		t.Fatalf("draft = %q chips = %#v budget = %v, want the command as text", m.ta.Value(), m.chips, m.budget)
	}

	// A path TYPED into the box stays prose: only drops resolve targets.
	m.resetWelcome()
	t.Setenv("PARRIER_MODEL", "test/model")
	launched := 0
	m.spawn = func(RunConfig) (*Supervisor, error) {
		launched++
		return nil, errors.New("test: no spawn")
	}
	m.setTargetField("https://shop.example/api")
	m.ta.SetValue("look at " + apk)
	m.Update(keyPress(tea.KeyEnter))
	if launched != 1 || len(m.chips) != 0 {
		t.Fatalf("launched = %d chips = %#v, want the prose sent and no chip", launched, m.chips)
	}
}

// Enter with a directive and no target opens the inline ask in the conversation;
// answering it launches with the preserved directive, esc dismisses it and keeps
// the draft, and /target is the other way to satisfy it.
func TestInlineTargetAsk(t *testing.T) {
	t.Setenv("PARRIER_MODEL", "test/model")
	m := newModel(t.TempDir())
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	spawns := 0
	var lastCfg RunConfig
	m.spawn = func(cfg RunConfig) (*Supervisor, error) {
		spawns++
		lastCfg = cfg
		return nil, errors.New("test: no spawn")
	}

	m.ta.SetValue("audit the app")
	m.Update(keyPress(tea.KeyEnter))
	if m.ask == nil {
		t.Fatalf("no inline ask (feedback %q)", m.feedback)
	}
	if spawns != 0 {
		t.Fatal("launched without a target")
	}
	if m.ta.Value() != "audit the app" {
		t.Fatalf("draft = %q, the directive must be preserved visibly", m.ta.Value())
	}
	frame := stripANSI(m.render())
	for _, want := range []string{"audit the app"} {
		if !strings.Contains(frame, want) {
			t.Fatalf("ask view missing %q:\n%s", want, frame)
		}
	}
	if strings.Contains(frame, askTargetLine) {
		t.Fatalf("target ask must not contain instructional hints:\n%s", frame)
	}

	// A bad answer is an inline error on that same row; nothing launches.
	m.ask.input.SetValue("notatarget")
	m.Update(keyPress(tea.KeyEnter))
	if m.ask == nil || m.ask.err == "" || spawns != 0 {
		t.Fatalf("bad answer: ask=%v err=%q spawns=%d", m.ask != nil, m.ask.err, spawns)
	}
	if !strings.Contains(stripANSI(m.render()), "no target in") {
		t.Fatal("the bad-answer error is not on screen")
	}

	// A good answer launches with the directive that was already in the box.
	m.ask.input.SetValue("example.com")
	m.Update(keyPress(tea.KeyEnter))
	if spawns != 1 || lastCfg.Target != "example.com" || lastCfg.Instruction != "audit the app" {
		t.Fatalf("spawns = %d cfg = %#v, want the answer target + preserved directive", spawns, lastCfg)
	}
	if m.ask != nil {
		t.Fatal("the ask stayed up after it was answered")
	}

	// esc dismisses the ask and leaves the draft where it was.
	m.resetWelcome()
	m.ta.SetValue("hunt the cart")
	m.Update(keyPress(tea.KeyEnter))
	if m.ask == nil {
		t.Fatal("no ask to dismiss")
	}
	m.Update(keyPress(tea.KeyEscape))
	if m.ask != nil || m.ta.Value() != "hunt the cart" || !m.ta.Focused() {
		t.Fatalf("esc: ask=%v draft=%q focused=%v", m.ask != nil, m.ta.Value(), m.ta.Focused())
	}

	// "/" while the ask is empty hands the cursor back to the box, so /target
	// is the other way to satisfy it.
	m.Update(keyPress(tea.KeyEnter)) // asks again
	m.Update(keyPress('/'))
	if m.ask != nil || !m.paletteOpen() {
		t.Fatalf("slash did not move to the command route: ask=%v palette=%v", m.ask != nil, m.paletteOpen())
	}
	m.ta.SetValue("/target https://shop.example/z")
	m.Update(keyPress(tea.KeyEnter))
	if m.target != "https://shop.example/z" {
		t.Fatalf("target = %q, want the /target write", m.target)
	}
	if m.ask != nil {
		t.Fatal("the ask is still up after /target")
	}
}

// A git remote or directory is refused inline, and a forced mode cannot unlock it.
func TestValidateTargetRefusesSourceTargets(t *testing.T) {
	t.Setenv("PARRIER_MODEL", "test/model")
	m := newModel(t.TempDir())
	for _, in := range []string{"git@github.com:acme/app.git", "https://github.com/acme/app.git", t.TempDir()} {
		for _, override := range []Mode{"", ModeStatic} {
			m.modeOverride = override
			if _, err := m.validateTarget(in); !errors.Is(err, ErrSourceTarget) {
				t.Fatalf("validateTarget(%q) override=%q err=%v, want the source-target refusal", in, override, err)
			}
		}
	}
}

// The context strip renders every state: no target, a target with its mode
// badge, an override, and an unbudgeted run.
func TestContextStripStates(t *testing.T) {
	t.Setenv("PARRIER_MODEL", "test/model")
	t.Setenv("PARRIER_PRICE_INPUT_PER_MTOK", "1")
	t.Setenv("PARRIER_PRICE_CACHED_INPUT_PER_MTOK", "0.1")
	t.Setenv("PARRIER_PRICE_OUTPUT_PER_MTOK", "2")
	m := newModel(t.TempDir())
	m.providersPath = filepath.Join(t.TempDir(), "providers.json")
	m.profiles, m.selID = nil, "" // never read the developer's real store
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})

	out := stripANSI(m.render())
	for _, want := range []string{
		"target: none",
		"test/model",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("strip missing %q:\n%s", want, out)
		}
	}
	// No runs yet: the pill hides instead of printing an empty state.
	if strings.Contains(out, "● runs") {
		t.Fatalf("runs pill must hide with no runs:\n%s", out)
	}

	m.setTargetField("android://com.example.bank")
	if out := stripANSI(m.render()); !strings.Contains(out, "android://com.example.bank · mode: dyn ▾") {
		t.Fatalf("android target/badge missing:\n%s", out)
	}

	// A click-cycled override renders accent-styled in the same segment.
	m.cycleMode(false) // auto -> web
	if mode, overridden := m.modeState(); mode != ModeWeb || !overridden {
		t.Fatalf("mode = %q overridden = %v, want a web override", mode, overridden)
	}
	if out := stripANSI(m.render()); !strings.Contains(out, "web ▾ (forced)") {
		t.Fatalf("override badge is not accent-styled:\n%s", stripANSI(m.render()))
	}

	// Budget is a knob on the settings row, shown once.
	m.budget = 0
	if out := stripANSI(m.render()); strings.Count(out, "no budget") != 1 {
		t.Fatalf("budget must appear once on the settings row:\n%s", out)
	}
}

// The palette filters fuzzily, enter runs a no-argument command and prefills an
// argument-taking one, and esc returns to plain text.
func TestSlashPalette(t *testing.T) {
	m := newModel(t.TempDir())
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m.spawn = func(RunConfig) (*Supervisor, error) {
		t.Fatal("a palette command launched a run")
		return nil, nil
	}

	m.ta.SetValue("/t")
	m.palClosed = false
	if !m.paletteOpen() {
		t.Fatal("a typed slash did not open the palette")
	}
	if rows := m.paletteRows(); len(rows) != 1 || paletteCommands[rows[0]].name != "target" {
		t.Fatalf("rows = %v, want just target", rows)
	}
	m.Update(keyPress(tea.KeyEnter)) // prefill, not run
	if got := m.ta.Value(); got != "/target " {
		t.Fatalf("prefill = %q, want \"/target \"", got)
	}
	if m.paletteOpen() {
		t.Fatal("the palette stayed open after the prefill")
	}

	// Typing the value then Enter parses directly (muscle memory).
	m.ta.SetValue("/target example.com")
	m.Update(keyPress(tea.KeyEnter))
	if m.target != "example.com" {
		t.Fatalf("target = %q, want the typed value", m.target)
	}

	// esc hides the palette and leaves the text alone.
	m.ta.SetValue("/c")
	m.palClosed = false
	m.Update(keyPress(tea.KeyEscape))
	if m.paletteOpen() || m.ta.Value() != "/c" {
		t.Fatalf("esc: open=%v text=%q", m.paletteOpen(), m.ta.Value())
	}

	// A no-argument command runs from the selection: clear wipes the draft.
	m.ta.SetValue("/cl")
	m.palClosed = false
	m.Update(keyPress(tea.KeyEnter))
	if m.ta.Value() != "" || !strings.Contains(m.feedback, "draft cleared") {
		t.Fatalf("text = %q feedback = %q, want the clear", m.ta.Value(), m.feedback)
	}

	// ↑↓ moves the selection and the selected row is what Enter runs.
	m.ta.SetValue("/")
	m.palClosed = false
	m.Update(keyPress(tea.KeyDown))
	if m.palSel != 1 {
		t.Fatalf("palSel = %d, want 1 after down", m.palSel)
	}
	m.Update(keyPress(tea.KeyUp))
	if m.palSel != 0 {
		t.Fatalf("palSel = %d, want 0 after up", m.palSel)
	}
}

// The footer is the whole advertised key surface (principle 3): four keys, no
// chords. "?" opens the searchable keymap, which is where the rest lives.
func TestWelcomeFooterText(t *testing.T) {
	t.Setenv("PARRIER_MODEL", "test/model")
	m := newModel(t.TempDir())
	m.profiles, m.selID = nil, ""
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	if out := stripANSI(m.render()); !strings.Contains(out, "paste a target to begin") {
		t.Fatalf("no-target footer must name the next step:\n%s", out)
	}
	m.setTargetField("https://a.example")
	if out := stripANSI(m.render()); !strings.Contains(out, "enter launch") {
		t.Fatalf("persistent footer legend missing:\n%s", out)
	}
	m.Update(tea.KeyPressMsg{Code: '?', Text: "?"})
	if !m.km.open {
		t.Fatalf("feedback = %q, want the keymap open on ?", m.feedback)
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})

	// With text in the box, "?" is just text.
	m.feedback = ""
	m.ta.Focus() // a real program focuses the box in Init
	m.ta.SetValue("why")
	m.ta.CursorEnd()
	m.Update(tea.KeyPressMsg{Code: '?', Text: "?"})
	if m.km.open || !strings.HasSuffix(m.ta.Value(), "?") {
		t.Fatalf("overlay open=%v text = %q, want the ? typed", m.km.open, m.ta.Value())
	}
}

// The fuzzy filter ranks name prefixes first and only matches from the same
// first rune, so "/t" does not drag in budget or quit.
func TestPaletteFilter(t *testing.T) {
	names := func(q string) []string {
		rows := paletteFilter(q)
		out := make([]string, len(rows))
		for i, r := range rows {
			out[i] = paletteCommands[r].name
		}
		return out
	}
	if got := names("t"); !reflect.DeepEqual(got, []string{"target"}) {
		t.Fatalf("t -> %v", got)
	}
	if got := names("tgt"); !reflect.DeepEqual(got, []string{"target"}) {
		t.Fatalf("tgt -> %v", got)
	}
	if got := names("cl"); !reflect.DeepEqual(got, []string{"clear"}) {
		t.Fatalf("cl -> %v", got)
	}
	if got := names("prov"); !reflect.DeepEqual(got, []string{"model"}) {
		t.Fatalf("prov -> %v (alias), want model", got)
	}
	if got := names("zzz"); len(got) != 0 {
		t.Fatalf("zzz -> %v, want none", got)
	}
	if got := names(""); len(got) != len(paletteCommands) {
		t.Fatalf("empty -> %d rows, want all %d", len(got), len(paletteCommands))
	}
}

// The strip width splitter keeps short values whole and cuts the widest.
func TestSplitWidths(t *testing.T) {
	got := splitWidths([]int{22, 34, 33}, 47)
	sum := 0
	for _, v := range got {
		sum += v
	}
	if sum != 47 {
		t.Fatalf("sum = %d, want the whole budget used: %v", sum, got)
	}
	if want := []int{16, 16, 15}; !reflect.DeepEqual(got, want) {
		t.Fatalf("split = %v, want %v", got, want)
	}
	if got := splitWidths([]int{5, 6}, 20); !reflect.DeepEqual(got, []int{5, 6}) {
		t.Fatalf("roomy split = %v, want both whole", got)
	}
	if got := splitWidths([]int{5, 6}, 0); !reflect.DeepEqual(got, []int{0, 0}) {
		t.Fatalf("zero split = %v", got)
	}
}

// An empty directive is allowed: the engine's default instruction runs.
func TestEmptyDirectiveLaunchAllowed(t *testing.T) {
	t.Setenv("PARRIER_MODEL", "test/model")
	m := newModel(t.TempDir())
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	var got *RunConfig
	m.spawn = func(cfg RunConfig) (*Supervisor, error) {
		got = &cfg
		return nil, errors.New("test: no spawn")
	}

	m.setTargetField("https://shop.example/api") // explicit: URL paste is prose now
	m.Update(keyPress(tea.KeyEnter))             // empty directive -> launch
	if got == nil {
		t.Fatalf("no launch with an empty directive: %q", m.feedback)
	}
	if got.Instruction != "" {
		t.Fatalf("instruction = %q, want the empty default", got.Instruction)
	}
	if got.Target != "https://shop.example/api" {
		t.Fatalf("target = %q", got.Target)
	}
}

// No profile and no env model is an inline error, never a spawn and never a
// panic: the operator has to connect a provider first.
func TestLaunchWithoutModelStaysInline(t *testing.T) {
	t.Setenv("PARRIER_MODEL", "")
	m := newModel(t.TempDir())
	m.providersPath = filepath.Join(t.TempDir(), "providers.json")
	m.profiles, m.selID = nil, ""
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m.setTargetField("example.com")
	m.ta.SetValue("audit it")

	spawned := false
	m.spawn = func(RunConfig) (*Supervisor, error) {
		spawned = true
		return nil, nil
	}
	m.Update(keyPress(tea.KeyEnter))
	if spawned {
		t.Fatal("spawned a run with no model configured")
	}
	if !strings.Contains(m.feedback, "no model") {
		t.Fatalf("feedback = %q, want the no-model error", m.feedback)
	}
	if m.target != "example.com" || m.ta.Value() != "audit it" {
		t.Fatalf("target = %q draft = %q, want both kept for the retry", m.target, m.ta.Value())
	}
	if m.running != nil {
		t.Fatal("running screen came up without a successful spawn")
	}
}

// A spawn failure is surfaced inline and the target + directive stay so Enter
// retries the launch.
func TestLaunchFailureStaysInline(t *testing.T) {
	t.Setenv("PARRIER_MODEL", "test/model")
	m := newModel(t.TempDir())
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m.setTargetField("example.com")
	m.ta.SetValue("audit it")
	m.spawn = func(RunConfig) (*Supervisor, error) { return nil, errors.New("boom") }

	m.Update(keyPress(tea.KeyEnter))
	if !strings.Contains(m.feedback, "boom") {
		t.Fatalf("feedback = %q, want the inline failure", m.feedback)
	}
	for _, want := range []string{"target: example.com", "mode: web", "unbudgeted"} {
		if !strings.Contains(m.feedback, want) {
			t.Fatalf("feedback = %q, want %q", m.feedback, want)
		}
	}
	// No prices for this env-only model, so the retry line must not promise a
	// cap the engine would refuse.
	if strings.Contains(m.feedback, "budget: $") {
		t.Fatalf("feedback = %q, want no budget promise without pricing", m.feedback)
	}
	if m.running != nil {
		t.Fatal("running screen came up after a failed spawn")
	}
}

// The runs pill is the trigger line that opens the runs list: the count, no
// names dumped. "/" opens the list's own filter; enter applies it, enter again
// replays; esc restores the text.
func TestRecentRunsInlineList(t *testing.T) {
	root := t.TempDir()
	now := time.Now()
	for i, name := range []string{"run-e", "run-d", "run-c", "run-b", "run-a"} {
		writeRunFixture(t, root, name, `{"status":"completed","llm_usage":{"cost":0.5}}`, now.Add(-time.Duration(i)*time.Minute))
		writeRunFinishedEvents(t, root, name) // finished logs: Terminal, not zombie rows
	}
	m := newModel(root)
	m.Update(tea.WindowSizeMsg{Width: 140, Height: 40})

	// Closed: only the compact pill with the count (capped at the panel
	// limit) — no names dumped.
	out := stripANSI(m.render())
	if !strings.Contains(out, "history: 5 runs") || strings.Contains(out, "run-e") {
		t.Fatalf("closed popup must show only the pill:\n%s", out)
	}

	// Open: the list shows runs with status glyph and cost.
	m.openRunsPanel()
	out = stripANSI(m.View().Content)
	if !strings.Contains(out, "run-e") || !strings.Contains(out, "✓") || !strings.Contains(out, "$0.50") {
		t.Fatalf("panel missing the newest run:\n%s", out)
	}

	// Filtering by subsequence; enter replays the highlight (FilterApplied
	// is pickable — only typing-in-filter defers the pick).
	m.runsPanel.setFilter("run-d") // matches run-d only
	m.Update(keyPress(tea.KeyEnter))
	if m.running == nil || !m.running.replay {
		t.Fatalf("enter did not replay the filtered run (running=%v)", m.running)
	}

	// /runs on a fresh welcome opens the list.
	m2 := newModel(root)
	m2.Update(tea.WindowSizeMsg{Width: 140, Height: 40})
	m2.ta.SetValue("/runs")
	m2.Update(keyPress(tea.KeyEnter))
	if m2.runsPanel == nil || m2.running != nil {
		t.Fatalf("runsPanel = %v running = %v, want the panel open", m2.runsPanel != nil, m2.running != nil)
	}
}

// One cursor, one focus: the box always owns the cursor. Tab is reserved and
// must not move it, cycle a mode or insert anything. Blink animation itself
// needs a real terminal; here we prove the cell exists and Init wires it up.
func TestSingleFocusCursor(t *testing.T) {
	m := newModel(t.TempDir())
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 40})

	// Init must batch a blink kick with the box focus: without it the cursor
	// shows once and never animates.
	var blinkBatched bool
	for _, c := range batched(m.Init()) {
		if reflect.ValueOf(c).Pointer() == reflect.ValueOf(textarea.Blink).Pointer() {
			blinkBatched = true
		}
	}
	if !blinkBatched {
		t.Fatal("Init does not batch textarea.Blink")
	}
	if !m.ta.Focused() || !m.ta.VirtualCursor() {
		t.Fatal("the box does not own the cursor")
	}
	if !hasReverseCell(m.View().Content) {
		t.Fatalf("focused dump has no cursor cell:\n%q", m.View().Content)
	}

	// Tab is reserved: no mode cycling, no focus change, no insertion.
	m.ta.SetValue("draft")
	m.Update(keyPress(tea.KeyTab))
	m.Update(tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
	if m.modeOverride != "" || m.ta.Value() != "draft" || !m.ta.Focused() {
		t.Fatalf("tab changed state: mode=%q text=%q focused=%v", m.modeOverride, m.ta.Value(), m.ta.Focused())
	}

	// The inline ask is the only other cursor, and it gives it back on esc.
	m.ta.SetValue("audit it")
	m.Update(keyPress(tea.KeyEnter))
	if m.ask == nil || !m.ask.input.Focused() || m.ta.Focused() {
		t.Fatal("the ask did not take the cursor")
	}
	m.Update(keyPress(tea.KeyEscape))
	if !m.ta.Focused() {
		t.Fatal("esc did not give the cursor back to the box")
	}
}

// batched flattens one level of tea.Batch.
func batched(cmd tea.Cmd) []tea.Cmd {
	if cmd == nil {
		return nil
	}
	msg, ok := cmd().(tea.BatchMsg)
	if !ok {
		return nil
	}
	return msg
}

var sgrPattern = regexp.MustCompile(`\x1b\[([0-9;]*)m`)

// hasReverseCell reports an SGR 7 (reverse video) span — how bubbles renders
// the inline cursor cell.
func hasReverseCell(s string) bool {
	for _, match := range sgrPattern.FindAllStringSubmatch(s, -1) {
		for _, param := range strings.Split(match[1], ";") {
			if param == "7" {
				return true
			}
		}
	}
	return false
}

// The welcome prompt box soft-wraps and grows to promptMaxRows, then scrolls
// internally; the rows under it move down instead of being clipped. The height
// is the textarea's own (DynamicHeight), so it always agrees with what it wraps.
func TestWelcomePromptBoxWrapsAndGrows(t *testing.T) {
	const para = "audit the login endpoint for authorization bypass on every role "
	for _, h := range []int{30, 40} {
		m := newModel(t.TempDir())
		m.Update(tea.WindowSizeMsg{Width: 120, Height: h})
		if got := m.ta.Height(); got != welcomePromptMinRows {
			t.Fatalf("%d rows: empty draft box = %d rows, want %d", h, got, welcomePromptMinRows)
		}

		// The console's own paste path must recompute the height.
		m.Update(tea.PasteMsg{Content: strings.Repeat(para, 8) + "needs-review"})
		if got := m.ta.Height(); got != promptMaxRows {
			t.Fatalf("%d rows: wrapped box = %d rows, want the %d-row cap", h, got, promptMaxRows)
		}
		// Past the cap the box scrolls internally instead of clipping: the
		// cursor's row (the tail of the draft) is what stays visible.
		if m.ta.ScrollYOffset() == 0 || !strings.Contains(stripANSI(m.ta.View()), "needs-review") {
			t.Fatalf("%d rows: box did not scroll to the cursor: offset=%d", h, m.ta.ScrollYOffset())
		}
		if got := lipgloss.Height(m.promptBox()); got != promptMaxRows+2 {
			t.Fatalf("%d rows: box frame = %d rows, want %d (content + border)", h, got, promptMaxRows+2)
		}
		out := stripANSI(m.render())
		rows := strings.Split(out, "\n")
		if len(rows) != h {
			t.Fatalf("%d rows: view is %d rows, want exactly %d", h, len(rows), h)
		}
		if strings.Contains(out, "enter send") {
			t.Fatalf("%d rows: instructional footer must stay hidden:\n%s", h, out)
		}

		// Shrinking the draft shrinks the box back to its minimum.
		m.ta.SetValue("short")
		if got := m.ta.Height(); got != welcomePromptMinRows {
			t.Fatalf("%d rows: shrunk box = %d rows, want %d", h, got, welcomePromptMinRows)
		}
		if got := lipgloss.Height(m.promptBox()); got != welcomePromptMinRows+2 {
			t.Fatalf("%d rows: shrunk frame = %d rows, want %d", h, got, welcomePromptMinRows+2)
		}
	}
}

// The welcome stack — wordmark, question, box, chips, inline ask, context
// strip, recent runs, palette, footer — fits every supported size: every row is
// at most the terminal width and the screen is exactly the terminal height.
func TestWelcomeLayoutFits(t *testing.T) {
	const para = "audit the login endpoint for authorization bypass on every role "
	root := t.TempDir()
	writeRunFixture(t, root, "run-a", `{"status":"completed","llm_usage":{"cost":0.5}}`, time.Now())

	for _, w := range []int{100, 120, 140} {
		for _, h := range []int{30, 40} {
			m := newModel(root)
			m.Update(tea.WindowSizeMsg{Width: w, Height: h})
			m.setTargetField("https://a-very-long-internal-hostname.example.test/some/deep/path?with=query")
			m.cycleMode(false) // accent badge
			m.cycleMode(false)
			m.ta.SetValue(strings.Repeat(para, 3))
			m.chips = []string{"/tmp/scope.md"}
			m.feedback = "no target in \"x\" — tried URL, host[:port], android://pkg · click the target segment to force a mode"

			out := stripANSI(m.render())
			lines := strings.Split(out, "\n")
			if len(lines) != h {
				t.Fatalf("%dx%d: %d rows, want %d", w, h, len(lines), h)
			}
			for i, line := range lines {
				if got := ansi.StringWidth(line); got > w {
					t.Fatalf("%dx%d: row %d is %d cells (max %d): %q", w, h, i, got, w, line)
				}
			}
			for _, want := range []string{"target: ", "model ", "history: ", "bypass on every role"} {
				if !strings.Contains(out, want) {
					t.Fatalf("%dx%d: missing %q:\n%s", w, h, want, out)
				}
			}
		}
	}
}

// The inline ask and the palette add rows without breaking the same guards, at
// the smallest supported height.
func TestWelcomeAskAndPaletteLayoutFits(t *testing.T) {
	for _, size := range [][2]int{{100, 30}, {140, 40}} {
		m := newModel(t.TempDir())
		m.Update(tea.WindowSizeMsg{Width: size[0], Height: size[1]})
		m.ta.SetValue("audit the app")
		m.submit() // no target -> ask
		if m.ask == nil {
			t.Fatalf("%v: no ask", size)
		}
		m.ta.SetValue("/")
		m.ask = nil // both visible states are checked separately below
		m.palClosed = false

		out := stripANSI(m.render())
		lines := strings.Split(out, "\n")
		if len(lines) != size[1] {
			t.Fatalf("%v: %d rows, want %d", size, len(lines), size[1])
		}
		for i, line := range lines {
			if got := ansi.StringWidth(line); got > size[0] {
				t.Fatalf("%v: row %d is %d cells (max %d): %q", size, i, got, size[0], line)
			}
		}
		if !strings.Contains(out, "set the target") {
			t.Fatalf("%v: palette missing:\n%s", size, out)
		}

		// The ask adds its own rows above the strip.
		m.palClosed = true
		m.ta.SetValue("audit the app")
		m.submit()
		out = stripANSI(m.render())
		if got := len(strings.Split(out, "\n")); got != size[1] {
			t.Fatalf("%v: ask view is %d rows, want %d", size, got, size[1])
		}
		if !strings.Contains(out, "target: none") {
			t.Fatalf("%v: ask/strip missing:\n%s", size, out)
		}
	}
}

// launchThroughFakeChild resolves the run config from the welcome model and
// spawns the package's fake engine, returning the argv + provider env the child
// actually received. That is the only place PARRIER_PRICE_* and --max-budget can
// be observed end to end.
func launchThroughFakeChild(t *testing.T, m *model) (args []string, env map[string]string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv(fakeChildEnv, dir)
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cfg, err := m.runConfig(TargetResult{Target: "example.com", Mode: ModeWeb}, "")
	if err != nil {
		t.Fatalf("runConfig: %v", err)
	}
	cfg.BinPath = exe
	cfg.RunsDir = filepath.Join(dir, "runs")
	cfg.RunName = sanitizeRunName("price-check")

	sup := NewSupervisor(cfg)
	if err := sup.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	childPath := filepath.Join(dir, "child.json")
	waitFor(t, 20*time.Second, "child argv dump", func() bool { return pathExists(childPath) })
	raw, err := os.ReadFile(childPath)
	if err != nil {
		t.Fatalf("read child dump: %v", err)
	}
	var child struct {
		Args []string          `json:"args"`
		Env  map[string]string `json:"env"`
	}
	if err := json.Unmarshal(raw, &child); err != nil {
		t.Fatalf("decode child dump: %v", err)
	}
	if err := sup.Seize(); err != nil {
		t.Fatalf("Seize: %v", err)
	}
	select {
	case <-sup.Wait():
	case <-time.After(20 * time.Second):
		t.Fatal("fake child did not exit")
	}
	return child.Args, child.Env
}

// Complete profile prices reach the child, and the typed budget rides along.
func TestLaunchSendsPricesAndBudget(t *testing.T) {
	pr := sampleProfile()
	pr.Prices = &providerPrices{InputMtok: 0.27, CachedInputMtok: 0.07, OutputMtok: 1.1}
	m := pricesModel(t, pr)
	m.budget = 10

	args, env := launchThroughFakeChild(t, m)
	if got := argValue(args, "--max-budget"); got != "10" {
		t.Fatalf("--max-budget = %q, want 10 (argv %v)", got, args)
	}
	want := map[string]string{
		"PARRIER_PRICE_INPUT_PER_MTOK":        "0.27",
		"PARRIER_PRICE_CACHED_INPUT_PER_MTOK": "0.07",
		"PARRIER_PRICE_OUTPUT_PER_MTOK":       "1.1",
	}
	for k, v := range want {
		if env[k] != v {
			t.Fatalf("child env %s = %q, want %q", k, env[k], v)
		}
	}
}

// The real failure that motivated this: budget 10 on a profile without prices.
// The child must get an explicit --max-budget 0 and no partial price env.
func TestLaunchWithoutPricesGoesUnbudgeted(t *testing.T) {
	for name, prices := range map[string]*providerPrices{
		"absent":  nil,
		"partial": {InputMtok: 0.27, OutputMtok: 1.1},
	} {
		t.Run(name, func(t *testing.T) {
			// Ambient price env must not leak into this assertion.
			t.Setenv("PARRIER_PRICE_INPUT_PER_MTOK", "")
			t.Setenv("PARRIER_PRICE_CACHED_INPUT_PER_MTOK", "")
			t.Setenv("PARRIER_PRICE_OUTPUT_PER_MTOK", "")

			pr := sampleProfile()
			pr.Prices = prices
			m := pricesModel(t, pr)
			m.budget = 10

			args, env := launchThroughFakeChild(t, m)
			if got := argValue(args, "--max-budget"); got != "0" {
				t.Fatalf("--max-budget = %q, want an explicit 0 (argv %v)", got, args)
			}
			if !containsArg(args, "--max-budget") {
				t.Fatalf("--max-budget missing entirely: %v", args)
			}
			for k, v := range env {
				if strings.HasPrefix(k, "PARRIER_PRICE_") && v != "" {
					t.Fatalf("child env %s = %q, want no price env for an unpriced run", k, v)
				}
			}
			// The launch feedback says the truth.
			if !strings.Contains(m.launchLine(TargetResult{Target: "example.com", Mode: ModeWeb}), "unbudgeted") {
				t.Fatalf("launch line hides the missing cap: %q", m.launchLine(TargetResult{Target: "example.com", Mode: ModeWeb}))
			}
		})
	}
}

// /budget 0 is an explicit choice: unbudgeted, with no warning attached.
func TestLaunchLineBudgetModes(t *testing.T) {
	pr := sampleProfile()
	pr.Prices = &providerPrices{InputMtok: 0.27, CachedInputMtok: 0.07, OutputMtok: 1.1}
	m := pricesModel(t, pr)
	res := TargetResult{Target: "example.com", Mode: ModeWeb}

	m.budget = 10
	if line := m.launchLine(res); !strings.Contains(line, "budget: $10.00") {
		t.Fatalf("priced launch line = %q, want the dollar cap", line)
	}
	m.budget = 0
	if line := m.launchLine(res); !strings.Contains(line, "unbudgeted") || strings.Contains(line, "$") {
		t.Fatalf("/budget 0 launch line = %q, want unbudgeted", line)
	}

	// A budget with partial prices cannot be enforced either.
	m.profiles[0].Prices = &providerPrices{InputMtok: 0.27}
	m.budget = 10
	if line := m.launchLine(res); !strings.Contains(line, "unbudgeted") {
		t.Fatalf("partial-price launch line = %q, want unbudgeted", line)
	}
}

// The live bug: two launches against the same target shared one run name, so the
// engine child died on "already exists" and the screen replayed the first run's
// events. Each launch must own a run directory, and its screen must tail that one.
func TestSecondLaunchSameTargetOwnsItsRunDir(t *testing.T) {
	if testing.Short() {
		t.Skip("spawns a process")
	}
	dir := t.TempDir()
	t.Setenv(fakeChildEnv, dir)
	// Unpriced model: the launch stays unbudgeted instead of dying on config_error.
	for _, k := range []string{
		"PARRIER_PRICE_INPUT_PER_MTOK", "PARRIER_PRICE_CACHED_INPUT_PER_MTOK", "PARRIER_PRICE_OUTPUT_PER_MTOK",
	} {
		t.Setenv(k, "")
	}
	t.Setenv("PARRIER_MODEL", "test/model")

	m := newModel(filepath.Join(dir, "runs"))
	m.providersPath = filepath.Join(t.TempDir(), "providers.json")
	m.profiles, m.selID = nil, ""
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 36})

	res := TargetResult{Target: "https://shop.example/api", Mode: ModeWeb}
	var screens []*runScreen
	for i := 0; i < 2; i++ {
		if cmd := m.launch(res, ""); cmd == nil {
			t.Fatalf("launch %d did not spawn; feedback: %q", i, m.feedback)
		}
		r := m.running
		if r == nil {
			t.Fatalf("launch %d left no running screen", i)
		}
		if got, want := r.runDir, r.sup.RunDir(); got != want {
			t.Fatalf("launch %d screen tails %q, want the supervisor's %q", i, got, want)
		}
		// Stop the child before the test ends: its open handles would block the
		// temp-dir cleanup, and seizing is what an operator's quit does anyway.
		t.Cleanup(func() {
			if err := r.sup.Seize(); err != nil {
				t.Logf("seize %s: %v", r.runName(), err)
			}
			select {
			case <-r.sup.Wait():
			case <-time.After(20 * time.Second):
				t.Logf("child %s did not exit", r.runName())
			}
		})
		eventsPath := filepath.Join(r.runDir, eventsFileName)
		// The child names the run it wrote; the screen must see only that name.
		if !waitForEvents(t, eventsPath, `"run_id":"`+r.runName()+`"`) {
			evs, _ := os.ReadFile(eventsPath)
			t.Fatalf("launch %d events carry another run's name:\n%s", i, evs)
		}
		log, err := os.ReadFile(r.childLog())
		if err != nil {
			t.Fatalf("launch %d read child log: %v", i, err)
		}
		if strings.Contains(string(log), "already exists") {
			t.Fatalf("launch %d collided with an existing run:\n%s", i, log)
		}
		screens = append(screens, r)
	}
	if screens[0].runDir == screens[1].runDir {
		t.Fatalf("both launches used %q", screens[0].runDir)
	}
	if screens[0].runName() == screens[1].runName() {
		t.Fatalf("both launches used run name %q", screens[0].runName())
	}
}

// waitForEvents polls until the event log contains want, so a read never races
// the child's first write.
func waitForEvents(t *testing.T, path, want string) bool {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if raw, err := os.ReadFile(path); err == nil && strings.Contains(string(raw), want) {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

// welcomeDump is every field an empty Enter must leave untouched.
func welcomeDump(m *model) string {
	return fmt.Sprintf("feedback=%q draft=%q target=%q chips=%q ask=%v running=%v runs=%d pal=%d",
		m.feedback, m.ta.Value(), m.target, m.chips, m.ask != nil,
		m.running != nil, len(m.runs), m.palSel)
}

// Enter on a completely empty welcome screen is a no-op: no launch, no ask, no
// feedback line.
func TestWelcomeEmptyEnterIsSilent(t *testing.T) {
	m := newModel(t.TempDir())
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m.spawn = func(RunConfig) (*Supervisor, error) {
		t.Fatal("an empty enter launched a run")
		return nil, nil
	}

	before := welcomeDump(m)
	m.Update(teaKey("enter"))
	if after := welcomeDump(m); before != after {
		t.Fatalf("empty enter changed state:\n before %s\n after  %s", before, after)
	}

	out := stripANSI(m.View().Content)
	for _, noise := range []string{"nothing to send", "no target in", askTargetLine} {
		if strings.Contains(out, noise) {
			t.Fatalf("empty enter printed %q:\n%s", noise, out)
		}
	}
}

// TestClickTargetAdoptsDraftURL: a pasted URL sitting in the box (terminal
// without bracketed paste) is INJECTED as the target by clicking the target
// knob — the old prefill wiped it with SetValue instead.
func TestClickTargetAdoptsDraftURL(t *testing.T) {
	m := newModel(t.TempDir())
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 40})
	m.ta.Focus()

	m.ta.SetValue("https://example.com")
	m.clickStrip("target")
	if m.target != "https://example.com" {
		t.Fatalf("click did not adopt the draft URL: target=%q", m.target)
	}
	if got := m.ta.Value(); got != "" {
		t.Fatalf("draft must be consumed on adoption, got %q", got)
	}

	// Prose draft: prefill must PRESERVE it, not replace it.
	m2 := newModel(t.TempDir())
	m2.Update(tea.WindowSizeMsg{Width: 100, Height: 40})
	m2.ta.Focus()
	m2.ta.SetValue("check the staging login")
	m2.prefill("target")
	if got := m2.ta.Value(); got != "/target check the staging login" {
		t.Fatalf("prefill wiped the draft: %q", got)
	}
}

// The chips the operator attached on welcome must reach the child as
// --attach flags: that argv is the only road into the workspace staging.
func TestRunConfigCarriesAttachments(t *testing.T) {
	t.Setenv("PARRIER_MODEL", "test/model")
	m := newModel(t.TempDir())
	m.setTargetField("https://a.example")
	m.addChip("/tmp/notes.md")
	m.addChip("/tmp/scope.txt")
	cfg, err := m.runConfig(m.resolved(), "review the briefs")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Attachments) != 2 || cfg.Attachments[0] != "/tmp/notes.md" {
		t.Fatalf("attachments = %#v", cfg.Attachments)
	}
	sup := &Supervisor{cfg: RunConfig{Attachments: cfg.Attachments}}
	found := 0
	for i, a := range sup.args() {
		if a == "--attach" && i+1 < len(sup.args()) {
			found++
		}
	}
	if found != 2 {
		t.Fatalf("--attach count = %d in %v", found, sup.args())
	}
}

// /extend pins the whole extension contract: the child argv resumes the SAME
// directory with the fresh instruction (no -t — the engine restores the
// target), and the command refuses to fire before the run finishes or with an
// empty box.
func TestExtendRun(t *testing.T) {
	t.Setenv("PARRIER_MODEL", "test/model")
	sup := NewSupervisor(RunConfig{
		Target:      "https://a.example",
		PriorRun:    "parrier_runs/run-a",
		Instruction: "pivot to the admin panel",
		RunsDir:     "runs",
		ScanMode:    "deep",
		RunName:     "tui-run-a-extended-deadbe",
	})
	args := sup.args()
	joined := strings.Join(args, " ")
	for _, want := range []string{"-t https://a.example", "--prior parrier_runs/run-a", "--scan-mode deep", "--run-name tui-run-a-extended-deadbe"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("args %v missing %q", args, want)
		}
	}
	if env := strings.Join(sup.env(), ";"); !strings.Contains(env, "PARRIER_INSTRUCTION=pivot to the admin panel") {
		t.Fatalf("instruction missing from env: %v", sup.env())
	}

	// The command gate: no extension before finish, none with an empty box.
	m := newModel(t.TempDir())
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 40})
	m.setTargetField("https://a.example")
	var cfgs []RunConfig
	m.spawn = func(c RunConfig) (*Supervisor, error) {
		cfgs = append(cfgs, c)
		return nil, errors.New("test: no spawn")
	}
	m.launch(m.resolved(), "first pass")
	if m.running == nil {
		// spawn failed by design (test seam): mount the screen directly.
		m.running = newRunScreen(RunConfig{RunName: "run-a", RunsDir: m.runsRoot}, nil, m.theme)
	}
	r := m.running
	r.runSlash(slashCmd{name: "extend"})
	if r.extendInstruction != "" {
		t.Fatal("extend before finish must not arm")
	}
	for _, line := range script(t, "run-a", events.NewRunFinished(events.FinishCompleted, "", 0, nil)) {
		r.state.Apply(line)
	}
	r.ta.SetValue("pivot deeper")
	r.runSlash(slashCmd{name: "extend"})
	if r.extendInstruction != "pivot deeper" || !r.quitScreen {
		t.Fatalf("extend did not arm: %q quit=%v", r.extendInstruction, r.quitScreen)
	}
}

// The runs-panel extension: x arms welcome extension mode on the selected
// past run, enter relaunches the SAME directory with --resume and the draft
// as the follow-up instruction, and /clear cancels the armed mode.
func TestRunsPanelExtendRelaunch(t *testing.T) {
	t.Setenv("PARRIER_MODEL", "test/model")
	root := t.TempDir()
	writeRunFixture(t, root, "run-old", `{"run_id":"run-old","status":"completed","targets_info":[{"original":"https://old.example"}],"llm_usage":{"cost":0.1}}`, time.Now())
	writeRunFinishedEvents(t, root, "run-old")
	m := newModel(root)
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 40})
	m.openRunsPanel()
	if m.runsPanel == nil {
		t.Fatal("panel did not open")
	}
	_, _ = m.Update(keyPress('e'))
	if m.extendDir == "" || !strings.Contains(m.feedback, "extending run-old") {
		t.Fatalf("extend not armed: dir=%q feedback=%q", m.extendDir, m.feedback)
	}

	// Cancel via /clear, re-arm, then launch with a draft.
	m.ta.SetValue("/clear")
	m.submit()
	if m.extendDir != "" {
		t.Fatal("/clear did not cancel the armed extension")
	}
	m.openRunsPanel()
	_, _ = m.Update(keyPress('e'))
	if m.extendDir == "" {
		t.Fatal("re-arm failed")
	}
	m.ta.SetValue("test the new upload endpoint")
	var cfgs []RunConfig
	m.spawn = func(c RunConfig) (*Supervisor, error) {
		cfgs = append(cfgs, c)
		return nil, errors.New("test: no spawn")
	}
	m.submit()
	if len(cfgs) != 1 {
		t.Fatalf("spawns = %d", len(cfgs))
	}
	if cfgs[0].PriorRun == "" || !strings.Contains(filepath.ToSlash(cfgs[0].PriorRun), "run-old") {
		t.Fatalf("prior dir = %q, want run-old", cfgs[0].PriorRun)
	}
	if !strings.Contains(cfgs[0].RunName, "-extended-") {
		t.Fatalf("run name = %q, want an -extended- variation", cfgs[0].RunName)
	}
	if cfgs[0].Instruction != "test the new upload endpoint" {
		t.Fatalf("instruction = %q", cfgs[0].Instruction)
	}
	if m.extendDir != "" {
		t.Fatal("extension mode did not clear after launch")
	}
}

// /extend fires AFTER resetWelcome cleared the target knob — the prior run's
// own run.json is the target authority, so the extension never dies on "no
// target resolved".
func TestExtendAfterResetReadsTargetFromPriorRun(t *testing.T) {
	t.Setenv("PARRIER_MODEL", "test/model")
	root := t.TempDir()
	writeRunFixture(t, root, "run-old", `{"run_id":"run-old","status":"completed","targets_info":[{"original":"https://old.example"}],"llm_usage":{"cost":0.1}}`, time.Now())
	m := newModel(root)
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 40})
	m.resetWelcome() // the /extend path arrives exactly like this
	var cfgs []RunConfig
	m.spawn = func(c RunConfig) (*Supervisor, error) {
		cfgs = append(cfgs, c)
		return nil, errors.New("test: no spawn")
	}
	cmd := m.extendRun(m.runs[0].Dir, "go deeper")
	if cmd == nil {
		t.Fatalf("extend refused: feedback=%q", m.feedback)
	}
	if len(cfgs) != 1 || cfgs[0].Target != "https://old.example" {
		t.Fatalf("cfg = %+v feedback=%q", cfgs, m.feedback)
	}
	if cfgs[0].PriorRun == "" || !strings.Contains(cfgs[0].RunName, "-extended-") {
		t.Fatalf("prior=%q name=%q", cfgs[0].PriorRun, cfgs[0].RunName)
	}
}

// /btw targeting: @agent only; a bare name or unknown agent is refused.
func TestParseBtw(t *testing.T) {
	roster := []string{"worker-1", "recon"}
	cases := []struct {
		args       string
		agent, msg string
		wantErr    bool
	}{
		{"@recon pivot to the blog", "recon", "pivot to the blog", false},
		{"@recon", "recon", "", false},
		{"@recon a\n  b", "recon", "a\n  b", false},
		{"recon check the blog", "", "", true},
		{"pivot now", "", "", true},
		{"@ghost do things", "", "", true},
		{"", "", "", true},
	}
	for _, c := range cases {
		agent, msg, err := parseBtw(c.args, roster)
		if c.wantErr {
			if err == nil {
				t.Fatalf("parseBtw(%q): want error", c.args)
			}
			continue
		}
		if err != nil || agent != c.agent || msg != c.msg {
			t.Fatalf("parseBtw(%q) = %q,%q,%v want %q,%q", c.args, agent, msg, err, c.agent, c.msg)
		}
	}
}

// vuln-NNNN mentions inline their context on the way out: worker histories
// are isolated, so a bare reference must carry title/severity/agent with it.
func TestExpandFindingMentions(t *testing.T) {
	cvss := 8.1
	findings := []Finding{
		{ID: "vuln-0003", Title: "XSS refletido na busca", Severity: "high", Agent: "recon", CVSSScore: &cvss},
		{ID: "vuln-0007", Title: "IDOR no perfil", Severity: "medium", Agent: "worker-1"},
	}
	out := expandFindingMentions("retest vuln-0003 and vuln-0007, ignore vuln-9999", findings)
	for _, want := range []string{
		"[vuln-0003] HIGH · XSS refletido na busca · cvss 8.1 · recorded by recon",
		"[vuln-0007] MEDIUM · IDOR no perfil · recorded by worker-1",
		"[finding context]",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Count(out, "vuln-0003") != 2 { // mention + context, no duplicates
		t.Fatalf("mention duplicated: %s", out)
	}
	if expandFindingMentions("no mentions here", findings) != "no mentions here" {
		t.Fatal("text without mentions must pass through")
	}
}

// View declares the terminal's metadata: window title reflects state, and
// focus reporting gates the spinner loop so a blurred console stops redrawing.
func TestViewWindowTitleAndFocus(t *testing.T) {
	m := newModel(t.TempDir())
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 40})
	if got := m.View().WindowTitle; got != "parrier" {
		t.Fatalf("welcome title = %q", got)
	}
	m.setTargetField("https://a.example")
	if got := m.View().WindowTitle; !strings.Contains(got, "a.example") {
		t.Fatalf("target title = %q", got)
	}
	if !m.View().ReportFocus {
		t.Fatal("ReportFocus not requested")
	}
	m.focused = true
	m.Update(tea.BlurMsg{})
	if m.focused {
		t.Fatal("blur did not clear focused")
	}
	m.Update(tea.FocusMsg{})
	if !m.focused {
		t.Fatal("focus did not set focused")
	}
}

// Shell-style prompt history: ↑ on the first line recalls older prompts, ↓
// walks forward back to the live draft; ↑ elsewhere moves the cursor.
func TestPromptHistory(t *testing.T) {
	m := newModel(t.TempDir())
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 40})
	m.recordPrompt("first engagement")
	m.recordPrompt("second engagement")
	m.ta.SetValue("draft in progress")

	// ↑ recalls the newest, then the older one.
	if !m.histPrev() || m.ta.Value() != "second engagement" {
		t.Fatalf("prev 1 = %q", m.ta.Value())
	}
	if !m.histPrev() || m.ta.Value() != "first engagement" {
		t.Fatalf("prev 2 = %q", m.ta.Value())
	}
	if m.histPrev() { // at the oldest: no further
		t.Fatal("history walked past the oldest")
	}
	// ↓ forward, then back to the saved draft.
	if !m.histNext() || m.ta.Value() != "second engagement" {
		t.Fatalf("next 1 = %q", m.ta.Value())
	}
	if !m.histNext() || m.ta.Value() != "draft in progress" {
		t.Fatalf("next 2 = %q, want the live draft restored", m.ta.Value())
	}
	if m.histNext() {
		t.Fatal("history walked past the live draft")
	}
}

// No model means the cap cannot be enforced, but the fix is to connect a
// provider: the welcome strip says that once, not "budget not enforced" too.
func TestWelcomeBudgetWarningNeedsModel(t *testing.T) {
	m := summaryModel(t, 100)
	t.Setenv("PARRIER_MODEL", "")
	m.budget = 10
	lines := summaryLines(m)
	for _, l := range lines {
		if strings.Contains(l, "budget not enforced") {
			t.Fatalf("no model must not also warn about the budget:\n%s", strings.Join(lines, "\n"))
		}
	}
	if !strings.Contains(strings.Join(lines, "\n"), "no model") {
		t.Fatalf("no model not named:\n%s", strings.Join(lines, "\n"))
	}
}
