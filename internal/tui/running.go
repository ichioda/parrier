package tui

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"charm.land/bubbles/v2/textarea"
	"charm.land/bubbles/v2/viewport"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"parrier/internal/events"
)

// Phase 2b: the RUNNING screen. It renders EventState snapshots, owns the keys,
// and drives every animation from a tea.Cmd tick loop that stops the moment the
// animation set is empty (see animating).
//
// Grammar per region: header = status/model/cost/turns/run plus the budget bar;
// body = transcript on the left, agent rail (railWidth cols) on the right when the
// terminal is wide enough; footer = full-width prompt box, chips, key hints.
// A `↓ N new events` pill appears only while the operator has scrolled away
// from the tail.

// pane is which region owns the keys. Two stops, no third: the rail is
// read-at-a-glance and clicked, never focused (the keymap overlay, principle 6).
type pane int

const (
	paneInput pane = iota
	paneTranscript
)

const (
	tickSpin    = 100 * time.Millisecond
	tickReveal  = 16 * time.Millisecond
	pollEvery   = 200 * time.Millisecond
	flashFor    = 600 * time.Millisecond
	budgetTween = 300 * time.Millisecond
	// runFooter is the whole advertised surface of a live run. Everything else
	// (ctrl+p pause, ctrl+a rail, the replay and finished-card keys) lives in the
	// `?` keymap, so the footer never grows past these four.
	finishedFooter      = "e extend · n new run · v artifacts · q quit · ? keys"
	finishedPlaceholder = "run finished · e extends it with a next step"
	runPlaceholder      = "steer the run · enter sends an instruction…"
	runFooter           = "⏎ send  ·  esc interrupt  ·  ^s stop  ·  ? keys"
	agentFooter         = "⏎ send  ·  esc lead  ·  x pause  ·  ? keys"
)

// tickMsg is the one animation clock. Every frame is re-scheduled only while
// something is animating.
type tickMsg struct{ at time.Time }

// exitMsg is delivered once when the engine child exits. It carries the
// supervisor so a multi-run TUI can route the exit to the screen that owns
// the child, not whichever screen happens to be active.
type exitMsg struct {
	sup *Supervisor
	res ExitResult
}

func tickCmd(d time.Duration) tea.Cmd {
	return tea.Tick(d, func(t time.Time) tea.Msg { return tickMsg{at: t} })
}

// waitExit blocks in tea's command goroutine until the child publishes its
// single exit result.
func waitExit(sup *Supervisor) tea.Cmd {
	if sup == nil {
		return nil
	}
	ch := sup.Wait()
	return func() tea.Msg {
		res, ok := <-ch
		if !ok {
			return nil
		}
		return exitMsg{sup: sup, res: res}
	}
}

type runScreen struct {
	th  theme
	cfg RunConfig
	sup *Supervisor

	w, h   int
	runDir string

	state *EventState
	ta    textarea.Model
	vp    viewport.Model
	chips []string
	// extendInstruction is set by /extend on a finished run: the model reads
	// it on screen close and relaunches the same run dir with --resume.
	extendInstruction string

	focus       pane
	railSel     int
	railOverlay bool
	// hoverID is the hit id the pointer moved over (see hits.go); renderers
	// style the matching clickable, inputs excluded.
	hoverID   string
	expanded  map[string]bool
	focusLine int
	lineKeys  []string
	// detailTab/detailFocus own the rail menu (vulns, to-do, notes).
	detailTab   detailTab
	detailFocus bool
	detailIndex int
	detail      detailModal
	// agentFilter is the per-agent chat in view: "" = the lead's chat, a name
	// = that agent's conversation (messages/echoes/thinking only, no tools).
	agentFilter string
	// acItems/acSel are the input autocomplete: slash commands and the /btw
	// @agent roster, computed from the live draft each render. acSel is the
	// highlighted row; the list is empty whenever nothing matches.
	acItems     []acItem
	acSel       int
	acDismissed string // the draft esc hid suggestions for
	// collapsedAgents names the rail-tree parents whose subtrees are folded
	// (render-layer hiding only — see renderOpts.RailCollapsed).
	collapsedAgents map[string]bool
	// lineMeta is the lane metadata of the last render, parallel to the
	// viewport's content lines: the gutter maps a viewport row index through it.
	lineMeta []Line
	// tcache memoizes the transcript lines between frames (see renderTranscriptCached).
	tcache transcriptCache
	bmemo  blockMemo // per-block rendered lines (render.go); only the live block re-renders
	// rowLine maps each VISIBLE viewport row (frame order, top first) to its
	// content-line index, recorded by the gutter callback during the frame's
	// ONE vp.View() call (inView guards it: the viewport also runs the gutter
	// during setup, and those phantom rows poisoned the click map — clicks
	// resolved lines above the pointer).
	rowLine []int
	inView  bool
	// sel is the tmux-style transcript selection (see selection.go): content
	// line indices, so the highlight survives scrolling.
	sel transcriptSel

	// km is the `?` keymap overlay. While it is open it owns the keys and the
	// frame (see keymap.go).
	km keymapState

	follow bool
	// focused tracks ReportFocus: a blurred run screen stops its animation
	// tick (the engine keeps running; only redraws pause).
	focused   bool
	unread    int
	lastCount int

	frame        int
	revealKey    string
	revealChars  int
	revealTotal  int
	lastItemKey  string
	flashKey     string
	flashUntil   time.Time
	budgetFrom   float64
	budgetTo     float64
	budgetAt     time.Time
	lastPoll     time.Time
	tailPrev     os.FileInfo
	tailOff      int64
	confirmSeize bool
	// armed is the shortcut waiting for enter (y/n/digit on a decision, x on a
	// rail row). A shortcut never fires on its own keypress: typing "no, try X"
	// into an empty box must stay text.
	armed *armedAction
	// stopRequested is set once a seize verb went out, so the header shows
	// "seizing" during the gap before the engine's stopped status lands.
	stopRequested bool
	// interruptRequested is the same gap for esc: "interrupted" shows until the
	// engine's paused status lands (or the run ends).
	interruptRequested bool
	exited             *ExitResult
	notices            []sysMsg
	echoes             []Echo
	echoBase           map[string]int // Delivered count per target before this screen's first echo to it
	// launchEcho is the launch echo (seedArmed), kept apart from echoes, which holds
	// only what the operator typed mid-run.
	launchEcho *Echo
	quitScreen bool
	// openRuns asks the model to open the runs panel once the view detaches
	// (ctrl+r: switch to another run without stopping this one).
	openRuns bool
	// detachView leaves the screen for the welcome view while the run keeps
	// running: the model clears the view but keeps tracking (live runs).
	detachView bool
	bodyH      int

	// sysFeed is the machinery log of the last render (see drawer.go) and
	// tickerAt is when its newest row landed: the ticker spells that row out for
	// tickerFade and then keeps only its glyph.
	sysFeed  []sysMsg
	tickerAt time.Time
	tickerID string
	// feedMemo is the machinery feed, rebuilt only when the engine state or the
	// notices change (see feed). noticesGen bumps on every notice.
	feedMemo   sysFeedMemo
	noticesGen uint64
	// ctxMemo memoizes the rail's context tabs (see detail.go).
	ctxMemo detailMemo
	// viewReuse marks a message that changed nothing a frame shows (a hover that
	// stays on the same hit). View then returns lastView instead of redrawing.
	viewReuse bool
	lastView  tea.View
	lastValid bool
	// frameSnap is the snapshot the last render took (View reads its title).
	frameSnap Snapshot
	drawer    drawerState
	// compact is the ctrl+t density. Session-scoped: it is never persisted.
	// ponytail: per-screen; hoist it onto the top-level model if the operator
	// expects the choice to survive a new run screen.
	compact bool

	// hits is the clickable cells of the last render (see hits.go). opener is
	// the artifacts-directory launcher; tests swap it so `v` never opens a
	// window on the test host.
	hits   hitTable
	opener func(dir string) error

	// replay: a read-only view of a run directory this process did not spawn
	// (see replay.go). liveTail keeps polling when run.json still says the run
	// is alive. replayErr is the honest inline failure (missing log, no read).
	replay    bool
	liveTail  bool
	replayErr string

	// copiedMsg / copiedUntil hold the transient 2s confirmation shown in the
	// status row after a drag selection or ctrl+y yank.
	copiedMsg   string
	copiedUntil time.Time

	// mouseOff disables Bubble Tea mouse tracking (/mouse or m in transcript)
	// so native terminal Shift/Option drag selection works unobstructed.
	mouseOff bool
}

// newRunScreen builds the running screen for one spawn. Nothing is spawned
// here: the supervisor already started the child.
func newRunScreen(cfg RunConfig, sup *Supervisor, th theme) *runScreen {
	ta := newPromptBox(runPlaceholder, th.ta)
	ta.Prompt = "" // rendered by the borderless composer prefix ("lead › ") instead

	vp := viewport.New(viewport.WithWidth(40), viewport.WithHeight(10))
	// No soft wrap: the transcript is pre-wrapped to width (clampLines is the
	// safety net), and soft wrapping made the viewport re-measure every line of
	// the run on every frame.
	vp.SoftWrap = false

	r := &runScreen{
		th:        th,
		cfg:       cfg,
		sup:       sup,
		w:         100,
		h:         30,
		state:     NewEventState(),
		ta:        ta,
		vp:        vp,
		expanded:  map[string]bool{},
		railSel:   -1, // no agent selected: the rail is quiet until clicked
		detailTab: detailTodos,
		follow:    true,
		focused:   true,
		opener:    openArtifactsDir,
		runDir:    filepath.Join(cfg.RunsDir, sanitizeRunName(cfg.RunName)),
	}
	if sup != nil {
		r.runDir = sup.RunDir()
	}
	// The rail is drawn by the viewport itself (spec: native gutter), so it
	// is never part of the transcript strings.
	r.vp.LeftGutterFunc = r.gutter
	r.ta.Focus()
	if sup != nil {
		r.seedArmed()
	}
	return r
}

// gutter is the viewport hook: row index -> the two-cell rail cell for that
// row's lane and turn. It doubles as the row→content-line oracle: under soft
// wrap a visible row is NOT content line YOffset+i, and no public viewport
// API maps rows back — but the gutter callback receives the true content
// index (ctx.Index) for every visible row, so the render records the map the
// click table needs (audit finding #2: hit ids drifted one wrapped line).
func (r *runScreen) gutter(ctx viewport.GutterContext) string {
	if r.inView {
		r.rowLine = append(r.rowLine, ctx.Index)
	}
	return railCell(r.th, r.lineMeta, ctx.Index, ctx.Soft)
}

// runName is the name the rail footer and detach hint print.
func (r *runScreen) runName() string {
	if r.sup != nil {
		return r.sup.RunName()
	}
	return sanitizeRunName(r.cfg.RunName)
}

func (r *runScreen) childLog() string { return filepath.Join(r.runDir, childLogName) }

func (r *runScreen) setSize(w, h int) {
	r.w, r.h = max(w, 20), max(h, 8)
	r.layout()
}

func (r *runScreen) Init() tea.Cmd {
	if r.replay {
		// Settled replay schedules nothing: no cursor, no reveal, no exit wait.
		// A live tail needs the tick, which is also what drives poll().
		if r.liveTail {
			return tickCmd(tickSpin)
		}
		return nil
	}
	return tea.Batch(r.ta.Focus(), textarea.Blink, tickCmd(tickSpin), waitExit(r.sup))
}

func (r *runScreen) Update(msg tea.Msg) tea.Cmd {
	r.viewReuse = false
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		r.setSize(msg.Width, msg.Height)
		return nil
	case tea.BackgroundColorMsg:
		r.th = newTheme(msg.IsDark())
		r.tcache.ok = false // cached lines carry the old theme's styling
		r.ta.SetStyles(r.th.ta)
		return nil
	case tickMsg:
		return r.onTick(msg)
	case exitMsg:
		if msg.sup != nil && msg.sup != r.sup {
			return nil // another screen's child: the model routes it there
		}
		r.exited = &msg.res
		r.poll(true)
		return nil
	case tea.PasteMsg:
		if r.replay || r.km.open {
			return nil // no prompt is drawn in a replay, and the keymap hides the box
		}
		logKeyEvent("running", msg, true)
		if a := r.armed; a != nil {
			r.armed = nil
			r.ta.SetValue(a.key)
			r.ta.CursorEnd()
		}
		paths, rest := extractPaths(msg.Content)
		for _, p := range paths {
			r.addChip(p)
		}
		if rest != "" {
			r.ta.InsertString(rest)
			r.ta = promptAnchor(r.ta)
			r.layout() // the box may have wrapped to a new height
		}
		if len(paths) > 0 {
			r.notice(fmt.Sprintf("attached %s · file inbox copy lands in phase 3", plural(len(paths), "path", "paths")))
		}
		return nil
	case tea.KeyPressMsg:
		return r.onKey(msg)
	case tea.MouseClickMsg:
		if msg.Button == tea.MouseLeft {
			r.selBegin(msg.X, msg.Y) // anchor a selection; the release decides copy vs highlight-clear
		}
		return r.onClick(msg)
	case tea.MouseMotionMsg:
		if r.selExtend(msg.X, msg.Y) {
			return nil // button held since a transcript press: extend, not hover
		}
		// Hover names the agent row, not its disclosure cell. Clicks still
		// use the disc rect to fold/unfold the subtree.
		id, _ := r.hits.pick(msg.X, msg.Y)
		if strings.HasPrefix(id, hitRailDisc) {
			id = hitRailRow + strings.TrimPrefix(id, hitRailDisc)
		}
		if id == r.hoverID {
			// Same hit as before: nothing a frame shows changed. Bubble Tea
			// renders after every message, so this is what keeps a pointer
			// crossing one row from redrawing the whole screen.
			r.viewReuse = true
			return nil
		}
		r.hoverID = id
		return nil
	case tea.MouseReleaseMsg:
		// End of the drag: click replay or clipboard copy (see selection.go).
		return r.selFinish(msg)
	case selCopiedMsg:
		r.onSelCopied(msg)
		return nil
	case tea.MouseWheelMsg:
		return r.onWheel(msg)
	}
	return r.updatePrompt(msg)
}

// updatePrompt feeds the textarea and re-lays out when its wrapped height
// changed, so the body and the rows below the box move instead of overlapping.
func (r *runScreen) updatePrompt(msg tea.Msg) tea.Cmd {
	before := r.ta.Height()
	var cmd tea.Cmd
	r.ta, cmd = promptUpdate(r.ta, msg)
	if r.ta.Height() != before {
		r.layout()
	}
	return cmd
}

// onTick advances one animation frame and re-arms the tick only while
// something is still animating.
func (r *runScreen) onTick(msg tickMsg) tea.Cmd {
	r.frame++
	r.poll(false)
	snap := r.snapshot()
	r.track(snap, msg.at)
	r.advanceReveal()
	if r.copiedMsg != "" && !msg.at.Before(r.copiedUntil) {
		r.copiedMsg = ""
		r.copiedUntil = time.Time{}
	}
	if !r.focused || !r.animating(snap, msg.at) {
		return nil
	}
	return tickCmd(r.tickInterval())
}

func (r *runScreen) tickInterval() time.Duration {
	if r.revealKey != "" {
		return tickReveal
	}
	return tickSpin
}

// animating is the whole animation contract: a frame is scheduled only when a
// spinner, reveal, flash, budget tween, or the live/paused status pulse is on
// screen. A finished, quiet run schedules nothing.
func (r *runScreen) animating(snap Snapshot, now time.Time) bool {
	if r.revealKey != "" || r.flashKey != "" {
		return true
	}
	if r.copiedMsg != "" && now.Before(r.copiedUntil) {
		return true
	}
	if r.budgetTo != r.budgetShownNow(now) {
		return true
	}
	if r.exited != nil || snap.Finished {
		return false
	}
	return true // live or paused: status pulse, spinners, elapsed clock
}

func (r *runScreen) snapshot() Snapshot {
	if r.state == nil {
		return Snapshot{}
	}
	return r.state.Snapshot()
}

// poll reads new events from memory: the tailer is a synchronous incremental
// file read, so the UI owns no goroutine and no channel.
func (r *runScreen) poll(force bool) {
	if r.state == nil || r.runDir == "" {
		return
	}
	now := time.Now()
	if !force && now.Sub(r.lastPoll) < pollEvery {
		return
	}
	prev, off := tailPass(filepath.Join(r.runDir, eventsFileName), r.tailPrev, r.tailOff, r.state.Apply)
	r.tailPrev = prev
	r.tailOff = off
	r.lastPoll = now
}

// track advances the animation state from the newest snapshot: message reveal,
// finding flash, budget tween, the delivery dots, and the detached-from-tail
// counter.
func (r *runScreen) track(snap Snapshot, now time.Time) {
	r.dropStaleArmed(snap)
	// Delivery dots follow instruction_delivered: per target, the oldest N
	// echoes are delivered, N = the engine's cumulative count for that agent.
	used := map[string]int{}
	for i := range r.echoes {
		if id := r.echoes[i].Decision; id != "" {
			// Delivered only on the engine's own decision_resolved, never the
			// console's optimistic clear.
			r.echoes[i].Delivered = r.state != nil && r.state.EngineResolved(id)
			continue
		}
		k := r.echoes[i].Agent
		if k == "" {
			k = "lead"
		}
		used[k]++
		if used[k] <= snap.Delivered[k]-r.echoBase[k] {
			r.echoes[i].Delivered = true
		}
	}

	if r.replay {
		// A replayed run already typed itself out: no reveal, no flash, and the
		// cost meter sits at its final value instead of tweening.
		r.budgetFrom, r.budgetTo, r.budgetAt = snap.Cost, snap.Cost, now
		return
	}
	if n := len(snap.Timeline); n > 0 && snap.Timeline[n-1].Key != r.lastItemKey {
		// Walk back to the first entry this screen has not seen. Keyed rather
		// than counted because the timeline is bounded and drops from the front.
		start := 0
		for i := n - 1; i >= 0; i-- {
			if snap.Timeline[i].Key == r.lastItemKey {
				start = i + 1
				break
			}
		}
		for _, it := range snap.Timeline[start:] {
			switch it.Kind {
			case ItemMessage:
				if isSystemAgent(it.Agent) {
					continue
				}
				// The reveal belongs to the conversation ON SCREEN: an item
				// from another chat never takes the animation, and a reveal
				// stuck on a message that left the view renders it truncated
				// forever (content that "vanishes" until the next event).
				if !itemInView(it, r.agentFilter) {
					continue
				}
				if it.Streamed {
					// Its answer streamed as a partial and is already shown whole.
					continue
				}
				r.revealKey = it.Key
				r.revealChars = 0
				r.revealTotal = len([]rune(it.Text))
			case ItemFinding:
				r.flashKey = it.Key
				r.flashUntil = now.Add(flashFor)
			}
		}
		r.lastItemKey = snap.Timeline[n-1].Key
	}

	if r.flashKey != "" && !now.Before(r.flashUntil) {
		r.flashKey = ""
	}
	if snap.Cost != r.budgetTo {
		r.budgetFrom = r.budgetShownNow(now)
		r.budgetTo = snap.Cost
		r.budgetAt = now
	}
}

// itemInView reports whether a timeline item renders in the chat on screen:
// the lead's chat (no filter) shows the lead's items, an agent chat shows that
// agent's. Findings and notices are chrome and never take the reveal.
func itemInView(it TimelineItem, filter string) bool {
	if filter == "" {
		return it.Agent == "" || it.Agent == "lead"
	}
	return it.Agent == filter
}

// finishReveal drops the typing animation instantly: the view changed and the
// animating message belongs to the previous conversation — leaving it half
// typed renders it truncated until some later event moves the reveal.
func (r *runScreen) finishReveal() {
	r.revealKey, r.revealChars, r.revealTotal = "", 0, 0
}

// advanceReveal is one typewriter frame: three characters of the newest
// message. Render never advances it, so a relayout cannot skip the animation.
func (r *runScreen) advanceReveal() {
	if r.revealKey == "" {
		return
	}
	r.revealChars += revealStep
	if r.revealChars >= r.revealTotal {
		r.revealKey, r.revealChars = "", 0
	}
}

func (r *runScreen) budgetShownNow(now time.Time) float64 {
	if r.budgetAt.IsZero() || r.budgetFrom == r.budgetTo {
		return r.budgetTo
	}
	p := float64(now.Sub(r.budgetAt)) / float64(budgetTween)
	if p >= 1 {
		return r.budgetTo
	}
	if p < 0 {
		p = 0
	}
	return r.budgetFrom + (r.budgetTo-r.budgetFrom)*p
}

// skipReveal ends a typing animation early. Any key or newer event does it.
func (r *runScreen) skipReveal() { r.revealKey, r.revealChars = "", 0 }

// armedAction is a one-key shortcut that enter confirms. key is the character
// that armed it, replayed into the box if the operator keeps typing.
type armedAction struct {
	kind   string // "approve" | "deny" | "option" | "pause"
	target string // decision id, or agent name for "pause"
	option string // chosen option text for "option"
	key    string
	label  string
}

// fireArmed runs the armed action. A decision that was answered or replaced
// while armed is refused rather than answered with a stale target.
func (r *runScreen) fireArmed() {
	a := r.armed
	r.armed = nil
	if a.kind == "pause" {
		if r.sup == nil {
			r.notice("no supervisor · pause not sent")
		} else if err := r.sup.PauseAgent(a.target); err != nil {
			r.notice(err.Error())
		} else {
			r.notice("pause sent · " + a.target + " pauses at its next gate")
		}
		return
	}
	if ds := r.pendingDecisions(); len(ds) == 0 || ds[0].ID != a.target {
		r.notice("that decision is no longer pending")
		return
	}
	decision := a.kind
	if a.kind == "option" {
		decision = a.option
	}
	r.sendDecision(a.target, decision, "once")
}

// dropStaleArmed disarms an action whose decision was answered elsewhere or
// whose agent is no longer live, so enter never fires on a vanished target.
func (r *runScreen) dropStaleArmed(snap Snapshot) {
	a := r.armed
	if a == nil {
		return
	}
	if a.kind == "pause" {
		if name, live := r.selectedLiveAgent(); !live || name != a.target {
			r.armed = nil
		}
		return
	}
	if ds := r.pendingDecisions(); len(ds) == 0 || ds[0].ID != a.target {
		r.armed = nil
	}
}

// isRunCommand reports whether name is a run-screen slash command (or alias);
// anything else typed after a "/" is ordinary instruction text.
func isRunCommand(name string) bool {
	if name == "artifacts" {
		return true
	}
	for _, c := range runCommands {
		if c.name == name {
			return true
		}
	}
	return false
}

// acItem is one autocomplete suggestion: what is inserted and why.
type acItem struct {
	insert string
	desc   string
}

// runCommands is the run-screen slash set the autocomplete offers.
var runCommands = []struct{ name, desc string }{
	{"pause", "pause the run"},
	{"resume", "resume a paused run"},
	{"seize", "stop the run cleanly"},
	{"findings", "count recorded findings"},
	{"report", "show the artifacts path"},
	{"new", "start another run · this one keeps running"},
	{"extend", "continue a finished run · /extend <next step>"},
	{"btw", "message one agent · /btw @agent text"},
	{"steer", "steer one agent · /steer [!] <agent> <text>"},
	{"stop-agent", "cancel one agent's in-flight call · /stop-agent <agent>"},
	{"extend-worker", "raise one worker's turn/budget cap · /extend-worker <agent> <turns> [budget]"},
	{"mouse", "toggle mouse capture · allows native terminal selection"},
	{"help", "keys and commands"},
}

// acCandidates is the pure autocomplete engine: the draft selects which list
// applies (slash command set, or the live @roster inside /btw), filtered by
// the typed prefix. Inserting a command leaves the trailing space so the
// next keystroke is the argument, not another completion round.
func acCandidates(draft string, roster []string) []acItem {
	if !strings.HasPrefix(draft, "/") {
		return nil
	}
	if !strings.Contains(draft, " ") {
		prefix := strings.ToLower(strings.TrimPrefix(draft, "/"))
		var out []acItem
		for _, c := range runCommands {
			if strings.HasPrefix(c.name, prefix) {
				out = append(out, acItem{insert: "/" + c.name + " ", desc: c.desc})
			}
		}
		return out
	}
	rest, ok := strings.CutPrefix(draft, "/btw ")
	if !ok || strings.Contains(rest, " ") {
		return nil // the agent is chosen: the message is being typed
	}
	prefix := strings.ToLower(strings.TrimPrefix(rest, "@"))
	seen := map[string]bool{}
	var out []acItem
	for _, n := range append([]string{"lead"}, roster...) {
		if seen[n] || isSystemAgent(n) || !strings.HasPrefix(strings.ToLower(n), prefix) {
			continue
		}
		seen[n] = true
		out = append(out, acItem{insert: "/btw @" + n + " ", desc: "steer " + n})
	}
	return out
}

// acRefresh recomputes the list for the current draft and clamps the cursor.
// A draft the operator dismissed with esc stays quiet until it changes.
func (r *runScreen) acRefresh() {
	draft := r.ta.Value()
	if r.acDismissed != "" && draft == r.acDismissed {
		r.acItems = nil
		return
	}
	r.acDismissed = ""
	snap := r.snapshot()
	roster := make([]string, 0, len(snap.Agents))
	for _, a := range snap.Agents {
		roster = append(roster, a.Name)
	}
	r.acItems = acCandidates(draft, roster)
	if r.acSel >= len(r.acItems) {
		r.acSel = 0
	}
}

// acAccept inserts the highlighted suggestion and closes the list.
func (r *runScreen) acAccept() {
	if r.acSel < len(r.acItems) {
		r.ta.SetValue(r.acItems[r.acSel].insert)
		r.ta.CursorEnd()
	}
	r.acItems = nil
	r.acSel = 0
}

// acRow is the one-line suggestion strip: the candidates side by side, the
// selected one accented, its description trailing while it fits. It takes
// the activity row's slot — never extra rows, so the chat never moves.
func (r *runScreen) acRow() string {
	var b strings.Builder
	for i, it := range r.acItems {
		label := strings.TrimSpace(it.insert)
		if strings.HasPrefix(label, "/btw @") {
			label = strings.TrimPrefix(label, "/btw ")
		}
		if i > 0 {
			b.WriteString("  ")
		}
		if i == r.acSel {
			b.WriteString(r.th.selected.Render(label))
		} else {
			b.WriteString(r.th.dim.Render(label))
		}
	}
	line := b.String()
	if r.acSel < len(r.acItems) {
		line += r.th.dim.Render("   " + r.acItems[r.acSel].desc + " · tab insert · esc hide")
	}
	return truncate(line, r.w)
}

func (r *runScreen) onKey(msg tea.KeyPressMsg) (cmd tea.Cmd) {
	// The autocomplete owns its keys while suggestions show: tab inserts,
	// ↑↓ / shift+tab choose, esc hides. Enter inserts too — unless the draft
	// already IS the selected command, then it runs (one enter, not two).
	r.acRefresh()
	if len(r.acItems) > 0 {
		switch msg.Keystroke() {
		case "tab":
			r.acAccept()
			return nil
		case "down":
			r.acSel = (r.acSel + 1) % len(r.acItems)
			return nil
		case "up", "shift+tab":
			r.acSel = (r.acSel + len(r.acItems) - 1) % len(r.acItems)
			return nil
		case "enter":
			if strings.TrimSpace(r.ta.Value()) != strings.TrimSpace(r.acItems[r.acSel].insert) {
				r.acAccept()
				return nil
			}
			r.acItems = nil // exact command: fall through and submit it
		case "esc":
			r.acDismissed = r.ta.Value()
			r.acItems, r.acSel = nil, 0
			return nil
		}
	}
	handled := true
	defer func() { logKeyEvent("running", msg, handled); r.syncPlaceholder() }()
	key := msg.Keystroke()
	r.skipReveal()

	// The context modal is modal like the keymap: it owns keys until esc.
	if r.detail.open {
		if key == "ctrl+c" {
			return tea.Quit
		}
		return r.handleDetailKey(msg)
	}
	// The keymap overlay is modal: it owns every key while it is up, including
	// the scroll keys (they page the overlay, not the transcript behind it).
	if r.km.open {
		if key == "ctrl+c" {
			return tea.Quit
		}
		r.km.handleKey(msg)
		return nil
	}
	// The system drawer is modal in the same way: esc closes it, not the run.
	if r.drawer.open {
		if key == "ctrl+c" {
			return tea.Quit
		}
		r.drawer.handleKey(msg)
		return nil
	}
	// `?` opens the keymap and `!` the system drawer. On a screen with a box
	// they only do so while the draft is empty: with text typed they are just
	// characters in the instruction.
	// An armed shortcut: enter fires it. Any other key drops it, and a key
	// that types turns it into text (the armed key first, then the new one).
	// This runs before every empty-box shortcut so ? ! [ ] cannot skip it.
	if a := r.armed; a != nil {
		if key == "enter" {
			r.fireArmed()
			return nil
		}
		r.armed = nil
		if key == "esc" {
			return nil
		}
		if msg.Text != "" {
			r.ta.SetValue(a.key)
			r.ta.CursorEnd()
			return r.updatePrompt(msg)
		}
	}
	draftEmpty := r.replay || strings.TrimSpace(r.ta.Value()) == ""
	// With the prompt focused these are text: "[x] check" and "ok go" must keep
	// their first character. They navigate once tab moved focus off the prompt
	// (or the context panel has the keys).
	navKeys := r.focus != paneInput || r.detailFocus
	if draftEmpty && navKeys && (key == "[" || key == "]") {
		delta := -1
		if key == "]" {
			delta = 1
		}
		r.cycleDetailTab(delta)
		return nil
	}
	// A typed draft takes the keys back from the context panel: enter must send
	// what was written, not open the to-do that happens to be selected.
	if r.detailFocus && !draftEmpty {
		r.detailFocus = false
	}
	if key == "up" || key == "down" {
		if r.detailFocus {
			delta := 1
			if key == "up" {
				delta = -1
			}
			r.moveDetailSelection(delta)
			return nil
		}
	}
	if key == "enter" && r.detailFocus {
		r.openDetail()
		return nil
	}
	if key == "esc" && r.detailFocus {
		r.detailFocus = false
		return nil
	}
	if key == "?" && draftEmpty {
		r.km.show()
		return nil
	}
	if key == "!" && draftEmpty {
		r.drawer.toggle()
		return nil
	}

	// Scrolling runs before every other gate. The prompt box has no use for
	// these keys, so no focus mode, no stop confirmation, and no read-only
	// replay may swallow them: they are the only way back to a past message.
	if r.scrollKey(key) {
		return nil
	}

	if r.replay {
		handled = true
		if cmd, done := r.onReplayKey(key); done {
			return cmd
		}
		// Navigation keys fall through to the shared switch below; nothing else
		// here can reach a prompt or a control verb.
	}

	if r.confirmSeize {
		switch key {
		case "y", "Y":
			r.confirmSeize = false
			r.requestSeize()
			return nil
		case "n", "N", "esc":
			r.confirmSeize = false
			r.notice("stop cancelled")
		}
		return nil
	}

	// Decision gate: a pending approval/request_decision interrupt takes y/n
	// or 1..9 ahead of every other key — but ONLY while the draft is empty,
	// so typing an instruction (or /btw to a worker) is never hijacked. When
	// more than one decision is open, the FIRST one (arrival order) owns the
	// keys; the others wait their turn as the banner's "+N more" says. Esc is
	// a deliberate no-op here: escaping the box must never read as a silent
	// deny (REQUIRED #4) — it falls through to nothing instead of interrupt.
	if draftEmpty {
		if decisions := r.pendingDecisions(); len(decisions) > 0 {
			first := decisions[0]
			switch {
			case key == "esc":
				return nil
			case len(first.Options) == 0 && (key == "y" || key == "Y"):
				r.armed = &armedAction{kind: "approve", target: first.ID, key: key, label: "approve"}
				return nil
			case len(first.Options) == 0 && (key == "n" || key == "N"):
				r.armed = &armedAction{kind: "deny", target: first.ID, key: key, label: "deny"}
				return nil
			default:
				if n, ok := decisionDigit(key); ok && n >= 1 && n <= len(first.Options) {
					r.armed = &armedAction{kind: "option", target: first.ID, option: first.Options[n-1], key: key, label: "option " + key}
					return nil
				}
			}
		}
	}

	// `x` arms a pause of the selected agent; enter confirms. A draft
	// with text keeps the key for typing; a dead or missing selection is inert.
	if key == "x" && draftEmpty {
		if name, live := r.selectedLiveAgent(); live {
			r.armed = &armedAction{kind: "pause", target: name, key: key, label: "pause " + name}
			return nil
		}
	}

	switch key {
	case "ctrl+c":
		return tea.Quit
	case "ctrl+y":
		return r.yankSelectionOrLatest()
	case "ctrl+t":
		// Density toggle, spec section 6: session-only, never persisted.
		r.compact = !r.compact
		return nil
	case "ctrl+r":
		// Switch runs: back to the welcome with the runs panel open; this run
		// keeps going and stays listed there.
		r.detachView, r.openRuns = true, true
		return nil
	case "ctrl+w":
		// Welcome view: the run keeps going (detached process group) and stays
		// listed in the runs panel — ctrl+r or its line brings the view back.
		if !r.snapshot().Finished {
			r.detachView = true
			return nil
		}
		r.quitScreen = true
		return nil
	case "ctrl+p":
		r.togglePause()
		return nil
	case "ctrl+s":
		if r.snapshot().Finished {
			return nil
		}
		r.confirmSeize = true
		return nil
	case "n", "q", "v", "e":
		// FINISHED card: single keys for the exits. Inert while the run is live
		// or a draft is being typed, where they are ordinary prompt text — an
		// /extend instruction full of q's must not quit the console.
		if draftEmpty && r.snapshot().Finished {
			switch key {
			case "e":
				// Extend: the box takes the follow-up; enter launches it.
				r.ta.SetValue("/extend ")
				r.ta.CursorEnd()
				r.focus = paneInput
				return r.ta.Focus()
			case "n":
				r.quitScreen = true // the model resets the welcome screen
			case "q":
				return tea.Quit
			case "v":
				r.openArtifacts()
			}
			return nil
		}
	}

	switch key {
	case "m":
		if r.focus == paneTranscript && !r.detailFocus {
			r.toggleMouse()
			return nil
		}
	case "o":
		if draftEmpty && navKeys {
			r.openDetail()
			return nil
		}
	case "ctrl+a":
		r.railOverlay = !r.railOverlay
		return nil
	case "tab":
		// Two stops, one key: input ↔ transcript. The rail has no stop.
		r.detailFocus = false
		if r.focus == paneInput {
			r.focus = paneTranscript
		} else {
			r.focus = paneInput
		}
		r.applyFocus()
		return nil
	case "esc":
		// Esc in a worker's chat only returns to the lead chat; it sends no
		// verb (x pauses the agent, a second esc in the lead interrupts).
		if r.agentFilter != "" {
			r.agentFilter = ""
			r.finishReveal()
			r.lastPoll = time.Time{}
			r.poll(true)
			r.jumpToTail()
			r.notice("lead chat")
			return nil
		}
		if r.snapshot().Finished || r.exited != nil {
			return nil
		}
		r.requestInterrupt()
		return nil
	case "up", "down":
		// The box is multi-line: ↑↓ move its cursor. Transcript scrolling by
		// arrow only happens while the transcript owns the keys.
		if r.focus == paneTranscript {
			if key == "up" {
				r.focusLine = max(r.focusLine-1, 0)
				r.vp.ScrollUp(1)
			} else {
				r.focusLine++
				r.vp.ScrollDown(1)
			}
			return nil
		}
	case "space":
		// The rail tree: space on the selected row folds/unfolds its subtree.
		// The prompt keeps every printable key, so only the transcript pane
		// (where space never typed anything) drives the toggle.
		if r.focus != paneInput {
			r.toggleRailCollapse()
		}
	case "enter":
		if r.detailFocus {
			r.openDetail()
			return nil
		}
		if r.focus == paneTranscript {
			r.toggleExpand()
			return nil
		}
		// Enter on a selected rail row toggles its subtree — but only while
		// the draft is empty and the tail is followed: enter never loses a
		// submission or the jump-to-tail escape hatch.
		if r.railSel >= 0 && r.follow && strings.TrimSpace(r.ta.Value()) == "" && r.toggleRailCollapse() {
			return nil
		}
		if !r.follow && strings.TrimSpace(r.ta.Value()) == "" {
			r.jumpToTail()
			return nil
		}
		return r.submit()
	}

	handled = false
	return r.updatePrompt(msg)
}

// scrollKey is the transcript's whole scroll grammar: pgup/pgdown page it, home
// jumps to the first line, end re-arms the follow tail. Handled here, once, so
// the live screen and the replay cannot drift apart.
func (r *runScreen) scrollKey(key string) bool {
	switch scrollKeyName(key) {
	case "pgup":
		r.vp.PageUp()
	case "pgdown":
		r.vp.PageDown()
	case "home":
		r.vp.GotoTop()
		r.follow = false
		return true
	case "end":
		r.jumpToTail()
		return true
	default:
		return false
	}
	r.follow = r.vp.AtBottom()
	if r.follow {
		r.unread = 0
	}
	return true
}

// scrollKeyName drops a modifier prefix (shift+pgup, ctrl+home) so a terminal
// that reports one still scrolls instead of falling through to the prompt box,
// which swallows pgup/pgdown into its own one-row viewport.
func scrollKeyName(key string) string {
	if i := strings.LastIndexByte(key, '+'); i >= 0 {
		key = key[i+1:]
	}
	switch key {
	case "pageup":
		return "pgup"
	case "pagedown", "pgdn":
		return "pgdown"
	}
	return key
}

func (r *runScreen) applyFocus() {
	// Focus moved anywhere outside the rail menu, so drop its selection: a
	// stale detailFocus keeps eating enter (opens the selected to-do) and
	// up/down (moves the selection) while the user is typing in the box.
	r.detailFocus = false
	if r.focus == paneInput {
		r.ta.Focus()
		return
	}
	r.ta.Blur()
}

func (r *runScreen) jumpToTail() {
	r.follow = true
	r.unread = 0
	r.vp.GotoBottom()
}

// addTranscriptHits records one click band per visible transcript row: the
// viewport window starts at YOffset, so frame row i is transcript line
// YOffset+i.
func (r *runScreen) addTranscriptHits(top, h, w int) {
	// YOffset+i is a VIRTUAL row, not a content line once soft wrap splits
	// any row; the gutter callback already recorded the true content index
	// per visible row (r.rowLine). Fallback to the old arithmetic only if a
	// render somehow never drew a gutter.
	for i := 0; i < h; i++ {
		idx := r.vp.YOffset() + i
		if i < len(r.rowLine) {
			idx = r.rowLine[i]
		}
		r.hits.add(hitTxLine+strconv.Itoa(idx), 0, top+i, w, 1)
	}
}

// onClick runs the keyboard action the clicked cell stands for: pill → tail,
// input box → prompt focus, rail row → select+expand, transcript line → focus
// plus expand when the line carries a detail block.
func (r *runScreen) onClick(msg tea.MouseClickMsg) tea.Cmd {
	if msg.Button != tea.MouseLeft {
		return nil
	}
	id, ok := r.hits.pick(msg.X, msg.Y)
	if !ok {
		// A click on bare chrome while the detail modal is up dismisses it: the
		// modal owns the keyboard until it closes, so leaving it stuck would
		// swallow every keystroke meant for the input box.
		if r.detail.open {
			r.detail.open = false
		}
		return nil
	}
	if r.detail.open && id != hitDetailCopy {
		// The same rule for a click that landed on a real control underneath:
		// dismiss first, then run the clicked control's own action.
		r.detail.open = false
	}
	logFlow("running", "click x=%d y=%d id=%q", msg.X, msg.Y, id)
	switch {
	case id == hitPill:
		r.jumpToTail()
		return nil
	case id == hitTicker:
		r.drawer.toggle()
		return nil
	case id == hitPrompt:
		r.focus = paneInput
		r.applyFocus()
		return textarea.Blink
	case id == hitDetailCopy:
		return r.handleDetailKey(tea.KeyPressMsg{Code: 'y'})
	case strings.HasPrefix(id, hitDetailTab):
		tab := detailTab(strings.TrimPrefix(id, hitDetailTab))
		r.detailTab, r.detailIndex, r.detailFocus = tab, 0, true
		return nil
	case strings.HasPrefix(id, hitDetailItem):
		if i, ok := hitIndex(id, hitDetailItem); ok {
			r.detailIndex, r.detailFocus = i, true
			r.openDetail()
		}
		return nil
	case strings.HasPrefix(id, hitRailDisc):
		// The disclosure cell folds/unfolds the row's subtree WITHOUT leaving
		// the chat — that is what separates it from the row click below.
		if i, ok := hitIndex(id, hitRailDisc); ok {
			snap := r.snapshot()
			if i >= 0 && i < len(snap.Agents) {
				r.toggleCollapse(snap.Agents[i].Name)
			}
		}
		return nil
	case strings.HasPrefix(id, hitRailRow):
		if i, ok := hitIndex(id, hitRailRow); ok {
			// Click switches to that agent's CHAT (their conversation, never
			// their tool calls); the row also selects. Same row again returns
			// to the lead's chat.
			snap := r.snapshot()
			if i >= 0 && i < len(snap.Agents) {
				agent := snap.Agents[i].Name
				// The rect was recorded by an earlier render: the snapshot may
				// have grown since. System agents never get a chat, and the
				// lead IS the default chat — clicking it goes home, never into
				// a tool-stripped pseudo view.
				if isSystemAgent(agent) {
					return nil
				}
				r.railSel = i
				if agent == "lead" || r.agentFilter == agent {
					r.agentFilter = ""
					r.notice("lead chat")
				} else {
					r.agentFilter = agent
					r.notice("chat: " + agent + " · esc back")
				}
				r.finishReveal()
				r.lastPoll = time.Time{}
				r.poll(true)
				r.jumpToTail()
			}
		}
		return nil
	case strings.HasPrefix(id, hitKeyGroup):
		r.km.click(id)
		return nil
	case strings.HasPrefix(id, hitTxLine):
		i, ok := hitIndex(id, hitTxLine)
		if !ok {
			return nil
		}
		// Clicking the transcript takes the keys the way tab does.
		r.focus = paneTranscript
		r.applyFocus()
		if i < len(r.lineKeys) {
			r.focusLine = i
			if r.lineKeys[i] != "" {
				r.toggleExpand() // the same path enter takes on the selected line
			}
		}
		return nil
	}
	return nil
}

// onWheel scrolls what the pointer is over: the rail moves its selection, the
// transcript scrolls, the pill jumps back to the tail. Over nothing (or over
// chrome) it scrolls the focused scrollable.
func (r *runScreen) onWheel(msg tea.MouseWheelMsg) tea.Cmd {
	if r.detail.open {
		delta := wheelDelta(msg)
		r.detail.scrollBy(delta)
		return nil
	}
	delta := wheelDelta(msg)
	if delta == 0 {
		return nil
	}
	id, _ := r.hits.pick(msg.X, msg.Y)
	switch {
	case id == hitPill:
		r.jumpToTail()
	case strings.HasPrefix(id, hitRailRow):
		r.moveRailBy(delta)
	case strings.HasPrefix(id, hitTxLine):
		r.scrollTranscript(delta)
	default:
		if r.km.open {
			r.km.scrollBy(delta)
			return nil
		}
		if r.drawer.open {
			r.drawer.scrollBy(delta)
			return nil
		}
		r.scrollTranscript(delta)
	}
	return nil
}

// scrollTranscript moves the transcript by n rows and re-arms the follow pill
// when the tail is back in view.
func (r *runScreen) scrollTranscript(n int) {
	if n < 0 {
		r.vp.ScrollUp(-n)
	} else {
		r.vp.ScrollDown(n)
	}
	r.follow = r.vp.AtBottom()
	if r.follow {
		r.unread = 0
	}
}

// moveRailBy steps the rail selection by n rows, wrapping like a wheel notch.
func (r *runScreen) moveRailBy(n int) {
	if n > 0 {
		for i := 0; i < n; i++ {
			r.moveRail(false)
		}
		return
	}
	for i := 0; i < -n; i++ {
		r.moveRail(true)
	}
}

// errNoOpener is the typed failure of the artifacts opener: no $PARRIER_OPENER
// and no platform file manager on PATH. The screen renders it as a notice.
var errNoOpener = errors.New("no opener on PATH · set PARRIER_OPENER")

// hitRailDisc is the disclosure cell of a rail tree parent ("rail:disc:" +
// the agent's snapshot index): a 2-cell rect at the row's guide column. It
// must be matched BEFORE hitRailRow — its id carries that prefix too.
const hitRailDisc = hitRailRow + "disc:"

// toggleRailCollapse folds/unfolds the selected rail row's subtree. False
// means nothing toggled (no selection or a leaf row) so a key can fall
// through to its next meaning.
func (r *runScreen) toggleRailCollapse() bool {
	snap := r.snapshot()
	if r.railSel < 0 || r.railSel >= len(snap.Agents) {
		return false
	}
	name := snap.Agents[r.railSel].Name
	for _, a := range snap.Agents {
		if a.ParentID == name && a.Name != name {
			r.toggleCollapse(name)
			return true
		}
	}
	return false
}

// toggleCollapse flips one parent's fold state.
func (r *runScreen) toggleCollapse(name string) {
	if r.collapsedAgents == nil {
		r.collapsedAgents = map[string]bool{}
	}
	r.collapsedAgents[name] = !r.collapsedAgents[name]
}

// selectedLiveAgent reports the selected rail row's agent when `x` can stop
// it: a live (working/created) non-system agent on a run this process owns.
func (r *runScreen) selectedLiveAgent() (string, bool) {
	if r.replay || r.sup == nil {
		return "", false
	}
	snap := r.snapshot()
	if r.railSel < 0 || r.railSel >= len(snap.Agents) || snap.Finished {
		return "", false
	}
	a := snap.Agents[r.railSel]
	if isSystemAgent(a.Name) || (a.State != AgentWorking && a.State != AgentCreated) {
		return "", false
	}
	return a.Name, true
}

// openArtifacts hands the run directory to the desktop opener. A failure is
// feedback, never a blocked UI.
func (r *runScreen) openArtifacts() {
	if err := r.opener(r.runDir); err != nil {
		r.notice(err.Error())
		return
	}
	r.notice("opened " + r.runDir)
}

// openArtifactsDir starts the OS file manager on dir without waiting for it.
// $PARRIER_OPENER wins over the platform default (explorer / open / xdg-open).
func openArtifactsDir(dir string) error {
	if strings.TrimSpace(dir) == "" {
		return errors.New("no run directory to open")
	}
	name := strings.TrimSpace(os.Getenv("PARRIER_OPENER"))
	if name == "" {
		switch runtime.GOOS {
		case "windows":
			name = "explorer"
		case "darwin":
			name = "open"
		default:
			name = "xdg-open"
		}
	}
	path, err := exec.LookPath(name)
	if err != nil {
		return fmt.Errorf("%w (%s)", errNoOpener, name)
	}
	cmd := exec.Command(path, dir)
	if err := cmd.Start(); err != nil { // detached: never Wait on the UI goroutine
		return err
	}
	go func() { _ = cmd.Wait() }() // reap it; the screen never blocks on the window
	return nil
}

// moveRail steps between drawn rail rows: system agents and the descendants
// of a collapsed parent are not drawn, so they are not selectable either.
func (r *runScreen) moveRail(up bool) {
	snap := r.snapshot()
	rows := make([]int, 0, len(snap.Agents))
	for _, row := range railTreeRows(snap, r.collapsedAgents) {
		rows = append(rows, row.agent)
	}
	if len(rows) == 0 {
		return
	}
	cur := -1
	for pos, idx := range rows {
		if idx == r.railSel {
			cur = pos
			break
		}
	}
	next := 0
	switch {
	case cur < 0 && up:
		next = len(rows) - 1
	case cur < 0:
		next = 0
	case up:
		next = (cur - 1 + len(rows)) % len(rows)
	default:
		next = (cur + 1) % len(rows)
	}
	r.railSel = rows[next]
}

// toggleExpand opens or closes the tool row under the transcript cursor.
func (r *runScreen) toggleExpand() {
	if r.focusLine < 0 || r.focusLine >= len(r.lineKeys) {
		return
	}
	key := r.lineKeys[r.focusLine]
	if key == "" {
		return // nothing to expand: a silent no-op, not a feedback line
	}
	if id, ok := strings.CutPrefix(key, findingKeyPrefix); ok {
		r.openFinding(id)
		return
	}
	r.expanded[key] = !r.expanded[key]
}

func (r *runScreen) togglePause() {
	paused := r.pausedNow()
	var err error
	if paused {
		err = r.resume()
	} else {
		err = r.pause()
	}
	if err != nil {
		r.notice(err.Error())
		return
	}
	if paused {
		r.interruptRequested = false
		r.notice("resume requested · the engine continues")
	} else {
		r.notice("pause requested · any in-flight call is cancelled")
	}
}

// pausedNow is "the engine holds the run", including the gap between an esc
// interrupt and the paused status that confirms it.
func (r *runScreen) pausedNow() bool {
	return r.interruptRequested || r.snapshot().Status == events.StatusPaused
}

func (r *runScreen) pause() error {
	if r.sup == nil {
		return errors.New("no supervisor · this screen is not attached to a run")
	}
	return r.sup.Pause()
}

func (r *runScreen) resume() error {
	if r.sup == nil {
		return errors.New("no supervisor · this screen is not attached to a run")
	}
	return r.sup.Resume()
}

func (r *runScreen) seize(reason string) error {
	if r.sup == nil {
		return errors.New("no supervisor · this screen is not attached to a run")
	}
	return r.sup.SeizeWithReason(reason)
}

// requestInterrupt sends the pause verb: the engine aborts the in-flight model
// call at its next gate and keeps running. No confirmation — the run survives.
func (r *runScreen) requestInterrupt() {
	if err := r.pause(); err != nil {
		r.notice(err.Error())
		return
	}
	r.interruptRequested = true
	r.notice("interrupted · call cancelled · enter sends and resumes")
}

// requestSeize sends the seize verb and records that the header should read
// "seizing" until the engine's stopped status arrives.
func (r *runScreen) requestSeize() {
	if err := r.seize(""); err != nil {
		r.notice(err.Error())
		return
	}
	r.stopRequested = true
	r.notice("stop sent · in-flight call cancelled")
}

// pendingDecisions is the open approval/request_decision interrupts, in
// arrival order (see EventState.PendingDecisions).
func (r *runScreen) pendingDecisions() []PendingDecision {
	if r.state == nil {
		return nil
	}
	return r.state.PendingDecisions()
}

// decisionDigit parses a bare "1".."9" keystroke into a 1-based option index.
func decisionDigit(key string) (int, bool) {
	if len(key) != 1 || key[0] < '1' || key[0] > '9' {
		return 0, false
	}
	return int(key[0] - '0'), true
}

// sendDecision answers one pending decision: it writes the control verb,
// optimistically clears the pending item so the banner drops immediately
// instead of waiting on the engine's own decision_resolved (EventState
// guards that later event against a now-unknown id, so it is a no-op), and
// leaves a notice either way.
func (r *runScreen) sendDecision(id, decision, scope string) bool {
	if r.sup == nil {
		r.notice("no supervisor · decision not sent")
		return false
	}
	if err := r.sup.SendDecision(id, decision, scope, ""); err != nil {
		if errors.Is(err, ErrChildNotRunning) {
			r.notice("child not running · decision not sent")
			return false
		}
		r.notice(err.Error())
		return false
	}
	if r.state != nil {
		r.state.ResolveDecision(id)
	}
	r.notice("sent: " + decision)
	return true
}

// sendFreeformDecision answers a pending request_decision whose tool offered
// no options: the typed draft itself is the answer. It echoes the text into
// the transcript (same as an ordinary instruction, so the operator sees what
// went out), clears the prompt, and sends the decision verb with scope=once.
func (r *runScreen) sendFreeformDecision(id, text string) {
	snap := r.snapshot()
	r.clearPrompt()
	r.jumpToTail()
	if r.sendDecision(id, text, "once") {
		// A decision answer is not an instruction: the engine never emits
		// instruction_delivered for it, so it must not take a delivery slot.
		r.echoes = append(r.echoes, Echo{Agent: r.agentFilter, Seq: snap.Seq, At: time.Now(), Text: text, Decision: id})
	}
}

// addEcho records a sent instruction. The first echo to a target pins that
// target's pre-existing delivered count: the events file also holds deliveries
// from before this screen attached, which must not mark this echo delivered.
func (r *runScreen) addEcho(agent string, snap Snapshot, text string) {
	k := agent
	if k == "" {
		k = "lead"
	}
	if r.echoBase == nil {
		r.echoBase = map[string]int{}
	}
	if _, ok := r.echoBase[k]; !ok {
		r.echoBase[k] = snap.Delivered[k]
	}
	r.echoes = append(r.echoes, Echo{Agent: agent, Seq: snap.Seq, At: time.Now(), Text: text})
}

// refuseFinished refuses a message to a worker that already ended: the engine
// would drop it, and its echo would sit at "queued" forever. The lead is never
// refused.
func (r *runScreen) refuseFinished(agent string, snap Snapshot) bool {
	if agent == "" || agent == "lead" {
		return false
	}
	for _, a := range snap.Agents {
		if a.Name == agent && (a.State == AgentDone || a.State == AgentFailed || a.State == AgentExited) {
			r.notice(fmt.Sprintf("%s already finished · message not sent", agent))
			return true
		}
	}
	return false
}

func (r *runScreen) notice(text string) {
	// A notice is machinery: it carries the seq it was raised at so the drawer
	// can file it in the run's own chronology.
	r.notices = append(r.notices, sysMsg{Seq: r.snapshot().Seq, Text: maskSecrets(text)})
	if len(r.notices) > 20 {
		r.notices = r.notices[len(r.notices)-20:]
	}
	r.noticesGen++ // the feed memo keys on this: notices changed
}

func (r *runScreen) addChip(p string) {
	for _, existing := range r.chips {
		if existing == p {
			return
		}
	}
	r.chips = append(r.chips, p)
}

// clearPrompt empties the prompt and re-lays out: the box shrinks back to one
// row, so the body has to take those rows back instead of leaving a gap.
func (r *runScreen) clearPrompt() {
	r.ta.Reset()
	r.layout()
}

// submit sends the draft as an instruction and echoes it into the transcript.
func (r *runScreen) submit() tea.Cmd {
	raw := strings.TrimSpace(r.ta.Value())
	logFlow("running", "submit raw=%d chips=%d focus=%d", len(raw), len(r.chips), r.focus)
	if raw != "" && strings.HasPrefix(raw, "/") {
		cmd, ok := parseSlash(raw)
		if !ok {
			names := make([]string, len(runCommands))
			for i, c := range runCommands {
				names[i] = "/" + c.name
			}
			r.notice("commands: " + strings.Join(names, " "))
			return nil
		}
		// A multi-line draft under an argument-less command is a message that
		// happens to start with a command word: send it whole.
		takesArgs := map[string]bool{"btw": true, "steer": true, "extend": true, "stop-agent": true, "extend-worker": true}
		if isRunCommand(cmd.name) && (takesArgs[cmd.name] || !strings.Contains(raw, "\n")) {
			return r.runSlash(cmd)
		}
		// Not a command of ours: a path or a pasted URL-ish line is the
		// operator's instruction, sent verbatim below.
	}

	paths, text := extractPaths(raw)
	for _, p := range paths {
		r.addChip(p)
	}
	text = strings.TrimSpace(text)
	if text == "" {
		// A draft with no instruction and nothing attached is a no-op: enter on
		// an empty box must not print feedback or move any state.
		if len(r.chips) > 0 {
			r.notice("attachments waiting · add an instruction")
		}
		return nil
	}

	// Free-form decision: the FIRST pending interrupt is a request_decision
	// with no options (the lead asked an open question, not a menu) — the
	// typed draft answers it directly instead of queueing as an instruction.
	// An approval (also optionless) still needs y/n only (REQUIRED #1), so
	// this never fires for one — only tool=="request_decision" qualifies.
	// Attachments (a chip from this draft or an earlier paste) always take the
	// ordinary instruction path: a decision answer is bare text, nothing else.
	if len(r.chips) == 0 {
		if decisions := r.pendingDecisions(); len(decisions) > 0 {
			first := decisions[0]
			// Only the chat that was asked answers: the lead's question from
			// the lead chat, a worker's from that worker's chat.
			asked := first.Agent
			if asked == "" {
				asked = "lead"
			}
			here := r.agentFilter
			if here == "" {
				here = "lead"
			}
			if len(first.Options) == 0 && first.Tool == "request_decision" && asked == here {
				r.sendFreeformDecision(first.ID, text)
				return nil
			}
		}
	}
	if len(r.chips) > 0 {
		text += "\n\nattached paths:\n" + strings.Join(r.chips, "\n")
		r.notice("file inbox copy lands in phase 3 · the paths travel in the instruction")
	}

	snap := r.snapshot()
	if r.refuseFinished(r.agentFilter, snap) {
		return nil // the draft stays: nothing was sent
	}
	r.clearPrompt()
	r.chips = nil
	r.jumpToTail()

	if r.sup == nil {
		r.notice("no supervisor · instruction not sent")
		return nil
	}
	if err := r.sup.SendInstructionFor(r.agentFilter, expandFindingMentions(text, r.snapshot().Findings)); err != nil {
		if errors.Is(err, ErrChildNotRunning) {
			r.notice("child not running · instruction not sent")
			return nil
		}
		r.notice(err.Error())
		return nil
	}
	r.addEcho(r.agentFilter, snap, text)
	// Send implies continue: an interrupted/paused run resumes behind the queued
	// instruction, in that order, so the engine drains it at the next model call.
	if r.pausedNow() {
		if err := r.resume(); err != nil {
			r.notice(err.Error())
			return nil
		}
		r.interruptRequested = false
	}
	return nil
}

func (r *runScreen) runSlash(c slashCmd) tea.Cmd {
	// The extension reads the box BEFORE the slash clears it: the follow-up
	// instruction IS the draft the operator typed under the /extend command.
	draft := ""
	if c.name == "extend" {
		// "/extend <instruction>" carries it; a bare /extend picked from the
		// completion list takes what was typed before it.
		draft = c.args
		if v := strings.TrimSpace(r.ta.Value()); draft == "" && !strings.HasPrefix(v, "/") {
			draft = v
		}
	}
	r.clearPrompt()
	snap := r.snapshot()
	// The roster acRefresh offers: lead included. Typos are refused here
	// instead of queueing for an agent that does not exist.
	roster := make([]string, 0, len(snap.Agents))
	for _, a := range snap.Agents {
		roster = append(roster, a.Name)
	}
	unknown := func(agent string) bool {
		if slices.Contains(roster, agent) {
			return false
		}
		r.notice(fmt.Sprintf("no agent %q · live: %s", agent, strings.Join(roster, ", ")))
		return true
	}
	switch c.name {
	case "help":
		// /help on the running screen is the keymap: the same overlay `?` opens.
		r.km.show()
	case "pause":
		// Pause only: a second /pause must not resume the run.
		if r.pausedNow() {
			r.notice("already paused · /resume continues")
			return nil
		}
		r.togglePause()
	case "resume":
		// Always resume: it also clears a single agent's x-pause, which the
		// run-level status does not show.
		if err := r.resume(); err != nil {
			r.notice(err.Error())
			return nil
		}
		r.interruptRequested = false
		r.notice("resume requested · the engine continues")
	case "btw":
		// /btw steers ONE agent without touching the run: the instruction
		// queues on the engine's control channel and lands in that agent's
		// next model call. Bare text goes to the open chat (or global).
		agent, msg, perr := parseBtw(c.args, roster)
		if perr != nil {
			r.notice(perr.Error())
			return nil
		}
		if msg == "" {
			// Bare agent name = chat switch, not an empty instruction.
			r.agentFilter = agent
			r.selectRail(agent)
			r.jumpToTail()
			who := agent
			if agent == "lead" {
				r.agentFilter = ""
			}
			r.notice("chat: " + who)
			return nil
		}
		if r.refuseFinished(agent, snap) {
			return nil
		}
		if r.sup == nil {
			r.notice("no supervisor · /btw not sent")
			return nil
		}
		if err := r.sup.SendInstructionFor(agent, expandFindingMentions(msg, snap.Findings)); err != nil {
			if errors.Is(err, ErrChildNotRunning) {
				r.notice("child not running · /btw not sent")
				return nil
			}
			r.notice(err.Error())
			return nil
		}
		who := agent
		r.addEcho(agent, snap, msg)
		r.notice("/btw sent to " + who + " · lands on its next model call")
		return nil
	case "steer":
		// /steer always needs an explicit worker: unlike /btw there is no lead
		// fallback — the ordinary prompt (or /btw with no agent) IS the lead
		// steer, so this command would otherwise just duplicate it.
		agent, msg, interrupt, perr := parseSteer(c.args)
		if perr != nil {
			r.notice(perr.Error())
			return nil
		}
		if unknown(agent) {
			return nil
		}
		if r.refuseFinished(agent, snap) {
			return nil
		}
		if r.sup == nil {
			r.notice("no supervisor · /steer not sent")
			return nil
		}
		if err := r.sup.SendSteer(agent, expandFindingMentions(msg, snap.Findings), interrupt); err != nil {
			if errors.Is(err, ErrChildNotRunning) {
				r.notice("child not running · /steer not sent")
				return nil
			}
			r.notice(err.Error())
			return nil
		}
		r.addEcho(agent, snap, msg)
		note := "/steer sent to " + agent + " · lands on its next model call"
		if interrupt {
			note = "/steer sent to " + agent + " · preempts its current turn"
		}
		r.notice(note)
		return nil
	case "stop-agent":
		agent := strings.TrimSpace(strings.TrimPrefix(c.args, "@"))
		if agent == "" || agent == "lead" {
			r.notice("usage: /stop-agent <agent> · ctrl+s stops the whole run, not one worker")
			return nil
		}
		if unknown(agent) {
			return nil
		}
		if r.sup == nil {
			r.notice("no supervisor · /stop-agent not sent")
			return nil
		}
		if err := r.sup.SendStopAgent(agent); err != nil {
			if errors.Is(err, ErrChildNotRunning) {
				r.notice("child not running · /stop-agent not sent")
				return nil
			}
			r.notice(err.Error())
			return nil
		}
		r.notice("stop sent to " + agent + " · its in-flight call is cancelled")
		return nil
	case "extend-worker":
		fields := strings.Fields(strings.TrimSpace(c.args))
		if len(fields) < 2 {
			r.notice("usage: /extend-worker <agent> <turns> [budget_usd] · lead budgets/turns use the run settings")
			return nil
		}
		agent := strings.TrimPrefix(fields[0], "@")
		if agent == "" || agent == "lead" {
			r.notice("/extend-worker needs a worker agent, not the lead")
			return nil
		}
		turns, err := strconv.Atoi(fields[1])
		if err != nil || turns <= 0 {
			r.notice("/extend-worker turns must be a positive integer")
			return nil
		}
		budget := 0.0
		if len(fields) > 2 {
			budget, err = strconv.ParseFloat(fields[2], 64)
			if err != nil || budget < 0 {
				r.notice("/extend-worker budget must be a non-negative number")
				return nil
			}
		}
		if unknown(agent) {
			return nil
		}
		if r.sup == nil {
			r.notice("no supervisor · /extend-worker not sent")
			return nil
		}
		if err := r.sup.SendExtend(agent, turns, budget); err != nil {
			if errors.Is(err, ErrChildNotRunning) {
				r.notice("child not running · /extend-worker not sent")
				return nil
			}
			r.notice(err.Error())
			return nil
		}
		msg := fmt.Sprintf("extend sent to %s · +%d turns", agent, turns)
		if budget > 0 {
			msg += " · +" + formatUSD(budget)
		}
		r.notice(msg)
		return nil
	case "seize":
		r.confirmSeize = true
	case "findings":
		counts := snap.FindingCounts()
		if len(counts) == 0 {
			r.notice("no findings yet")
			return nil
		}
		parts := make([]string, 0, len(counts))
		for _, c := range counts {
			parts = append(parts, fmt.Sprintf("%d %s", c.Count, c.Severity))
		}
		r.notice("findings: " + strings.Join(parts, " · "))
	case "report", "artifacts":
		r.notice("artifacts: " + r.runDir)
	case "new":
		if !snap.Finished {
			// A parallel run: this one keeps going and stays in the runs panel.
			r.detachView = true
			return nil
		}
		r.quitScreen = true
		return nil
	case "extend":
		// Re-pentest: the draft is the NEW instruction; the model relaunches
		// the run with --resume so every extracted finding, coverage entry and
		// settled agent answers it instead of starting from zero.
		if !snap.Finished {
			r.notice("/extend works after the run finishes")
			return nil
		}
		followUp := draft
		if followUp == "" {
			r.notice("say what to check next: /extend <instruction>")
			return nil
		}
		r.extendInstruction = followUp
		r.quitScreen = true
		return nil
	case "mouse":
		r.toggleMouse()
		return nil
	default:
		r.notice("/" + c.name + " is not available while viewing a run")
	}
	return nil
}

// markViewed advances an agent's stream watermark: whatever it holds now is
// read. Viewing that chat keeps it marked every frame, so arrivals clear.
func (r *runScreen) markViewed(agent string) {
	if r.state != nil {
		r.state.MarkViewed(agent)
	}
}

// layout sizes the viewport and the prompt for the current terminal. The body
// gets every row the fixed chrome does not use, so the input line never scrolls
// off a short terminal.
func (r *runScreen) layout() {
	r.layoutFor(r.hasStatusLine(r.snapshot(), r.pendingDecisions(), time.Now()))
}

func (r *runScreen) layoutFor(hasStatus bool) {
	railW := r.railW()
	tw := r.w
	if r.w >= railMinScreen && !r.railOverlay {
		tw = r.w - railW - 3
	}
	const (
		headerH     = 1 // the budget meter is inline: the header is always one row
		tickerRuleH = 1 // integrated ticker + top rule
		hairlineH   = 1 // horizontal hairline above the borderless composer / replay hint
		hintH       = 1
	)
	statusRowH := 0
	if hasStatus {
		statusRowH = 1
	}
	chipsH := 0
	if len(r.chips) > 0 && !r.replay {
		chipsH = 1
	}
	// The 16-cell floor may exceed the transcript budget at narrow widths,
	// pushing the rail column off-screen (audit #7): when the rail is drawn
	// the viewport never spends more than its budget.
	vpW := max(tw, 16)
	if r.w >= railMinScreen && !r.railOverlay {
		vpW = max(min(tw, r.w-railW-3), 10)
	}
	r.vp.SetWidth(vpW)
	_, prefixW := r.composerPrefix(r.snapshot(), r.pendingDecisions())
	r.ta.SetWidth(max(r.w-prefixW, 10))
	composerH := r.ta.Height()
	if r.replay {
		composerH = 0
	}
	// header(1) + tickerRule(1) + body + statusRow(0|1) + hairline(1) + composerH + chipsH + hint(1).
	r.bodyH = max(r.h-headerH-tickerRuleH-statusRowH-hairlineH-composerH-chipsH-hintH, 3)
	r.vp.SetHeight(r.bodyH)
}

func (r *runScreen) railVisible() bool {
	return r.railOverlay || r.w >= railMinScreen
}

func (r *runScreen) railW() int {
	w := railWidthFor(r.w)
	if r.railOverlay && r.w > 0 && w > r.w {
		return max(r.w, 16)
	}
	return w
}

// View renders the running screen on the alternate screen.
func (r *runScreen) View() tea.View {
	if r.viewReuse && r.lastValid {
		return r.lastView
	}
	v := tea.NewView(r.render())
	defer func() { r.lastView, r.lastValid = v, true }()
	v.AltScreen = true
	v.MouseMode = tea.MouseModeAllMotion
	if r.mouseOff {
		v.MouseMode = tea.MouseModeNone
	}
	snap := r.frameSnap // taken by render: one timeline copy per frame, not two
	title := "parrier · " + r.runName()
	if snap.Finished {
		title += " · finished"
	} else {
		title += " · live"
	}
	if n := len(snap.Findings); n > 0 {
		title += fmt.Sprintf(" · %d findings", n)
	}
	v.WindowTitle = title
	v.ReportFocus = true
	return v
}

func (r *runScreen) render() string {
	r.poll(false)
	snap := r.snapshot()
	r.frameSnap = snap
	r.syncPlaceholder()
	// The keymap overlay replaces the frame entirely: it is a panel over the
	// screen, not a region inside it.
	if r.km.open {
		return r.km.draw(r.w, r.h, r.th, &r.hits)
	}
	if r.detail.open {
		return r.detail.draw(r.w, r.h, r.th, &r.hits)
	}
	now := time.Now()
	// The `!` drawer is the other full-frame panel: it lists the machinery the
	// chat stream is not allowed to show.
	if r.drawer.open {
		return r.drawer.draw(r.feed(snap), r.w, r.h, r.th, &r.hits)
	}
	if r.stopRequested && !snap.Finished && snap.Status != events.StatusStopped {
		snap.Status = "seizing"
	}
	// The esc gap reads "interrupted" until the engine's paused status (or the
	// end of the run) makes the word redundant.
	if r.interruptRequested {
		if snap.Finished || snap.Status == events.StatusPaused || snap.Status == events.StatusStopped {
			r.interruptRequested = false
		} else {
			snap.Status = "interrupted"
		}
	}
	r.track(snap, now)

	r.rowLine = r.rowLine[:0]
	opt := r.opts(snap, now)
	opt.ViewAgent = r.agentFilter
	// The machinery feed: the ticker reads its newest row, the drawer lists all
	// of it, and neither ever becomes a chat line.
	r.trackTicker(r.feed(snap), now)

	text, fresh := r.renderTranscriptCached(snap, opt, now)
	r.focusLine = min(r.focusLine, max(len(text)-1, 0))

	if len(text) > r.lastCount && !r.follow && !r.replay {
		r.unread += len(text) - r.lastCount // a replay never has new events
	}
	r.lastCount = len(text)

	decisions := r.pendingDecisions()
	if !r.replay {
		r.acRefresh()
	}
	statusLine, pillX, pillW := r.buildStatusLine(snap, decisions, opt, now)
	r.layoutFor(statusLine != "")

	traceBefore := r.vp.YOffset()
	if fresh {
		r.vp.SetContentLines(text)
	}
	if r.follow {
		r.vp.GotoBottom()
		r.unread = 0
		if statusLine != "" {
			statusLine, pillX, pillW = r.buildStatusLine(snap, decisions, opt, now)
			r.layoutFor(statusLine != "")
		}
	}
	renderTraceLine("view=%q lines=%d vpH=%d yo=%d→%d follow=%v finished=%v seq=%d",
		r.agentFilter, len(text), r.vp.Height(), traceBefore, r.vp.YOffset(), r.follow, snap.Finished, snap.Seq)

	hopt := opt
	hopt.Width = r.w // the header spans the whole screen, rail column included
	header := renderHeader(snap, r.th, hopt)
	rows := make([]string, 0, r.h)
	rows = append(rows, header...)
	tickerY := len(rows)
	rows = append(rows, r.tickerRow(now))

	// Body. Every transcript row is one click band (the viewport window starts at
	// YOffset), every rail row belongs to its agent block. Both are recorded from
	// the strings that are actually placed, so the rows above them fix their y.
	r.hits.reset()
	// The integrated ticker rule is the drawer's handle directly under the header.
	r.hits.add(hitTicker, 0, tickerY, r.w, 1)
	bodyTop := len(rows)
	bodyH := r.vp.Height()
	railW := r.railW()
	rail := railLines(snap, r.th, opt)
	// The context menu lives in the rail's empty space: vulns, this agent's
	// to-do and shared notes. Ids are recorded on the rows actually placed.
	rail = append(rail, railLine{agent: -1, disc: -1})
	rail = append(rail, renderDetailMenu(&r.ctxMemo, snap, r.runDir, r.agentFilter, r.detailTab, r.detailIndex, r.detailFocus, bodyH-len(rail), r.th, r.replay, railW)...)
	for len(rail) < bodyH {
		rail = append(rail, railLine{agent: -1, disc: -1})
	}
	rail = rail[:bodyH]
	railText := make([]string, len(rail))
	for i, l := range rail {
		railText[i] = l.text
	}
	railX := r.w - railW
	switch {
	case r.railOverlay:
		railX = 0
		rows = append(rows, railText...)
	case r.w >= railMinScreen:
		div := r.th.border.Render(" │ ")
		divLines := make([]string, bodyH)
		for i := range divLines {
			divLines[i] = div
		}
		joined := lipgloss.JoinHorizontal(lipgloss.Top, r.vp.View(), strings.Join(divLines, "\n"), strings.Join(railText, "\n"))
		rows = append(rows, strings.Split(joined, "\n")...)
		r.addTranscriptHits(bodyTop, bodyH, r.w-railW-3)
	default:
		rows = append(rows, strings.Split(r.vp.View(), "\n")...)
		r.addTranscriptHits(bodyTop, bodyH, r.w)
	}
	if r.railVisible() {
		for i, l := range rail {
			// Row segments (the tab bar) are painted after the whole-row band
			// so their exact cells win the overlap (hits.pick is topmost).
			for _, s := range l.segs {
				r.hits.add(s.id, railX+s.x, bodyTop+i, s.w, 1)
			}
			if l.id != "" {
				r.hits.add(l.id, railX, bodyTop+i, railW, 1)
			}
			if l.agent >= 0 {
				r.hits.add(hitRailRow+strconv.Itoa(l.agent), railX, bodyTop+i, railW, 1)
				// The disclosure sits at the row's guide column, painted after
				// the row band so its 2 cells win the overlap (hits.pick takes
				// the topmost rect).
				if l.disc >= 0 {
					r.hits.add(hitRailDisc+strconv.Itoa(l.agent), railX+l.disc, bodyTop+i, 2, 1)
				}
			}
		}
	}

	// Live status row (omitted cleanly when empty so body + rail divider connect
	// straight into the horizontal hairline).
	if statusLine != "" {
		statusY := len(rows)
		rows = append(rows, statusLine)
		if pillW > 0 {
			r.hits.add(hitPill, pillX, statusY, pillW, 1)
		}
	}

	rows = append(rows, r.hairlineRow())

	if r.replay {
		rows = append(rows, r.th.dim.Render(truncate(r.replayHintLine(), r.w)))
	} else {
		prefix, prefixW := r.composerPrefix(snap, decisions)
		r.ta.SetWidth(max(r.w-prefixW, 10))
		taLines := strings.Split(r.ta.View(), "\n")
		if th := r.ta.Height(); len(taLines) > th && th > 0 {
			taLines = taLines[:th]
		}
		pad := strings.Repeat(" ", prefixW)
		composerTop := len(rows)
		for i, line := range taLines {
			p := pad
			if i == 0 {
				p = prefix
			}
			rows = append(rows, ansi.Truncate(p+line, r.w, ""))
		}
		r.hits.add(hitPrompt, 0, composerTop, r.w, max(len(taLines), 1))
		if chips := r.chipsRow(); chips != "" {
			rows = append(rows, chips)
		}
		rows = append(rows, r.th.dim.Render(truncate(r.hint(), r.w)))
	}

	// Hard clip: a short terminal must never push the input off screen.
	if len(rows) > r.h {
		rows = rows[:r.h]
	}
	for len(rows) < r.h {
		rows = append(rows, "")
	}
	return strings.Join(rows, "\n")
}

// hasStatusLine reports whether the single status row above the hairline is
// non-empty for the current screen state.
func (r *runScreen) hasStatusLine(snap Snapshot, decisions []PendingDecision, now time.Time) bool {
	if !r.replay && (len(decisions) > 0 || len(r.acItems) > 0) {
		return true
	}
	if r.unread > 0 || (r.copiedMsg != "" && now.Before(r.copiedUntil)) {
		return true
	}
	settled := r.replay && !r.liveTail
	if settled {
		return false
	}
	if r.agentFilter != "" {
		if _, streaming := snap.Partials[r.agentFilter]; !streaming {
			return agentThinking(snap, r.th, r.agentFilter, now) != ""
		}
		return false
	}
	if !r.railVisible() {
		return thinkingStatus(snap, r.th, now) != ""
	}
	return false
}

// buildStatusLine renders the single merged status row above the hairline:
// decision > autocomplete > copied / thinking + unread pill.
func (r *runScreen) buildStatusLine(snap Snapshot, decisions []PendingDecision, opt renderOpts, now time.Time) (line string, pillX, pillW int) {
	switch {
	case len(decisions) > 0 && !r.replay:
		return decisionBannerLine(decisions[0], len(decisions), r.th, r.w), 0, 0
	case !r.replay && len(r.acItems) > 0:
		return r.acRow(), 0, 0
	}
	var left string
	switch {
	case r.copiedMsg != "" && now.Before(r.copiedUntil):
		left = r.th.styleOK.Render(r.copiedMsg)
	case !opt.Settled:
		switch {
		case r.agentFilter != "":
			if _, streaming := snap.Partials[r.agentFilter]; !streaming {
				left = agentThinking(snap, r.th, r.agentFilter, now)
			}
		case !r.railVisible():
			// With the rail on screen every agent's spinner is already visible:
			// the row only speaks when the rail is not there to say it.
			left = thinkingStatus(snap, r.th, now)
		}
	}
	if r.unread > 0 {
		pillStyle := r.th.styleLead
		if r.hoverID == hitPill {
			pillStyle = pillStyle.Underline(true) // hover: foreground-only (§7)
		}
		right := pillStyle.Render(fmt.Sprintf("↓ %d new events  ⏎", r.unread))
		rightW := ansi.StringWidth(right)
		if r.w <= rightW {
			return ansi.Truncate(right, r.w, "…"), 0, r.w
		}
		maxLeft := max(r.w-rightW-2, 0)
		if ansi.StringWidth(left) > maxLeft {
			left = truncate(left, maxLeft)
		}
		gap := max(r.w-ansi.StringWidth(left)-rightW, 0)
		return left + strings.Repeat(" ", gap) + right, r.w - rightW, rightW
	}
	return truncate(left, r.w), 0, 0
}

// hairlineRow renders the horizontal hairline right above the composer, joining
// cleanly into the vertical rail divider at divX (`┴`) when the rail is shown.
func (r *runScreen) hairlineRow() string {
	w := max(r.w, 1)
	if r.railOverlay || r.w < railMinScreen {
		return r.th.border.Render(strings.Repeat("─", w))
	}
	divX := max(r.w-r.railW()-2, 0)
	if divX >= w {
		return r.th.border.Render(strings.Repeat("─", w))
	}
	left := strings.Repeat("─", divX)
	right := strings.Repeat("─", max(w-divX-1, 0))
	return ansi.Truncate(r.th.border.Render(left+"┴"+right), w, "")
}

// composerPrefix returns the bold colored target prefix (`lead › `, `recon › `,
// `⚠ decision › `) and its cell width for the borderless composer.
func (r *runScreen) composerPrefix(snap Snapshot, decisions []PendingDecision) (string, int) {
	if r.replay {
		return "", 0
	}
	titleText, titleSt := r.promptTitle(snap, decisions)
	title := ansi.Truncate(titleText, max(r.w-12, 4), "…")
	prefix := title + " › "
	return titleSt.Render(prefix), ansi.StringWidth(prefix)
}

func (r *runScreen) handleDetailKey(msg tea.KeyPressMsg) tea.Cmd {
	prev := r.detail.notice
	r.detail.notice = ""
	r.detail.handleKey(msg, func(s string) error {
		err := writeClipboard(s)
		if errors.Is(err, exec.ErrNotFound) {
			return nil
		}
		return err
	})
	if r.detail.notice == "copied" {
		return tea.SetClipboard(r.detail.body)
	}
	if r.detail.notice == "" {
		r.detail.notice = prev
	}
	return nil
}

func (r *runScreen) toggleMouse() {
	r.mouseOff = !r.mouseOff
	if r.mouseOff {
		r.notice("mouse off · native terminal selection active (/mouse or m restores)")
		return
	}
	r.notice("mouse on · click, wheel and drag selection active")
}

func (r *runScreen) yankSelectionOrLatest() tea.Cmd {
	if r.sel.active {
		from, to := r.sel.from, r.sel.to
		if to < from {
			from, to = to, from
		}
		if text := r.selText(from, to); text != "" {
			return copyTextCmd(text, to-from+1)
		}
	}
	text := r.latestYankText(r.snapshot())
	if text == "" {
		r.notice("nothing to copy")
		return nil
	}
	return copyTextCmd(text, strings.Count(text, "\n")+1)
}

func (r *runScreen) latestYankText(snap Snapshot) string {
	owner := leadName(snap)
	if r.agentFilter != "" && r.agentFilter != owner {
		owner = r.agentFilter
	}
	if !snap.Finished && (!r.replay || r.liveTail) {
		if p, ok := snap.Partials[owner]; ok {
			if msg := strings.TrimSpace(maskSecrets(p.Message)); msg != "" {
				return msg
			}
		}
	}
	byID := make(map[string]Finding, len(snap.Findings))
	for _, f := range snap.Findings {
		byID[f.ID] = f
	}
	stream := snap.Stream(owner, nil)
	for i := len(stream) - 1; i >= 0; i-- {
		it := stream[i]
		if isSystemAgent(it.Agent) {
			continue
		}
		switch it.Kind {
		case ItemMessage:
			if it.Echo {
				continue
			}
			if msg := strings.TrimSpace(maskSecrets(it.Text)); msg != "" {
				return msg
			}
		case ItemFinding:
			if f, ok := byID[it.FindingID]; ok {
				title := strings.TrimSpace(maskSecrets(f.Title))
				ev := strings.TrimSpace(maskSecrets(f.Evidence))
				if title != "" && ev != "" {
					return title + "\n" + ev
				}
				if title != "" {
					return title
				}
				if ev != "" {
					return ev
				}
			}
			if title := strings.TrimSpace(maskSecrets(it.Text)); title != "" {
				return title
			}
		}
	}
	return ""
}

// promptTitle picks the active target label embedded in the prompt box's top border.
func (r *runScreen) promptTitle(snap Snapshot, decisions []PendingDecision) (string, lipgloss.Style) {
	if len(decisions) > 0 {
		return "⚠ decision", r.th.styleWarn.Bold(true)
	}
	if r.agentFilter != "" {
		return displayName(r.agentFilter), agentStyle(r.th, agentKindOf(snap, r.agentFilter)).Bold(true)
	}
	return leadName(snap), r.th.styleLead.Bold(true)
}

// tickerRow is the integrated status + rule line directly under the header:
// `⌁ <notice> ──────┬──────── ! log` while a fresh notice is active, fading to
// a clean rule `──────────────┬──────── ! log` once idle or expired. The `┬`
// aligns over the vertical rail divider when visible.
func (r *runScreen) tickerRow(now time.Time) string {
	hot := r.hoverID == hitTicker
	glyphSt := r.th.dim
	logSt := r.th.dim
	if hot {
		glyphSt = glyphSt.Underline(true) // hover: foreground-only (§7)
		logSt = logSt.Underline(true)
	}
	glyph := glyphSt.Render("⌁")
	logPart := " " + logSt.Render("! log")
	logW := ansi.StringWidth(logPart)

	var notice string
	var noticeSt lipgloss.Style
	if len(r.sysFeed) > 0 && now.Before(r.tickerAt.Add(tickerFade)) {
		last := r.sysFeed[len(r.sysFeed)-1]
		notice = strings.Join(strings.Fields(last.Text), " ")
		noticeSt = r.th.dim
		if last.OK {
			noticeSt = r.th.styleOK
		}
		if hot {
			noticeSt = noticeSt.Underline(true)
		}
	}

	if r.w < 12 {
		if notice != "" {
			return ansi.Truncate(glyph+" "+noticeSt.Render(notice), max(r.w, 1), "")
		}
		return ansi.Truncate(logSt.Render("! log"), max(r.w, 1), "")
	}

	hasDiv := !r.railOverlay && r.w >= railMinScreen
	if !hasDiv {
		var left string
		if notice != "" {
			prefix := glyph + " "
			maxNotice := max(r.w-ansi.StringWidth(prefix)-logW-2, 0)
			if maxNotice >= 4 {
				left = prefix + noticeSt.Render(ansi.Truncate(notice, maxNotice, "…")) + " "
			}
		}
		if maxLeft := max(r.w-logW, 0); ansi.StringWidth(left) > maxLeft {
			left = ansi.Truncate(left, maxLeft, "")
		}
		fill := max(r.w-ansi.StringWidth(left)-logW, 0)
		row := left + r.th.border.Render(strings.Repeat("─", fill)) + logPart
		return ansi.Truncate(row, r.w, "")
	}

	divX := max(r.w-r.railW()-2, 0)
	var left string
	if notice != "" {
		prefix := glyph + " "
		maxNotice := max(divX-ansi.StringWidth(prefix)-2, 0)
		if maxNotice >= 4 {
			left = prefix + noticeSt.Render(ansi.Truncate(notice, maxNotice, "…")) + " "
		} else if divX > ansi.StringWidth(prefix) {
			left = ansi.Truncate(prefix+noticeSt.Render(notice), divX, "")
		}
	}
	if ansi.StringWidth(left) > divX {
		left = ansi.Truncate(left, divX, "")
	}
	leftFill := max(divX-ansi.StringWidth(left), 0)
	rightW := max(r.w-divX-1, 0)
	rightFill := max(rightW-logW, 0)
	rightPart := r.th.border.Render(strings.Repeat("─", rightFill)) + logPart
	if ansi.StringWidth(rightPart) > rightW {
		rightPart = ansi.Truncate(rightPart, rightW, "")
	}
	row := left + r.th.border.Render(strings.Repeat("─", leftFill)) +
		r.th.border.Render("┬") + rightPart
	return ansi.Truncate(row, r.w, "")
}

// feed is the one machinery feed: the snapshot's system rows, the screen's own
// notices, the replay's load error (which has no seq of its own) and a dead
// child's exit line. Derived, never stored: render runs every frame, so a notice
// appended here would duplicate itself.
func (r *runScreen) feed(snap Snapshot) []sysMsg {
	base := r.feedMemo.get(snap, r.notices, r.noticesGen)
	if r.replayErr == "" && (r.exited == nil || snap.Finished) {
		return base // the common case: shared, never mutated by callers
	}
	feed := make([]sysMsg, 0, len(base)+2)
	if r.replayErr != "" {
		feed = append(feed, sysMsg{Seq: 0, Text: "✗ " + r.replayErr})
	}
	feed = append(feed, base...)
	if r.exited != nil && !snap.Finished {
		feed = append(feed, sysMsg{Seq: snap.Seq, Text: fmt.Sprintf(
			"child exited (code %d) before run_finished · see %s", r.exited.Code, r.childLog())})
	}
	return feed
}

// trackTicker re-arms the fade whenever a newer system message lands, and keeps
// the feed the drawer draws from.
func (r *runScreen) trackTicker(feed []sysMsg, now time.Time) {
	r.sysFeed = feed
	id := ""
	if len(feed) > 0 {
		id = fmt.Sprintf("%d:%s", feed[len(feed)-1].Seq, feed[len(feed)-1].Text)
	}
	if id != r.tickerID {
		r.tickerID, r.tickerAt = id, now
	}
}

// decisionBannerLine formats the first pending decision for the merged status
// row above the prompt box, pinning the key hints on the right so a long
// question truncates before cutting off the response keys.
func decisionBannerLine(d PendingDecision, total int, th theme, w int) string {
	if w <= 0 {
		return ""
	}
	who := d.Agent
	if who == "" {
		who = "lead"
	}
	var left strings.Builder
	left.WriteString("⚠ ")
	var hint string
	if len(d.Options) > 0 {
		left.WriteString(who + " asks: " + d.Text)
		for i, o := range d.Options {
			if i >= 9 {
				break
			}
			fmt.Fprintf(&left, "  %d)%s", i+1, o)
		}
		hint = "· 1–9 answer"
	} else {
		left.WriteString(who)
		// The question usually already names the tool and risk: say them once.
		if d.Tool != "" && !strings.Contains(d.Text, d.Tool) {
			left.WriteString("/" + d.Tool)
		}
		if d.Risk != "" && !strings.Contains(d.Text, "("+d.Risk+")") {
			left.WriteString(" (" + d.Risk + ")")
		}
		left.WriteString(": " + d.Text)
		hint = "· y approve · n deny"
	}
	if total > 1 {
		hint += fmt.Sprintf(" · +%d more", total-1)
	}

	hintW := ansi.StringWidth(hint)
	if w <= hintW {
		return th.styleWarn.Render(ansi.Truncate(hint, w, "…"))
	}
	maxLeft := max(w-hintW-2, 0)
	body := left.String()
	if ansi.StringWidth(body) > maxLeft {
		body = ansi.Truncate(body, maxLeft, "…")
	}
	gap := max(w-ansi.StringWidth(body)-hintW, 0)
	return th.styleWarn.Render(body) + strings.Repeat(" ", gap) + th.styleLead.Bold(true).Render(hint)
}

// selectRail points the rail selection at the named agent, so x acts on the
// chat that is open.
func (r *runScreen) selectRail(name string) {
	for i, a := range r.snapshot().Agents {
		if a.Name == name {
			r.railSel = i
			return
		}
	}
}

// syncPlaceholder keeps the box's placeholder honest for the view in front.
func (r *runScreen) syncPlaceholder() {
	switch {
	case r.replay:
	case r.snapshot().Finished:
		r.ta.Placeholder = finishedPlaceholder
	case r.agentFilter != "":
		r.ta.Placeholder = "message this agent…"
	default:
		r.ta.Placeholder = runPlaceholder
	}
}

func (r *runScreen) hint() string {
	if r.armed != nil {
		return r.armed.label + " · enter confirms"
	}
	if r.confirmSeize {
		return "stop the run? the in-flight call is cancelled · y / n"
	}
	if r.snapshot().Finished {
		return finishedFooter
	}
	// Contextual footer: an open agent chat advertises the steering chord and
	// the scoped stop; the lead's chat keeps the run-level reference.
	if r.agentFilter != "" {
		return agentFooter
	}
	return runFooter // /btw lives in the keymap and the autocomplete
}

func (r *runScreen) chipsRow() string {
	if len(r.chips) == 0 {
		return ""
	}
	parts := make([]string, 0, maxChips+1)
	for i, p := range r.chips {
		if i == maxChips {
			parts = append(parts, r.th.muted.Render(fmt.Sprintf("+%d more", len(r.chips)-maxChips)))
			break
		}
		parts = append(parts, r.th.chip.Render(filepath.Base(p)))
	}
	return lipgloss.NewStyle().MaxWidth(r.w).Render(lipgloss.JoinHorizontal(lipgloss.Center, parts...))
}

// seedArmed puts what the run was armed with at the top of the transcript, as
// the operator's opening message: the task and, when set, "stops when done".
// It is an Echo (the engine never echoes the launch instruction) at
// seq 0, so it sorts before every event; a replay has no config and never gets
// one, and a second call is a no-op so a rebuilt screen cannot duplicate it.
func (r *runScreen) seedArmed() {
	if r.launchEcho != nil {
		return
	}
	task := strings.TrimSpace(r.cfg.Instruction)
	if task == "" {
		task = "full scan"
	}
	text := "task: " + task
	if r.cfg.StopWhenDone {
		text += " · stops when done"
	}
	r.launchEcho = &Echo{At: time.Now(), Text: text, Delivered: true}
}

// allEchoes is the armed echo (if any) followed by the operator's own.
func (r *runScreen) allEchoes() []Echo {
	if r.launchEcho == nil {
		return r.echoes
	}
	return append([]Echo{*r.launchEcho}, r.echoes...)
}

// opts assembles the render-layer view of the current animation state.
func (r *runScreen) opts(snap Snapshot, now time.Time) renderOpts {
	return renderOpts{
		ViewAgent:       r.agentFilter,
		Width:           r.transcriptWidth(),
		RailWidth:       r.railW(),
		Expanded:        r.expanded,
		Reveal:          r.revealKey,
		RevealChars:     r.revealChars,
		Flash:           r.flashKey,
		Frame:           r.frame,
		BudgetShown:     r.budgetShownNow(now),
		ConfigBudget:    r.cfg.Budget,
		MaxTurns:        r.cfg.MaxTurns,
		Auto:            r.cfg.Auto,
		CoverageProfile: r.cfg.CoverageProfile,
		StopWhenDone:    r.cfg.StopWhenDone,
		Now:             now,
		Echoes:          r.allEchoes(),
		Compact:         r.compact,
		RailSel:         r.railSel,
		RailCollapsed:   r.collapsedAgents,
		Hover:           r.hoverID,
		Replay:          r.replayLabel(),
		Settled:         r.replay && !r.liveTail,
	}
}

func (r *runScreen) transcriptWidth() int {
	if r.railOverlay {
		return r.w
	}
	if r.w >= railMinScreen {
		return r.w - r.railW() - 3
	}
	return r.w
}

// cutToken splits off the first whitespace-delimited token and drops only the
// separator run after it: the rest is exactly what the operator typed.
func cutToken(s string) (tok, rest string) {
	s = strings.TrimLeft(s, " \t\r\n")
	if i := strings.IndexAny(s, " \t\r\n"); i >= 0 {
		return s[:i], strings.TrimLeft(s[i:], " \t\r\n")
	}
	return s, ""
}

// parseBtw splits "/btw @agent message". The @ is mandatory: without it a typo
// like "/btw reocn check X" would broadcast "reocn check X" to the lead. Unknown
// names are refused with the live roster. A bare "@agent" with no message is
// the chat-switch shorthand (the autocomplete's insert relies on it).
func parseBtw(args string, roster []string) (string, string, error) {
	tok, rest := cutToken(args)
	if !strings.HasPrefix(tok, "@") || tok == "@" {
		return "", "", fmt.Errorf("usage: /btw @agent message")
	}
	name := strings.TrimPrefix(tok, "@")
	if name != "lead" && !slices.Contains(roster, name) {
		names := strings.Join(append([]string{"lead"}, roster...), ", ")
		return "", "", fmt.Errorf("no agent %q · live: %s", name, names)
	}
	return name, strings.TrimRight(rest, " \t\r\n"), nil
}

// parseSteer splits "/steer [!|--interrupt] <agent> <text>": the optional
// leading flag asks the worker steer to preempt its current turn at the next
// safe point instead of waiting for it to end (only set when that flag is
// literally present — REQUIRED #2's "only if trivial" bar). Unlike /btw there
// is no lead fallback: both agent and text are required, and "lead" is
// refused — the ordinary prompt is the lead steer. The text keeps its
// newlines and indentation exactly.
func parseSteer(args string) (agent, text string, interrupt bool, err error) {
	tok, rest := cutToken(args)
	if tok == "!" || tok == "--interrupt" {
		interrupt = true
		tok, rest = cutToken(rest)
	}
	agent = strings.TrimPrefix(tok, "@")
	text = strings.TrimRight(rest, " \t\r\n")
	if agent == "" || text == "" {
		return "", "", false, fmt.Errorf("usage: /steer [!|--interrupt] <agent> <text>")
	}
	if agent == "lead" {
		return "", "", false, fmt.Errorf("/steer targets a worker · the prompt box (or /btw with no agent) steers the lead")
	}
	return agent, text, interrupt, nil
}

// expandFindingMentions inlines every vuln-NNNN reference the outgoing
// instruction carries: worker histories are isolated, so "look at vuln-0003
// again" is opaque to everyone but the agent that recorded it. Each mention
// gains a one-line context block with title, severity and agent.
func expandFindingMentions(text string, findings []Finding) string {
	var mentionRe = regexp.MustCompile(`\bvuln-\d{4}\b`)
	hits := mentionRe.FindAllString(text, -1)
	if len(hits) == 0 || len(findings) == 0 {
		return text
	}
	byID := make(map[string]Finding, len(findings))
	for _, f := range findings {
		byID[f.ID] = f
	}
	var ctx []string
	seen := map[string]bool{}
	for _, id := range hits {
		f, ok := byID[id]
		if !ok || seen[id] {
			continue
		}
		seen[id] = true
		line := fmt.Sprintf("[%s] %s · %s · recorded by %s", f.ID, strings.ToUpper(f.Severity), f.Title, f.Agent)
		if f.CVSSScore != nil {
			line = fmt.Sprintf("[%s] %s · %s · cvss %.1f · recorded by %s", f.ID, strings.ToUpper(f.Severity), f.Title, *f.CVSSScore, f.Agent)
		}
		ctx = append(ctx, line)
	}
	if len(ctx) == 0 {
		return text
	}
	return text + "\n\n[finding context]\n" + strings.Join(ctx, "\n")
}
