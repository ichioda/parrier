package tui

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"charm.land/bubbles/v2/viewport"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"parrier/internal/events"
)

// Phase 2b render layer: Snapshot values -> styled lines. Everything here is a
// pure function of (Snapshot, renderOpts, theme) so the transcript can be
// asserted headless: no cursor, no clock of its own, no hidden state.
//
// Visual grammar, one row each (docs/TRANSCRIPT.md):
//   header    `● target      model · $0.21 / $10.00 ── 2% · 29/150t · 6.0k`
//             (status word shown only when not live: `● paused  target`).
//   assistant `◉ lead` in the agent color, wrapped body, blank gap. Thoughts
//             collapse to `  · <preview…>` and expand to `  ▾ thought`. The ▎
//             rail is drawn by the viewport gutter from the row's lane metadata.
//   operator  `❯ you` header (right-aligned delivery dot) + aligned body on an
//             accent rail, so a directive never reads as agent speech.
//   tool      `  ✓ run  nmap -sV 10.0.0.1        4.2s` collapsed, `  ⠋ … 7.0s`
//             active, or a tree-connected `▾` KV/result block on demand. No rail.
//   finding   2-line `▌ ▲ CRITICAL` / `▌ title` card (1-line compact): colored
//             border cell + badge text, never a filled card.
//   rail      `agents` + agent rows + detail tabs, 34/40 cols.
//
// Control notices, engine noise and lifecycle lines are NOT transcript rows at
// all (slice 2, the operator's binding rule): the walk below routes every
// lane-system entry to the status ticker and the `!` drawer, and dropSystemRows
// guarantees no such row can reach the chat even if a future path forgets.

const (
	railWidth     = 40
	railMinScreen = 100
	revealStep    = 3  // characters revealed per animation frame
	barCells      = 10 // inline budget meter width in cells
	expandJSONCap = 40 // expanded raw fold bound, per spec
	toolArgWidth  = 80 // command truncation in the expanded KV row
	resultLines   = 3  // summary lines shown in the expanded result panel

	// The rail gutter is exactly two cells on every row: one glyph and one
	// space, or two spaces where a lane carries no rail. The viewport measures
	// the gutter from an empty context, so an inconsistent width would wrap
	// every row.
	railGlyph   = "▎"
	gutterCells = 2 // the rail column: one glyph + one space
	gutterBlank = "  "

	// Sequence grouping: a run of settled calls of one tool shorter than this
	// keeps its own rows, and one group never grows past the display cap.
	minGroup = 3
	maxGroup = 99
)

// Echo is one operator instruction the TUI sent to the child. The engine does
// not echo instructions back, so the transcript carries them from here — seq is
// the event sequence number at send time, i.e. where the block belongs.
//
// Delivered is the delivery dot: the engine's instruction_delivered count for
// the target covers this echo (see runScreen.track).
type Echo struct {
	Seq  uint64
	At   time.Time
	Text string
	// Agent is the instruction's target: "" = the whole run (global), a name
	// = that agent's chat. The echo renders inside that agent's filtered view
	// only, with the target named in the header.
	Agent     string
	Delivered bool
	// Decision is the request id when this echo answers a decision rather than
	// steers an agent; such echoes take no instruction_delivered slot.
	Decision string
}

// Lane is the row family of one transcript line. The viewport gutter draws the
// rail from it, and the noise policy keys off it: only operator and assistant
// rows carry a rail. The chat lanes are operator/assistant/finding/tool/
// activity/card; LaneSystem is the machinery lane, and no row that carries it
// survives the render (see dropSystemRows) — its content goes to the ticker.
type Lane string

const (
	LaneOperator  Lane = "operator"
	LaneAssistant Lane = "assistant"
	LaneFinding   Lane = "finding"
	LaneTool      Lane = "tool"
	LaneActivity  Lane = "activity"
	LaneCard      Lane = "card"   // the FINISHED summary: chrome, but not noise
	LaneSystem    Lane = "system" // evicted from the chat, always
)

// Line is one rendered transcript row: raw text plus the metadata the viewport
// gutter needs. The viewport receives text lines and this metadata as parallel
// slices — presentation lives in the hooks (LeftGutterFunc), not in the string.
type Line struct {
	Text string
	Key  string // expansion key ("" when the row is not toggleable)

	Lane     Lane
	Agent    string    // engine agent name ("" on chrome rows)
	Kind     AgentKind // agent family: picks the rail color
	Turn     string    // turn id: every row of one message shares it
	Group    string    // tool-group id on grouped rows and their members
	Tool     string    // tool identity on LaneTool rows
	Expanded bool      // row sits inside an expanded fold
}

// transcriptGutter is the spec's ▎ rail, drawn by the viewport so it survives
// soft wrapping and horizontal scrolling. ctx.Soft marks a soft-wrapped
// continuation row, which wears the same color, dimmed.
func transcriptGutter(th theme, meta []Line) viewport.GutterFunc {
	return func(ctx viewport.GutterContext) string {
		return railCell(th, meta, ctx.Index, ctx.Soft)
	}
}

// railCell is one row's two-cell gutter. Only chat lanes carry a rail: tool,
// activity, finding and system rows are already shaped by their own glyphs and
// borders, and a second guide would only add noise.
func railCell(th theme, meta []Line, i int, soft bool) string {
	if i < 0 || i >= len(meta) {
		return gutterBlank
	}
	switch l := meta[i]; l.Lane {
	case LaneAssistant:
		style := agentStyle(th, l.Kind)
		if soft || !turnStart(meta, i) {
			return style.Faint(true).Render(railGlyph) + " "
		}
		return style.Bold(true).Render(railGlyph) + " "
	case LaneOperator:
		return th.styleLead.Bold(true).Render(railGlyph) + " "
	}
	return gutterBlank
}

// turnStart reports whether row i opens its turn: the header line of an
// assistant message, or the header of an operator echo.
func turnStart(meta []Line, i int) bool {
	if meta[i].Turn == "" {
		return false
	}
	return i == 0 || meta[i-1].Turn != meta[i].Turn
}

// renderOpts is everything the render layer needs beyond the snapshot itself.
type renderOpts struct {
	Width int
	// ViewAgent is the stream key of the per-agent chat: empty = the global
	// merged view, a name = that agent's stream (messages, its tool calls,
	// echoes aimed at it). Lines still carry per-agent lane metadata either way.
	ViewAgent string

	Expanded        map[string]bool
	Reveal          string // item key of the message currently typing out
	RevealChars     int
	Flash           string  // item key of the finding flashing this cycle
	Frame           int     // animation frame counter: spinner glyph + status pulse
	BudgetShown     float64 // animated cost value for the bar
	ConfigBudget    float64
	MaxTurns        int
	Auto            bool   // child runs headless: no approvals/decisions
	CoverageProfile string // "" or "light": no badge; anything else: cov:<name> badge
	StopWhenDone    bool   // the run ends when its task is done: "stops when done" header badge
	Now             time.Time
	Echoes          []Echo
	// Compact is the ctrl+t density: no durations, no role in the header, and a
	// grouped tool run reduced to its glyph.
	Compact bool

	// RailWidth overrides railWidth when positive (responsive 34 vs 40 cols).
	RailWidth int

	// RailSel is the selected rail row (-1 = none). The rail has no focus stop:
	// a selection comes from a click or a wheel and expands inline.
	RailSel int

	// RailCollapsed names the rail-tree parents whose subtrees are folded.
	// Render-layer hiding only: Snapshot.Agents never reorders (birth order
	// is the contract), collapsed rows simply draw no lines.
	RailCollapsed map[string]bool

	// Hover is the hit id the pointer is over (see hits.go). Renderers style
	// the matching clickable row — underline, foreground-only (§7). Inputs
	// (prompt box, filter fields) never style on it.
	Hover string

	// Replay tags a read-only replay screen so a finished card or header can
	// never be mistaken for a live run ("" on a live run).
	Replay string
	// Settled means no live process is behind this screen (a replay that is not
	// tailing): nothing is thinking, and a last-status "live" is stale news.
	Settled bool

	// memo, when set, reuses the lines of blocks that have not changed since
	// the last render (see blockMemo). nil renders every block.
	memo *blockMemo
}

func (o renderOpts) railW() int {
	if o.RailWidth > 0 {
		return o.RailWidth
	}
	return railWidth
}

// railWidthFor returns the responsive rail width for the terminal width.
func railWidthFor(screenW int) int {
	if screenW < 126 {
		return 34
	}
	return railWidth
}

// revealText cuts s to n runes; n<=0 means "fully revealed".
func revealText(s string, n int) string {
	if n <= 0 {
		return s
	}
	r := []rune(s)
	if n >= len(r) {
		return s
	}
	return string(r[:n])
}

// wrapBody wraps one block of text to the transcript width.
func wrapBody(s string, width int) []string {
	s = strings.TrimRight(maskSecrets(s), "\n")
	if s == "" {
		return nil
	}
	return strings.Split(ansi.Wrap(s, max(width, 8), ""), "\n")
}

func kindGlyph(k AgentKind) string {
	switch k {
	case KindLead:
		return "◉"
	case KindReviewer:
		return "⚖"
	case KindSystem:
		return "⌁"
	}
	return "◷"
}

// isSystemAgent reports the engine/control pseudo-agents, whose messages are
// notices, not speech.
func isSystemAgent(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "engine", "control", "system":
		return true
	}
	return false
}

// displayName keeps the engine's own name (lead, recon, reviewer…) and never
// renders an empty cell.
func displayName(name string) string {
	if n := strings.TrimSpace(name); n != "" {
		return n
	}
	return "engine"
}

// agentStyle maps an agent family onto the palette: lead accent, reviewer
// green, worker family magenta, system dim.
func agentStyle(th theme, kind AgentKind) lipgloss.Style {
	switch kind {
	case KindLead:
		return th.styleLead
	case KindReviewer:
		return th.styleReviewer
	case KindSystem:
		return th.dim
	}
	return th.styleWorker
}

// echoItem folds one operator echo into a stream as a transcript entry: a
// message the TUI itself sent, carrying the delivery dot.
func echoItem(e Echo) TimelineItem {
	return TimelineItem{
		Kind: ItemMessage, Key: fmt.Sprintf("e%d", e.Seq), Seq: e.Seq, At: e.At,
		Agent: e.Agent, Text: e.Text, Echo: true, Delivered: e.Delivered,
	}
}

// chatBlock is one visual block of the transcript: one turn of one agent — a
// header, at most one message, and the tool calls that followed it under that
// header. Blocks are the spacing unit: exactly one blank line between blocks,
// none inside. An operator echo, a finding and an agent switch each start a
// new block.
type chatBlock struct {
	agent string
	kind  AgentKind
	op    bool           // operator echo block (single item)
	items []TimelineItem // one message (or none) + its tool calls, or one finding
	// thought and message are the owner's streamed partial (Snapshot.Partials):
	// the live tail of the block. Never memoized: see blockSig.
	thought string
	message string
}

// hasTail reports whether the block ends in a streamed partial.
func (b chatBlock) hasTail() bool { return b.thought != "" || b.message != "" }

// withPartialTail hangs the owner's streamed partial on the transcript: as the
// tail of its current block, or as a block of its own when the last block is
// someone else's. The same rules as the complete messages apply: the owner's
// stream only, never a system agent, and nothing on a finished or settled run.
// blocks may be the segmentation cache's slice, so it is copied, never edited.
func withPartialTail(blocks []chatBlock, snap Snapshot, owner string, opt renderOpts) []chatBlock {
	p, ok := snap.Partials[owner]
	if !ok || owner == "" || snap.Finished || opt.Settled || isSystemAgent(owner) {
		return blocks
	}
	kind := agentKindOf(snap, owner)
	if kind == KindSystem {
		return blocks
	}
	n := len(blocks)
	if n > 0 && blocks[n-1].agent == owner && !blocks[n-1].op && blocks[n-1].items[0].Kind != ItemFinding {
		out := append([]chatBlock(nil), blocks...)
		out[n-1].thought, out[n-1].message = p.Thought, p.Message
		return out
	}
	return append(blocks[:n:n], chatBlock{agent: owner, kind: kind, thought: p.Thought, message: p.Message})
}

// blocksCache memoizes the segmentation per (view, content version) — the
// logoRenders pattern: one entry, re-keyed when the content changes, so a
// quiet frame rebuilds nothing. The key is a hash over exactly what
// segmentation reads (kind/agent/echo per item), because timeline keys restart
// at t0 in every EventState and would otherwise alias across runs. It holds
// segment boundaries only; the styled lines are built per frame from fresh
// spinner/expand state.
var blocksCache struct {
	key    string
	agent  string
	blocks []chatBlock
}

// streamBlocks returns the block segmentation of view, cached per content
// version. The delivered-dot count joins the key because echo items carry it.
func streamBlocks(view []TimelineItem, snap Snapshot, agent string, echoes []Echo) []chatBlock {
	h := fnv.New64a()
	delivered := 0
	for _, e := range echoes {
		if e.Delivered {
			delivered++
		}
	}
	fmt.Fprintf(h, "%d|%s|%d|%d|", snap.StateID, agent, len(view), delivered)
	for _, it := range view {
		fmt.Fprintf(h, "%s\x00%s\x00%s\x00%v;", it.Kind, it.Key, it.Agent, it.Echo)
	}
	key := strconv.FormatUint(h.Sum64(), 10)
	if blocksCache.key == key && blocksCache.agent == agent {
		return blocksCache.blocks
	}
	blocksCache.key, blocksCache.agent = key, agent
	blocksCache.blocks = buildBlocks(view, snap)
	return blocksCache.blocks
}

// buildBlocks segments one stream into chat blocks. A message (or echo, or
// finding) opens a block; the same agent's following tool calls join it; a
// different agent, an echo or a finding starts a new one. An orphan result —
// a settled tool row with no agent — belongs to nobody, so it joins whatever
// block is open (or opens a headerless one) instead of inventing an owner.
// System items — machinery — never become blocks (ticker/drawer owns those).
func buildBlocks(view []TimelineItem, snap Snapshot) []chatBlock {
	var out []chatBlock
	var cur *chatBlock
	flush := func() {
		if cur != nil && len(cur.items) > 0 {
			out = append(out, *cur)
		}
		cur = nil
	}
	for _, it := range view {
		kind := agentKindOf(snap, it.Agent)
		if systemItem(it, kind) {
			flush() // the ticker/drawer owns it; a block never bridges it
			continue
		}
		switch it.Kind {
		case ItemMessage, ItemFinding, ItemThought:
			// The answer that follows its own thought is the same turn.
			if it.Kind == ItemMessage && !it.Echo && cur != nil && !cur.op && cur.agent == it.Agent &&
				cur.items[len(cur.items)-1].Kind == ItemThought {
				cur.items = append(cur.items, it)
				continue
			}
			flush()
			cur = &chatBlock{agent: it.Agent, kind: kind, op: it.Echo, items: []TimelineItem{it}}
		case ItemTool:
			if cur == nil || cur.op || (it.Agent != "" && cur.agent != it.Agent) {
				flush()
				cur = &chatBlock{agent: it.Agent, kind: kind}
			}
			cur.items = append(cur.items, it)
		default: // ItemNotice: lifecycle machinery, never a block
			flush()
		}
	}
	flush()
	return out
}

// renderTranscript builds the transcript from the VIEWED stream: the global
// merge or one agent's chat, segmented into blocks, one blank line between
// different speakers (and a dim hairline without a repeated header for
// consecutive turns of the same speaker). Thinking lives in the status line
// above the composer so it never duplicates or shifts scroll height.
func renderTranscript(snap Snapshot, th theme, opt renderOpts) []Line {
	width := max(opt.Width, 16)
	// The viewport gutter owns the left two cells of every row, so the text
	// budget is two cells narrower than the transcript.
	contentW := max(width-gutterCells, 10)
	spin := spinFrame(opt.Frame)

	// Two views. The lead's chat (default): the lead's conversation plus the
	// run's findings. An agent chat (opt.ViewAgent): that agent's conversation
	// ONLY — messages, echoes aimed at it, and its tool calls.
	owner := leadName(snap)
	agentChat := opt.ViewAgent != "" && opt.ViewAgent != owner
	if agentChat {
		owner = opt.ViewAgent
	}
	view := snap.Stream(owner, opt.Echoes)
	blocks := withPartialTail(streamBlocks(view, snap, owner, opt.Echoes), snap, owner, opt)

	done := make(map[string]CompletedCall, len(snap.Complete))
	for _, c := range snap.Complete {
		if c.CallID != "" {
			done[c.CallID] = c
		}
	}
	open := make(map[string]ToolCall, len(snap.InFlight))
	for _, c := range snap.InFlight {
		open[c.CallID] = c
	}

	var next map[string][]Line
	expanded := ""
	if opt.memo != nil {
		next = make(map[string][]Line, len(blocks))
		expanded = expandedKey(opt.Expanded)
	}
	out := make([]Line, 0, len(view)+4)
	for i, b := range blocks {
		suppressHeader := i > 0 && hasSpeakerHeader(b) && hasSpeakerHeader(blocks[i-1]) && blocks[i-1].agent == b.agent
		var bl []Line
		if opt.memo == nil {
			bl = blockLines(b, snap, th, opt, done, open, spin, contentW, suppressHeader)
		} else {
			sig, live := blockSig(b, snap, opt, done, open, contentW, expanded, suppressHeader)
			var ok bool
			bl, ok = opt.memo.lines[sig]
			if live || !ok {
				bl = clampLines(blockLines(b, snap, th, opt, done, open, spin, contentW, suppressHeader), contentW)
			}
			if !live {
				next[sig] = bl
			}
		}
		if len(bl) == 0 {
			continue
		}
		if len(out) > 0 {
			out = append(out, Line{Text: ""}) // the invariant: one blank between blocks
		}
		out = append(out, bl...)
	}
	if opt.memo != nil {
		opt.memo.lines = next // only blocks still on screen survive: no growth
	}

	for len(out) > 0 && out[len(out)-1].Text == "" {
		out = out[:len(out)-1]
	}
	return dropSystemRows(out)
}

// hasSpeakerHeader reports whether b renders an agent speaker header when not suppressed.
func hasSpeakerHeader(b chatBlock) bool {
	if b.op || b.agent == "" {
		return false
	}
	if len(b.items) > 0 && b.items[0].Kind == ItemFinding {
		return false
	}
	return len(b.items) > 0 || b.hasTail()
}

// blockMemo keeps the rendered lines of every block that is not animating, so
// a live frame re-renders only the block with a running call (or a message
// typing out) instead of re-wrapping the whole run. Keyed by blockSig.
type blockMemo struct {
	lines map[string][]Line
}

// blockSig is a fingerprint of everything blockLines reads for one block: its
// items, header suppression, density, width, open folds, and each call's
// settle state. live is true when the block animates: it must render every
// frame.
func blockSig(b chatBlock, snap Snapshot, opt renderOpts, done map[string]CompletedCall, open map[string]ToolCall, contentW int, expanded string, suppressHeader bool) (sig string, live bool) {
	settled := snap.Finished || opt.Settled
	var sb strings.Builder
	fmt.Fprintf(&sb, "%d|%s|%s|%v|%v|%v|%v|%d|%s|", snap.StateID, b.agent, b.kind, b.op, suppressHeader, opt.Compact, settled, contentW, expanded)
	for _, it := range b.items {
		sb.WriteString(it.Key)
		if it.Delivered {
			sb.WriteByte('d')
		}
		if it.CallID != "" {
			if _, running := open[it.CallID]; running && !settled {
				live = true
			}
			if c, ok := done[it.CallID]; ok {
				fmt.Fprintf(&sb, "=%v", c.OK)
			}
		}
		if it.Key != "" && (opt.Reveal == it.Key || opt.Flash == it.Key) {
			live = true
		}
		sb.WriteByte(0)
	}
	if b.hasTail() {
		live = true
	}
	return sb.String(), live
}

// clampLines hard-wraps any line wider than w. Renderers wrap their own text,
// so this is a safety net for the viewport, which no longer soft-wraps (soft
// wrapping re-measured every line of the run on every frame).
func clampLines(lines []Line, w int) []Line {
	for i := 0; i < len(lines); i++ {
		if ansi.StringWidth(lines[i].Text) <= w {
			continue
		}
		parts := strings.Split(ansi.Hardwrap(lines[i].Text, w, true), "\n")
		wrapped := make([]Line, len(parts))
		for j, p := range parts {
			wrapped[j] = lines[i]
			wrapped[j].Text = p
		}
		lines = append(lines[:i], append(wrapped, lines[i+1:]...)...)
		i += len(parts) - 1
	}
	return lines
}

// blockLines renders one chat block: the agent header (unless suppressed on
// consecutive turns of the same speaker), then the message body and its tool
// rows underneath. A finding-only block and an ownerless (orphan) block are
// headerless: the card and the row already say what they are.
func blockLines(b chatBlock, snap Snapshot, th theme, opt renderOpts, done map[string]CompletedCall, open map[string]ToolCall, spin string, contentW int, suppressHeader bool) []Line {
	if b.op { // the operator's own echo: one item, its own header and rail
		return echoBlock(th, b.items[0], contentW)
	}
	if len(b.items) == 0 && !b.hasTail() {
		return nil
	}
	if b.agent == "" || (len(b.items) > 0 && b.items[0].Kind == ItemFinding) {
		return b.itemLines(snap, th, opt, done, open, spin, contentW, "")
	}

	// The header names the agent for the whole block; its turn id is the first
	// item's key, so the gutter draws the rail bold here and nowhere else. A
	// block that is only a streamed tail has no item: it gets its own id.
	turn := ""
	if len(b.items) > 0 {
		turn = b.items[0].Key
	} else {
		turn = "partial:" + b.agent
	}
	if suppressHeader {
		return b.itemLines(snap, th, opt, done, open, spin, contentW, turn)
	}
	head := agentStyle(th, b.kind).Render(kindGlyph(b.kind)+" ") +
		agentStyle(th, b.kind).Bold(true).Render(displayName(b.agent))
	out := []Line{{Text: ansi.Truncate(head, contentW, "…"), Lane: LaneAssistant, Agent: b.agent, Kind: b.kind, Turn: turn}}
	return append(out, b.itemLines(snap, th, opt, done, open, spin, contentW, turn)...)
}

const thoughtKeyPrefix = "th:"

// thoughtPreview returns the first sentence (or whitespace-collapsed preview)
// of a settled thought, redacted and truncated to room cells.
func thoughtPreview(s string, room int) string {
	flat := strings.Join(strings.Fields(maskSecrets(s)), " ")
	if flat == "" || room <= 0 {
		return ""
	}
	for _, sep := range []string{". ", "? ", "! "} {
		if i := strings.Index(flat, sep); i >= 12 && i+1 <= room {
			return flat[:i+1]
		}
	}
	return ansi.Truncate(flat, room, "…")
}

// settledThoughtLines renders a settled ItemThought as a whisper-quiet 1-line
// summary (`  · <preview…>` with right-aligned `<N>L ⌄` or `⌄`) by default,
// or an expanded tree block (`  ▾ thought ... ⌃` + `  │ ` / `  ╰ ` dim-italic
// lines) on toggle. Rows sit in LaneTool so they do not draw the assistant `▎`
// rail.
func settledThoughtLines(th theme, it TimelineItem, kind AgentKind, opt renderOpts, contentW int) []Line {
	wrapped := wrapBody(it.Text, max(contentW-4, 8))
	if len(wrapped) == 0 {
		return nil
	}
	foldKey := ""
	if it.Key != "" {
		foldKey = thoughtKeyPrefix + it.Key
	}
	if foldKey == "" || !opt.Expanded[foldKey] {
		rightText := "⌄"
		if len(wrapped) > 1 {
			rightText = fmt.Sprintf("%dL ⌄", len(wrapped))
		}
		right := th.dim.Render(rightText)
		const bulletW = 4 // "  · "
		room := contentW - bulletW - ansi.StringWidth(right) - 2
		left := th.dimItalic.Render("  ·")
		if room >= 1 {
			if preview := thoughtPreview(it.Text, room); preview != "" {
				left = th.dimItalic.Render("  · " + preview)
			}
		}
		return []Line{{
			Text:  alignRow(left, right, contentW, "  "),
			Key:   foldKey,
			Lane:  LaneTool,
			Agent: it.Agent,
			Kind:  kind,
		}}
	}

	out := make([]Line, 0, len(wrapped)+1)
	out = append(out, Line{
		Text:     alignRow(th.dim.Render("  ▾ thought"), th.dim.Render("⌃"), contentW, "  "),
		Key:      foldKey,
		Lane:     LaneTool,
		Agent:    it.Agent,
		Kind:     kind,
		Expanded: true,
	})
	pipe := th.border.Render("  │ ")
	end := th.border.Render("  ╰ ")
	for i, l := range wrapped {
		prefix := pipe
		if i == len(wrapped)-1 {
			prefix = end
		}
		out = append(out, Line{
			Text:     ansi.Truncate(prefix+th.dimItalic.Render(l), contentW, "…"),
			Lane:     LaneTool,
			Agent:    it.Agent,
			Kind:     kind,
			Expanded: true,
		})
	}
	return out
}

// thoughtLines renders a live streaming reasoning tail prefixed with ` ┊ ` so
// active thinking stays visible in real time before collapsing once settled.
func thoughtLines(th theme, text, agent string, kind AgentKind, contentW int) []Line {
	wrapped := wrapBody(text, max(contentW-3, 8))
	if len(wrapped) == 0 {
		return nil
	}
	prefix := th.border.Render(" ┊ ")
	out := make([]Line, len(wrapped))
	for i, l := range wrapped {
		out[i] = Line{
			Text:  ansi.Truncate(prefix+th.dimItalic.Render(l), contentW, "…"),
			Lane:  LaneTool,
			Agent: agent,
			Kind:  kind,
		}
	}
	return out
}

// itemLines renders a block's items (message body, thought, tool rows, finding
// card) and inserts a blank row whenever transitioning between non-tool content
// and a tool block so tool rows never collide directly against text.
func (b chatBlock) itemLines(snap Snapshot, th theme, opt renderOpts, done map[string]CompletedCall, open map[string]ToolCall, spin string, contentW int, turn string) []Line {
	var out []Line
	lastIsTool := false
	appendGroup := func(isTool bool, lines []Line) {
		if len(lines) == 0 {
			return
		}
		if len(out) > 0 && lastIsTool != isTool {
			out = append(out, Line{Text: ""})
		}
		out = append(out, lines...)
		lastIsTool = isTool
	}

	for i := 0; i < len(b.items); i++ {
		it := b.items[i]
		switch it.Kind {
		case ItemMessage:
			body := it.Text
			if opt.Reveal == it.Key {
				body = revealText(body, opt.RevealChars)
			}
			var msgLines []Line
			for _, l := range mdBody(body, contentW, th.dark, opt.Reveal != it.Key) {
				msgLines = append(msgLines, Line{Text: l, Lane: LaneAssistant, Agent: b.agent, Kind: b.kind, Turn: turn})
			}
			appendGroup(false, msgLines)

		case ItemThought:
			// Settled reasoning trace: collapsed 1-line summary by default,
			// expandable on toggle.
			appendGroup(false, settledThoughtLines(th, it, b.kind, opt, contentW))

		case ItemTool:
			// N>=3 consecutive settled calls of one tool are one row; a shorter
			// run, an in-flight call and an orphan result keep their own line.
			if members := toolRun(b.items, i, done); members != nil {
				appendGroup(true, groupLines(th, members, done, b.kind, opt, contentW))
				i += len(members) - 1
				continue
			}
			appendGroup(true, toolLines(th, it, b.kind, done, open, opt, spin, snap.Finished || opt.Settled, contentW))

		case ItemFinding:
			// A row with no key can never be "the flashing one": two empty
			// strings must not read as a match.
			flash := it.Key != "" && opt.Flash == it.Key
			appendGroup(false, findingCard(th, it, b.kind, contentW, flash, opt.Compact))
		}
	}

	// The live tail: the streamed partial, styled as the final item will be.
	// Reasoning comes first, as it does in the model's own order.
	appendGroup(false, thoughtLines(th, b.thought, b.agent, b.kind, contentW))
	var tailMsg []Line
	for _, l := range mdBody(b.message, contentW, th.dark, false) {
		tailMsg = append(tailMsg, Line{Text: l, Lane: LaneAssistant, Agent: b.agent, Kind: b.kind, Turn: turn})
	}
	appendGroup(false, tailMsg)
	return out
}

// dropSystemRows is the binding rule as code: no lane-system row may be a chat
// line. The walk above already routes notices and system speech away from the
// transcript, so this is the structural guarantee, not the mechanism.
func dropSystemRows(ls []Line) []Line {
	kept := ls[:0]
	for _, l := range ls {
		if l.Lane != LaneSystem {
			kept = append(kept, l)
		}
	}
	return kept
}

// toolRun is the sequence-group scan: how many consecutive settled calls of the
// same tool start at i, if that run is long enough to be collapsed. Only calls
// that resolved to a CompletedCall join a group — an active call is never folded
// away, and an orphan result keeps its honest "(orphan result)" row.
func toolRun(tl []TimelineItem, i int, done map[string]CompletedCall) []TimelineItem {
	if _, ok := groupableCall(tl[i], done); !ok {
		return nil
	}
	name := tl[i].Tool
	n := 1
	for n < maxGroup && i+n < len(tl) {
		if _, ok := groupableCall(tl[i+n], done); !ok || tl[i+n].Tool != name {
			break
		}
		n++
	}
	if n < minGroup {
		return nil
	}
	return tl[i : i+n]
}

// groupableCall reports whether one row can join (or open) a sequence group.
func groupableCall(it TimelineItem, done map[string]CompletedCall) (CompletedCall, bool) {
	if it.Kind != ItemTool || it.Settled || it.CallID == "" {
		return CompletedCall{}, false
	}
	c, ok := done[it.CallID]
	return c, ok
}

// alignRow places left on the left and right flush-right across width using
// ansi.StringWidth padding. When fewer than two cells separate them, it joins
// with tightSep (truncating left when room permits so right stays visible) and
// clamps the result to width.
func alignRow(left, right string, width int, tightSep string) string {
	if right == "" {
		return ansi.Truncate(left, width, "…")
	}
	lw, rw := ansi.StringWidth(left), ansi.StringWidth(right)
	if lw+2+rw <= width {
		return left + strings.Repeat(" ", width-lw-rw) + right
	}
	sepW := ansi.StringWidth(tightSep)
	if maxLeft := width - sepW - rw; maxLeft >= 6 {
		return ansi.Truncate(left, maxLeft, "…") + tightSep + right
	}
	return ansi.Truncate(left+tightSep+right, width, "…")
}

// groupLines is one collapsed sequence: `▸ tool ×N           last ✓ 4.2s ⌄`, and
// on expand the tree-connected per-call list, each member keeping its own key
// so it expands into the slice-1 detail block independently. The group id is
// derived from the first member's timeline key, which never changes as the run
// grows.
func groupLines(th theme, members []TimelineItem, done map[string]CompletedCall, kind AgentKind, opt renderOpts, contentW int) []Line {
	group := "g:" + members[0].Key
	tool := members[0].Tool
	if tool == "" {
		tool = "tool"
	}
	expanded := opt.Expanded[group]

	var text string
	switch {
	case opt.Compact:
		// Density, spec section 6: a grouped run is one glyph. The group key stays
		// on the row, so it is still clickable and still expands.
		text = "  " + th.dim.Render("▸")
	default:
		last := members[len(members)-1]
		c, _ := done[last.CallID]
		tri, chevron := "▸", "⌄"
		if expanded {
			tri, chevron = "▾", "⌃"
		}
		verb, _ := toolPhrase(tool, nil)
		left := "  " + th.dim.Render(tri) + " " + th.body.Bold(true).Render(verb) +
			th.dim.Render(fmt.Sprintf(" ×%d", len(members)))
		right := th.dim.Render("last ") + verdictGlyph(th, c.OK)
		if d := formatDuration(c.Duration); d != "" {
			right += th.dim.Render(" " + d)
		}
		right += th.dim.Render(" " + chevron)
		text = alignRow(left, right, contentW, th.dim.Render(" · "))
	}

	out := []Line{{
		Text: text, Key: group, Lane: LaneTool,
		Tool: tool, Group: group, Agent: members[0].Agent, Kind: kind,
		Expanded: expanded,
	}}
	if !expanded {
		return out
	}
	pipe := th.border.Render("  │")
	end := th.border.Render("  ╰")
	blank := "   "
	memberW := max(contentW-3, 10)
	for j, m := range members {
		isLast := j == len(members)-1
		rows := toolLines(th, m, kind, done, nil, opt, "", true, memberW)
		for k, r := range rows {
			prefix := pipe
			if isLast {
				if k == 0 {
					prefix = end
				} else {
					prefix = blank
				}
			}
			r.Text = ansi.Truncate(prefix+r.Text, contentW, "…")
			r.Group = group
			out = append(out, r)
		}
	}
	return out
}

// agentKindOf resolves the rail color family for a row's agent. A timeline row
// can name an agent the snapshot has not seen yet, so it falls back to the
// identity map rather than rendering plain.
func agentKindOf(snap Snapshot, name string) AgentKind {
	if a := findAgent(snap, name); a != nil {
		return a.Kind
	}
	kind, _ := agentIdentity(name, "")
	return kind
}

// echoBlock is the operator's own instruction: an accent `❯ you` header (with
// the delivery badge right-aligned) and an aligned body on the accent rail, so
// it never reads like agent speech.
func echoBlock(th theme, it TimelineItem, contentW int) []Line {
	left := th.styleLead.Render("❯ ") + th.styleLead.Bold(true).Render("you")
	if it.Agent != "" {
		// The target is part of the line: in the global transcript an aimed
		// instruction names its agent, and in that agent's chat the line is
		// part of the stream the instruction was aimed at.
		left += th.dim.Render(" → ") + th.styleLead.Bold(true).Render(displayName(it.Agent))
	}
	var right string
	if it.Delivered {
		right = th.styleLead.Render("● delivered")
	} else {
		right = th.dim.Render("○ queued")
	}
	out := []Line{{
		Text: alignRow(left, right, contentW, "  "),
		Lane: LaneOperator, Kind: KindLead, Agent: it.Agent, Turn: it.Key,
	}}
	for _, l := range wrapBody(it.Text, max(contentW-2, 8)) {
		out = append(out, Line{Text: "  " + l, Lane: LaneOperator, Kind: KindLead, Agent: it.Agent, Turn: it.Key})
	}
	return out
}

// toolLines renders one tool row in one of the three spec tiers: collapsed
// `▸ run  nmap -sV host      4.2s ✓`, active `⠋ GET  https://…      7.0s`, or
// the tree-connected expanded KV/result block. A row reads as an action — a verb
// and the one argument it acted on (toolphrase.go) — never as the raw API name,
// which the expanded header keeps for debugging.
func toolLines(th theme, it TimelineItem, kind AgentKind, done map[string]CompletedCall, open map[string]ToolCall, opt renderOpts, spin string, settledRun bool, contentW int) []Line {
	var (
		args     map[string]any
		call     ToolCall
		haveCall bool
		settled  bool
		ok       bool
		summary  string
		duration time.Duration
	)

	switch {
	case it.Settled: // orphan result: no call row to describe it
		settled, ok, summary, duration = true, it.OK, it.Summary, it.Duration
	default:
		if c, found := done[it.CallID]; found {
			args, settled, ok, summary, duration = c.Args, true, c.OK, c.Summary, c.Duration
		} else if c, found := open[it.CallID]; found {
			args, call, haveCall = c.Args, c, true
		}
	}

	name := it.Tool
	if name == "" {
		name = "tool"
	}
	row := Line{Lane: LaneTool, Agent: it.Agent, Kind: kind, Tool: name}
	active := !settled
	stalled := active && settledRun // nothing is running behind this screen any more

	// Orphans and calls that never resolved are single honest lines.
	if it.Settled {
		verb, _ := toolPhrase(name, nil)
		text := "  " + verdictGlyph(th, ok) + " " + th.body.Bold(true).Render(verb) + th.dim.Render(" (orphan result)")
		row.Text = ansi.Truncate(text, contentW, "…")
		return []Line{row}
	}
	if active && stalled {
		text := "  " + th.dim.Render("▸") + " " + toolTitle(th, name, args, max(contentW-17, 1)) + th.dim.Render(" · no result")
		row.Text = ansi.Truncate(text, contentW, "…")
		row.Key = it.Key
		return []Line{row}
	}

	expanded := opt.Expanded[it.Key]
	row.Key = it.Key
	row.Expanded = expanded

	var text string
	switch {
	case active:
		// Spinner + action on the left, ticking elapsed right-aligned in dim.
		// Compact omits elapsed and keeps a right-aligned ellipsis.
		elapsed := ""
		if haveCall && !call.StartedAt.IsZero() {
			elapsed = formatDuration(opt.Now.Sub(call.StartedAt))
		}
		right := th.dim.Render("…")
		if !opt.Compact && elapsed != "" {
			right = th.dim.Render(elapsed)
		}
		prefix := "  " + agentStyle(th, kind).Render(spin) + " "
		room := max(contentW-ansi.StringWidth(prefix)-ansi.StringWidth(right)-2, 1)
		left := prefix + toolTitle(th, name, args, room)
		text = alignRow(left, right, contentW, th.dim.Render(" · "))

	case expanded:
		// The expanded header names the owner and the verdict: the tree below
		// carries the arguments, so the row itself stops being an action.
		verb, _ := toolPhrase(name, args)
		left := "  " + th.dim.Render("▾") + " " + th.body.Bold(true).Render(verb) + th.dim.Render(" ("+name+")")
		if it.Agent != "" {
			left += th.dim.Render(" · " + displayName(it.Agent))
		}
		right := verdictGlyph(th, ok)
		if d := formatDuration(duration); d != "" && !opt.Compact {
			right += " " + th.dim.Render(d)
		}
		text = alignRow(left, right, contentW, th.dim.Render(" · "))

	default:
		right := ""
		if d := formatDuration(duration); d != "" && !opt.Compact {
			right = th.dim.Render(d)
		}
		prefix := "  " + verdictGlyph(th, ok) + " "
		reservedRight := ansi.StringWidth(right)
		if reservedRight > 0 {
			reservedRight += 2
		}
		room := max(contentW-ansi.StringWidth(prefix)-reservedRight, 1)
		left := prefix + toolTitle(th, name, args, room)
		text = alignRow(left, right, contentW, th.dim.Render(" · "))
	}

	row.Text = text
	out := []Line{row}
	if expanded {
		out = append(out, expandLines(th, it.Key, args, summary, opt, contentW)...)
	}
	return out
}

// verdictGlyph is the settled ✓/✗ cell.
func verdictGlyph(th theme, ok bool) string {
	if ok {
		return th.styleOK.Render("✓")
	}
	return th.styleErr.Render("✗")
}

// expandLines is the tree-connected expanded tool block: KV argument rows, the
// result panel, then a nested `raw` fold for the full JSON. Argument maps and
// arrays live only in that fold — the KV rows are scalars, so nothing dumps
// JSON inline.
func expandLines(th theme, key string, args map[string]any, summary string, opt renderOpts, contentW int) []Line {
	pipe := th.border.Render("  │ ")
	end := th.border.Render("  ╰ ")
	blank := th.border.Render("    ")
	out := make([]Line, 0, resultLines+4)
	add := func(prefix, text, foldKey string) {
		out = append(out, Line{
			Text: ansi.Truncate(prefix+text, contentW, "…"),
			Key:  foldKey, Lane: LaneTool, Expanded: true,
		})
	}

	for _, kv := range argKVRows(th, args) {
		add(pipe, kv, "")
	}
	if body := strings.TrimSpace(maskSecrets(summary)); body != "" {
		add(pipe, th.dim.Render("── output ──"), "")
		for _, l := range trimTop(body, resultLines) {
			add(pipe, th.body.Render(l), "")
		}
	}

	rawKey := key + ":raw"
	rawOpen := opt.Expanded[rawKey]
	switch {
	case rawOpen:
		add(end, th.dim.Render("raw ⌃"), rawKey)
		for _, l := range rawFold(th, args, summary) {
			add(blank+"  ", l, "")
		}
	default:
		add(end, th.dim.Render("raw ⌄"), rawKey)
	}
	return out
}

// argKVRows is one `key → value` row per scalar argument. Nested maps and arrays
// are deliberately skipped: they belong to the raw fold.
func argKVRows(th theme, args map[string]any) []string {
	keys := make([]string, 0, len(args))
	for k, v := range args {
		if isScalar(v) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		// One redaction path for every argument, like every other row.
		value := maskSecrets(toScalar(args[k]))
		out = append(out, th.dim.Render(k+" → ")+argCell(th, k, value))
	}
	return out
}

// argCell shapes one argument for the KV row: a hook script becomes its size
// and content hash (the whole thing is unreadable inline), a command keeps its
// monospace shape, everything else is the scalar itself.
func argCell(th theme, key, value string) string {
	switch strings.ToLower(key) {
	case "script", "js", "gjs":
		if strings.TrimSpace(value) == "" {
			return th.dim.Render("(empty)")
		}
		sum := sha256.Sum256([]byte(value))
		lines := len(strings.Split(strings.TrimSpace(value), "\n"))
		return th.dim.Render(fmt.Sprintf("JS · %d lines · #%x", lines, sum[:4]))
	case "command", "cmd":
		return th.dim.Render("$ " + firstLine(value, toolArgWidth))
	}
	return ansi.Truncate(strings.ReplaceAll(value, "\n", " ⏎ "), 60, "…")
}

// rawFold is the bounded full-JSON view: dim, one line per record line, keys in
// the accent color and nothing else colored. Masked like every other path.
func rawFold(th theme, args map[string]any, summary string) []string {
	var lines []string
	if len(args) > 0 {
		if data, err := json.MarshalIndent(args, "", "  "); err == nil {
			lines = append(lines, strings.Split(maskSecrets(string(data)), "\n")...)
		}
	}
	if body := strings.TrimSpace(maskSecrets(summary)); body != "" {
		lines = append(lines, strings.Split(body, "\n")...)
	}

	out := make([]string, 0, min(len(lines), expandJSONCap)+1)
	for i, l := range lines {
		if i >= expandJSONCap {
			out = append(out, th.dim.Render(fmt.Sprintf("… %d more lines", len(lines)-expandJSONCap)))
			break
		}
		out = append(out, th.dim.Render(highlightJSONKeys(th, l)))
	}
	return out
}

// trimTop is the first n non-empty lines of a tool result, each trimmed: the
// result panel is a teaser, the raw fold is the record.
func trimTop(s string, n int) []string {
	out := make([]string, 0, n)
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
		if len(out) >= n {
			break
		}
	}
	return out
}

var jsonKeyPattern = regexp.MustCompile(`"([^"]+)":`)

// highlightJSONKeys accents the keys of one JSON line.
func highlightJSONKeys(th theme, line string) string {
	return jsonKeyPattern.ReplaceAllStringFunc(line, func(m string) string {
		return th.styleLead.Render(m)
	})
}

const findingKeyPrefix = "finding:"

// findingCard is a foreground-only finding card: 2-line open-left-border card
// in comfortable mode (header + wrapped title), or 1-line in compact mode.
// Every line carries findingKeyPrefix+FindingID so clicking anywhere on the
// card opens detailModal.
func findingCard(th theme, it TimelineItem, kind AgentKind, contentW int, flash, compact bool) []Line {
	sev := strings.ToLower(strings.TrimSpace(it.Severity))
	if sev == "" {
		sev = "unknown"
	}
	style := severityStyle(th, sev)
	badge := "▲ " + strings.ToUpper(sev)
	title := maskSecrets(it.Text)
	key := ""
	if it.FindingID != "" {
		key = findingKeyPrefix + it.FindingID // enter or a click opens its detail
	}

	if compact {
		var body string
		if flash {
			body = style.Render("▌ " + badge + " · " + ansi.Strip(title))
		} else {
			body = style.Render("▌") + style.Bold(true).Render(" "+badge) +
				th.dim.Render(" · ") + th.body.Bold(true).Render(title)
			if it.Agent != "" && !isSystemAgent(it.Agent) {
				body += th.dim.Render("  " + displayName(it.Agent))
			}
		}
		return []Line{{
			Text: ansi.Truncate(body, contentW, "…"), Key: key,
			Lane: LaneFinding, Agent: it.Agent, Kind: kind,
		}}
	}

	badgeStyle := style.Bold(true)
	agentSt, hintSt, bodySt := th.dim, th.dim, th.body.Bold(true)
	if flash {
		agentSt, hintSt, bodySt = style, style, style.Bold(true)
	}
	left := style.Render("▌") + badgeStyle.Render(" "+badge)
	if it.Agent != "" && !isSystemAgent(it.Agent) {
		left += agentSt.Render(" · " + displayName(it.Agent))
	}
	line1 := ansi.Truncate(left, contentW, "…")
	if it.FindingID != "" {
		hint := hintSt.Render("↗ open")
		lw, rw := ansi.StringWidth(left), ansi.StringWidth(hint)
		if lw+2+rw <= contentW {
			line1 = left + strings.Repeat(" ", contentW-lw-rw) + hint
		}
	}

	out := []Line{{Text: line1, Key: key, Lane: LaneFinding, Agent: it.Agent, Kind: kind}}
	titleLines := wrapBody(ansi.Strip(title), max(contentW-2, 8))
	if len(titleLines) == 0 {
		titleLines = []string{""}
	}
	for _, tl := range titleLines {
		out = append(out, Line{
			Text: ansi.Truncate(style.Render("▌ ")+bodySt.Render(tl), contentW, "…"),
			Key:  key, Lane: LaneFinding, Agent: it.Agent, Kind: kind,
		})
	}
	return out
}

// severityStyle maps a finding severity onto its badge color.
func severityStyle(th theme, sev string) lipgloss.Style {
	if c, ok := th.sevColor[sev]; ok {
		return th.base.Foreground(c)
	}
	return th.dim
}

// renderHeader is the one-row status bar: identity on the left (status dot or
// non-live status, target, optional cov badge) and compact telemetry on the
// right (model · optional cost/bar · Nt · Xk).
func renderHeader(snap Snapshot, th theme, opt renderOpts) []string {
	word, style := statusWord(th, snap, opt)
	status := style.Render(word)
	if opt.Replay != "" {
		if word == "●" {
			status += th.dim.Render(" " + opt.Replay)
		} else {
			status += th.dim.Render(" · " + opt.Replay)
		}
	}

	model := "model · …"
	if snap.Model != "" {
		model = shortModel(snap.Model)
	}

	capUSD := snap.CapUSD
	if capUSD <= 0 {
		capUSD = opt.ConfigBudget
	}
	var cost string
	if capUSD > 0 {
		cost = th.body.Render(formatUSD(opt.BudgetShown)+" / "+formatUSD(capUSD)) + " " + renderBudgetBar(th, opt.BudgetShown, capUSD)
	} else if opt.BudgetShown > 0 {
		cost = th.body.Render(formatUSD(opt.BudgetShown))
	}
	// Total tokens across every agent (input + output). Cached input is a
	// subset of input in both provider adapters, never an extra token pool.
	var totalTokens int64
	for _, a := range snap.Agents {
		totalTokens += a.InputTokens + a.OutputTokens
	}
	tokens := humanTokens(totalTokens)
	turns := fmt.Sprintf("%dt", snap.Turns)
	if opt.MaxTurns > 0 {
		turns = fmt.Sprintf("%d/%dt", snap.Turns, opt.MaxTurns)
	}

	type headerSeg struct {
		text string
		drop int // 0 = never dropped; higher leaves first
	}
	target := strings.TrimSpace(targetOrRun(snap))
	leftSegs := []headerSeg{{status, 0}}
	if target != "" {
		leftSegs = append(leftSegs, headerSeg{th.body.Bold(true).Render(target), 0})
	}
	// The coverage badge rides the header only when it gates something
	// (non-light): same drop tier as the tokens segment, so a narrow row loses
	// it early rather than crowding out status, cost and target.
	if p := strings.TrimSpace(opt.CoverageProfile); p != "" && p != "light" {
		leftSegs = append(leftSegs, headerSeg{th.dim.Render("cov:" + p), 3})
	}

	rightSegs := []headerSeg{{th.body.Render(model), 1}}
	if cost != "" {
		rightSegs = append(rightSegs, headerSeg{cost, 0})
	}
	rightSegs = append(rightSegs,
		headerSeg{th.dim.Render(turns), 2},
		headerSeg{th.dim.Render(tokens), 3},
	)

	// Live runs lead with a compact `● <target>`; non-live runs separate the
	// status word and target with two spaces (`● paused  <target>`).
	statusSep := "  "
	if word == "●" && opt.Replay == "" {
		statusSep = " "
	}
	covSep := th.dim.Render(" · ")
	joinLeft := func(segs []headerSeg) string {
		var b strings.Builder
		wrote := 0
		for _, s := range segs {
			if s.drop < 0 {
				continue
			}
			if wrote > 0 {
				if wrote == 1 && (target != "" || statusSep == " ") {
					b.WriteString(statusSep)
				} else {
					b.WriteString(covSep)
				}
			}
			b.WriteString(s.text)
			wrote++
		}
		return b.String()
	}
	rightSep := th.dim.Render(" · ")
	joinSegs := func(segs []headerSeg, sep string) string {
		parts := make([]string, 0, len(segs))
		for _, s := range segs {
			if s.drop >= 0 {
				parts = append(parts, s.text)
			}
		}
		return strings.Join(parts, sep)
	}

	width := max(opt.Width, 16)
	leftStr, rightStr := joinLeft(leftSegs), joinSegs(rightSegs, rightSep)
	for level := 3; level >= 1 && ansi.StringWidth(leftStr)+2+ansi.StringWidth(rightStr) > width; level-- {
		for i := range leftSegs {
			if leftSegs[i].drop == level {
				leftSegs[i].drop = -1
			}
		}
		for i := range rightSegs {
			if rightSegs[i].drop == level {
				rightSegs[i].drop = -1
			}
		}
		leftStr, rightStr = joinLeft(leftSegs), joinSegs(rightSegs, rightSep)
	}

	lw, rw := ansi.StringWidth(leftStr), ansi.StringWidth(rightStr)
	if lw+2+rw > width && target != "" {
		// Long target names truncate before pushing status or cost off-row.
		if maxTarget := width - ansi.StringWidth(status) - ansi.StringWidth(statusSep) - 2 - rw; maxTarget >= 4 {
			leftSegs[1].text = th.body.Bold(true).Render(ansi.Truncate(target, maxTarget, "…"))
			leftStr = joinLeft(leftSegs)
			lw = ansi.StringWidth(leftStr)
		}
	}
	if lw+2+rw <= width {
		return []string{leftStr + strings.Repeat(" ", width-lw-rw) + rightStr}
	}
	return []string{ansi.Truncate(leftStr+"  "+rightStr, width, "…")}
}

// targetOrRun is the header's identity: the engagement target (what the
// operator actually reads), never the internal run id.
func targetOrRun(snap Snapshot) string {
	if strings.TrimSpace(snap.Target) != "" {
		return snap.Target
	}
	return snap.RunID
}

// formatUSD is the one money format: cents, or four decimals under a cent.
func formatUSD(v float64) string {
	if v > 0 && v < 0.01 {
		return fmt.Sprintf("$%.4f", v)
	}
	return fmt.Sprintf("$%.2f", v)
}

func pluralFindings(n int) string {
	if n == 1 {
		return "1 finding"
	}
	return fmt.Sprintf("%d findings", n)
}

// clock is a thinking clock: formatDuration, never empty.
func clock(d time.Duration) string {
	if s := formatDuration(max(d, 0)); s != "" {
		return s
	}
	return "0s"
}

// renderBudgetBar draws the animated fill colored by spend pressure (<70% calm
// body, 70%–90% warning amber, >90% error crimson) with a dim remainder.
func renderBudgetBar(th theme, shown, capUSD float64) string {
	cells := barCells
	frac := 0.0
	if capUSD > 0 {
		frac = clamp01(shown / capUSD)
	}
	filled := min(int(frac*float64(cells)+0.5), cells)
	fillStyle := th.body
	switch {
	case frac > 0.90:
		fillStyle = th.styleErr
	case frac >= 0.70:
		fillStyle = th.styleWarn
	}
	var bar strings.Builder
	if filled > 0 {
		bar.WriteString(fillStyle.Render(strings.Repeat("━", filled)))
	}
	if cells-filled > 0 {
		bar.WriteString(th.dim.Render(strings.Repeat("─", cells-filled)))
	}
	return bar.String() + th.dim.Render(fmt.Sprintf(" %d%%", int(frac*100+0.5))) // cells+4 wide
}

// activityRow is the one activity format everywhere: `◷ recon thinking 12s`.
func activityRow(th theme, kind AgentKind, agent string, d time.Duration) string {
	return th.dim.Render(fmt.Sprintf("%s %s thinking %s", kindGlyph(kind), displayName(agent), clock(d)))
}

// agentThinking is the scoped activity line for an open agent chat: that
// agent's thinking time, or empty when it is not thinking.
func agentThinking(snap Snapshot, th theme, agent string, now time.Time) string {
	for _, a := range snap.Agents {
		if a.Name != agent || isSystemAgent(agent) {
			continue
		}
		if d, ok := snap.Thinking(agent, now); ok {
			return activityRow(th, a.Kind, agent, d)
		}
	}
	return ""
}

func clamp01(v float64) float64 {
	return min(max(v, 0), 1)
}

// statusWord is the header's state word plus color. live pulses, paused blinks
// amber, terminal states are static one-frame recolors.
func statusWord(th theme, snap Snapshot, opt renderOpts) (string, lipgloss.Style) {
	status := snap.Status
	if snap.Finished && snap.FinishStatus != "" {
		status = snap.FinishStatus
	}
	// The pulse/blink cadence: a twenty-frame beat (~2s at the 100ms tick), so
	// the status word breathes slowly instead of strobing.
	beat := (opt.Frame / 20) % 2

	if opt.Settled && (status == "" || status == events.StatusLive) {
		// A settled replay has no process behind it: the log is the whole story,
		// so "live" would be a lie and an empty log has no status at all.
		if opt.Replay != "" && snap.StartedAt.IsZero() {
			return "● empty log", th.dim
		}
		return "● end of log", th.dim
	}

	switch status {
	case "", events.StatusLive:
		if beat == 0 {
			return "●", th.styleLead
		}
		return "●", th.styleLead.Faint(true)
	case events.StatusPaused, "interrupted":
		word := "● " + status
		if beat == 0 {
			return word, th.styleWarn
		}
		return word, th.styleWarn.Faint(true)
	case "seizing":
		return "● seizing", th.styleWarn
	case events.StatusStopped, "seized", "max_turns", "budget_cap", "text_only_stop":
		return "● " + statusLabel(status), th.styleWarn
	case "completed":
		return "● done", th.styleOK
	case events.StatusExitedErr:
		return "● error", th.styleErr
	}
	return "● " + strings.ReplaceAll(status, "_", " "), th.styleErr
}

// statusLabel is the human spelling of a terminal engine status.
func statusLabel(status string) string {
	switch status {
	case "seizing":
		return "stopping"
	case "seized", events.StatusStopped:
		return "stopped"
	case "max_turns":
		return "turn limit"
	case "budget_cap":
		return "budget reached"
	case "text_only_stop":
		return "text-only stop"
	}
	return strings.ReplaceAll(status, "_", " ")
}

// railLine is one drawn rail row. agent is the snapshot index the row belongs
// to (-1 for rows a click cannot select: header, blank, footer, counters), so
// the row's own clickable cells are recorded from what was drawn. disc is the
// column of the 2-cell disclosure cell (-1 = the row has no subtree to fold).
// CAREFUL: the zero values (agent 0, disc 0) mean the LEAD agent's row and its
// disclosure — inert chrome must set both to -1 or its cells get painted over
// by the lead's click rects.
// segs carries extra click targets inside one row (the tab bar's per-tab
// segments); x is relative to the rail's left edge.
type railLine struct {
	text  string
	agent int
	disc  int
	id    string
	segs  []hitSeg
}

// hitSeg is one clickable slice of a rail row.
type hitSeg struct {
	id   string
	x, w int
}

// renderRail is the right column as plain strings.
func renderRail(snap Snapshot, th theme, opt renderOpts) []string {
	lines := railLines(snap, th, opt)
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = l.text
	}
	return out
}

// railTreeRow is one VISIBLE rail row in tree order: agent is the snapshot
// index, prefix the guide string drawn before the glyph (its width is also
// where a parent's own marker/disclosure sits), disc the column of the 2-cell
// disclosure (-1 for leaves).
type railTreeRow struct {
	agent  int
	prefix string
	disc   int
}

// railTreeRows walks Snapshot.Agents depth-first along ParentID: the lead
// stays the first root, siblings keep their birth order (the never-reorder
// property), and a collapsed parent hides its whole subtree from the RENDER
// only. An agent whose parent is missing, itself, or a system pseudo-agent
// renders as a root — an old log without parent fields stays flat. The depth
// cap keeps a corrupt parent cycle from recursing forever.
// ponytail: depth cap 16; raise if real runs ever nest deeper than that.
func railTreeRows(snap Snapshot, collapsed map[string]bool) []railTreeRow {
	byName := make(map[string]int, len(snap.Agents))
	for i, a := range snap.Agents {
		byName[a.Name] = i
	}
	children := map[string][]int{}
	roots := make([]int, 0, len(snap.Agents))
	for i, a := range snap.Agents {
		if isSystemAgent(a.Name) {
			continue
		}
		if p, ok := byName[a.ParentID]; ok && p != i && !isSystemAgent(snap.Agents[p].Name) {
			children[a.ParentID] = append(children[a.ParentID], i)
			continue
		}
		roots = append(roots, i)
	}

	out := make([]railTreeRow, 0, len(snap.Agents))
	var emit func(rows []int, guides string, depth int)
	emit = func(rows []int, guides string, depth int) {
		for j, idx := range rows {
			a := &snap.Agents[idx]
			last := j == len(rows)-1
			marker, below := "├ ", guides+"│ "
			if last {
				marker, below = "└ ", guides+"  "
			}
			kids := children[a.Name]
			disc := -1
			if len(kids) > 0 {
				disc = ansi.StringWidth(guides)
				if collapsed[a.Name] {
					marker = "▶ "
				} else {
					marker = "▼ "
				}
			}
			out = append(out, railTreeRow{agent: idx, prefix: guides + marker, disc: disc})
			if disc >= 0 && !collapsed[a.Name] && depth < 16 {
				emit(kids, below, depth+1)
			}
		}
	}
	emit(roots, "", 0)
	return out
}

// railLines is the right column: an agents label row, one line per VISIBLE
// agent (glyph, name, finding count, state) in tree order — lead first,
// children under their parent with dim guides, descendants of a collapsed
// parent hidden. Every row comes from Snapshot.Agents; nothing is invented.
func railLines(snap Snapshot, th theme, opt renderOpts) []railLine {
	railW := opt.railW()
	spin := spinFrame(opt.Frame)
	rows := railTreeRows(snap, opt.RailCollapsed)
	var lines []railLine
	if len(rows) > 0 {
		lines = append(lines, railLine{text: th.dim.Render("agents"), agent: -1, disc: -1})
	}
	shown := 0

	for _, row := range rows {
		i := row.agent
		a := snap.Agents[i]
		shown++
		style := agentStyle(th, a.Kind)
		hot := opt.Hover == hitRailRow+strconv.Itoa(i)
		selected := i == opt.RailSel
		if hot {
			style = style.Underline(true) // hover: foreground-only (§7)
		}
		if selected {
			style = style.Bold(true)
		}
		// One status indicator per row, on the right: the suffix (spinner, ❚❚,
		// ✓, ✗) owns the state — the old title also carried stateGlyph, so every
		// agent showed its verdict twice.
		title := fmt.Sprintf("%s %s", kindGlyph(a.Kind), displayName(a.Name))
		if a.ModelShort != "" && a.ModelShort != shortModel(snap.Model) {
			title += " · " + a.ModelShort
		}
		active := a.State == AgentWorking || a.State == AgentCreated
		suffix := ""
		if a.Findings > 0 {
			suffix = " " + th.dim.Render(pluralFindings(a.Findings))
		}
		switch {
		case active && snap.Status != events.StatusPaused && !snap.Finished:
			suffix += " " + spin
		case active:
			suffix += " " + th.styleWarn.Render("❚❚")
		case a.State == AgentDone:
			suffix += " " + th.styleOK.Render("✓")
		case a.State != "":
			suffix += " " + th.styleErr.Render("✗")
		}
		marker := "  "
		if selected {
			marker = th.selected.Render("› ")
		}
		prefix := ""
		if row.prefix != "" {
			prefix = th.dim.Render(row.prefix)
		}
		room := max(railW-2-ansi.StringWidth(suffix)-ansi.StringWidth(row.prefix), 8)
		text := marker + prefix + style.Render(ansi.Truncate(title, room, "…")) + suffix
		disc := row.disc
		if disc >= 0 {
			disc += 2
		}
		lines = append(lines, railLine{text: text, agent: i, disc: disc})
	}

	// No footer: spend and turns live in the header, findings in the context
	// panel's vulns tab — the rail is agents, then context.
	if shown == 0 {
		lines = append(lines, railLine{text: th.dim.Render("  " + spin + " waiting for agents"), agent: -1, disc: -1})
	}
	return lines
}

func sevAbbrev(sev string) string {
	switch sev {
	case "critical":
		return "c"
	case "high":
		return "h"
	case "medium":
		return "m"
	case "low":
		return "l"
	case "info", "informational":
		return "i"
	}
	if sev == "" {
		return "?"
	}
	return sev[:1]
}

// renderFinishedCard is the FINISHED summary: status, reason, cost, elapsed,
// turns, tokens/cache, findings by severity, artifacts directory.
func renderFinishedCard(snap Snapshot, th theme, opt renderOpts, runDir string) []Line {
	status := snap.FinishStatus
	if status == "" {
		status = snap.Status
	}
	_, style := statusWord(th, snap, opt)
	reason := snap.FinishReason
	if reason == "" {
		reason = "—"
	}
	costLine := formatUSD(snap.Cost)
	if !snap.CostComplete {
		costLine += " (incomplete pricing)"
	}
	var in, cached, outTok int64
	for _, a := range snap.Agents {
		in += a.InputTokens
		cached += a.CachedInputTokens
		outTok += a.OutputTokens
	}
	cachePct := 0.0
	if t := snap.Totals; t != nil {
		in, cached, cachePct = int64(t.InputTokens), int64(t.CachedInputTokens), t.CacheHitPct
	} else if in > 0 {
		cachePct = float64(cached) / float64(in) * 100
	}

	rows := [][2]string{
		{"status", style.Render(status)},
		{"reason", reason},
		{"cost", costLine},
		{"elapsed", orDash(formatDuration(snap.Elapsed))},
		{"turns", fmt.Sprintf("%d", snap.Turns)},
		{"tokens", fmt.Sprintf("%s in · %s out · %s cached (%.0f%%)",
			humanTokens(in), humanTokens(outTok), humanTokens(cached), cachePct)},
	}
	var sev []string
	for _, c := range snap.FindingCounts() {
		sev = append(sev, severityStyle(th, c.Severity).Render(fmt.Sprintf("%d %s", c.Count, c.Severity)))
	}
	if len(sev) == 0 {
		sev = append(sev, "none")
	}
	rows = append(rows, [2]string{"findings", strings.Join(sev, " · ")})
	if snap.TaskDone {
		// The reason is one line, cut to the card (box width less border,
		// padding and the label column) rather than wrapped under the label.
		room := max(opt.Width-2, 24) - 4 - 10
		rows = append(rows, [2]string{"done", ansi.Truncate(snap.TaskDoneTitle+" · "+snap.TaskDoneFinding, room, "…")})
		if why := strings.Join(strings.Fields(snap.TaskDoneReason), " "); why != "" {
			rows = append(rows, [2]string{"why", ansi.Truncate(why, room, "…")})
		}
	}
	if runDir != "" {
		rows = append(rows, [2]string{"artifacts", runDir})
	}

	body := make([]string, 0, len(rows))
	for _, r := range rows {
		body = append(body, th.dim.Render(fmt.Sprintf("%-9s ", r[0]))+th.body.Render(r[1]))
	}
	card := th.box.Width(max(opt.Width-2, 24)).Render(strings.Join(body, "\n"))

	out := make([]Line, 0, len(body)+6)
	for _, l := range strings.Split(card, "\n") {
		out = append(out, Line{Text: l, Lane: LaneCard})
	}
	keys := "[e] extend · [n] new run · [v] artifacts · [q] quit"
	last := "e extends this run with what it found · say what to check next"
	if opt.Replay != "" {
		// Read-only: "new" is a fresh engagement, and there is nothing to attach.
		keys = "[n] home · [v] artifacts · [q] quit"
		last = "read-only replay · this screen cannot steer, pause, or seize"
	}
	out = append(out,
		Line{Text: ""},
		Line{Text: th.dim.Render(keys), Lane: LaneCard},
		Line{Text: th.dim.Render(last), Lane: LaneCard},
	)
	return out
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

// thinkingStatus is the global view's compact activity line: every thinking
// agent and for how long, above the input box — never inside the transcript.
// Empty when quiet, so the row is reserved blank instead of jumping layout.
func thinkingStatus(snap Snapshot, th theme, now time.Time) string {
	var parts []string
	for _, a := range snap.Agents {
		if isSystemAgent(a.Name) {
			continue
		}
		if d, ok := snap.Thinking(a.Name, now); ok {
			parts = append(parts, activityRow(th, a.Kind, a.Name, d))
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, th.dim.Render(" · "))
}

func findAgent(snap Snapshot, name string) *AgentState {
	for i := range snap.Agents {
		if snap.Agents[i].Name == name {
			return &snap.Agents[i]
		}
	}
	return nil
}

var brailleFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

// spinFrame picks the frame for a monotonically increasing tick counter.
func spinFrame(frame int) string {
	if frame < 0 {
		frame = 0
	}
	return brailleFrames[frame%len(brailleFrames)]
}

func isScalar(v any) bool {
	switch v.(type) {
	case string, bool, float64, int, json.Number:
		return true
	}
	return false
}

func toScalar(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case bool:
		return fmt.Sprintf("%t", t)
	case float64:
		if t == float64(int64(t)) {
			return fmt.Sprintf("%d", int64(t))
		}
		return fmt.Sprintf("%g", t)
	case int:
		return fmt.Sprintf("%d", t)
	case json.Number:
		return t.String()
	}
	return ""
}

func firstLine(s string, limit int) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if limit > 0 {
		s = ansi.Truncate(s, limit, "…")
	}
	return s
}

// formatDuration is the tool-row duration: sub-second in ms, else 4.2s style.
// Below a millisecond there is nothing worth saying — a `0ms` cell is noise, and
// it made a replay and a live tail of the same log disagree.
func formatDuration(d time.Duration) string {
	switch {
	case d < time.Millisecond:
		return ""
	case d < time.Second:
		return fmt.Sprintf("%dms", d.Milliseconds())
	case d < time.Minute:
		return fmt.Sprintf("%.1fs", d.Seconds())
	}
	return fmt.Sprintf("%dm%02ds", int(d.Minutes()), int(d.Seconds())%60)
}

// humanTokens renders a token count compactly (12.4k, 1.2M).
func humanTokens(n int64) string {
	switch {
	case n <= 0:
		return "0"
	case n < 1000:
		return fmt.Sprintf("%d", n)
	case n < 1_000_000:
		return fmt.Sprintf("%.1fk", float64(n)/1000)
	}
	return fmt.Sprintf("%.1fM", float64(n)/1_000_000)
}

var secretPattern = regexp.MustCompile(`(?i)\b(sk-[A-Za-z0-9_\-]{8,}|ghp_[A-Za-z0-9]{8,}|xox[bap]-[A-Za-z0-9\-]{8,}|AKIA[0-9A-Z]{12,})`)

// maskSecrets is the one redaction path for anything the engine or the operator
// put on screen: a key-shaped token is cut to 3 … 2 cells. Defence in depth,
// not a guarantee — the engine already never puts PARRIER_API_KEY in events.
func maskSecrets(s string) string {
	if s == "" {
		return s
	}
	return secretPattern.ReplaceAllStringFunc(s, func(m string) string {
		r := []rune(m)
		if len(r) <= 6 {
			return "…"
		}
		return string(r[:3]) + "…" + string(r[len(r)-2:])
	})
}

// todoFile is the on-disk todo item the engine's todo tool writes.
type todoFile struct {
	ID        string `json:"id"`
	Content   string `json:"content"`
	Status    string `json:"status"`
	Priority  string `json:"priority"`
	CreatedAt string `json:"created_at"`
}

// leadName is the conversation owner: the lead agent when present, engine
// otherwise (a quiet run still has a chat surface).
func leadName(snap Snapshot) string {
	for _, a := range snap.Agents {
		if a.Kind == KindLead {
			return a.Name
		}
	}
	return "lead"
}
