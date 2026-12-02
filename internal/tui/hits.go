package tui

import (
	"strconv"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

// Mouse support (see the keymap overlay). Every render path
// records the cells it just drew as clickable into a hit table; a click finds
// the topmost containing rect and dispatches the SAME action as the keyboard
// path. The table is rebuilt from scratch on every render, so it can never
// describe a frame that is not on screen — nothing is measured after the fact.
//
// Coordinates are truthful only because the render paths that centre their
// content compute the offsets explicitly (composeParts, placeBox): a rect is
// recorded in the cells the compositor will actually place it in.

// hitRect is one clickable region in terminal cells: absolute, zero-based, with
// (0,0) at the top-left of the frame.
type hitRect struct {
	id   string
	x, y int
	w, h int
}

// hitTable is the current frame's rects, in paint order.
type hitTable struct {
	rects []hitRect
}

// reset drops the previous frame but keeps the backing array: the table is
// rebuilt on every render and must not allocate at frame rate.
func (t *hitTable) reset() { t.rects = t.rects[:0] }

// add records one rect. Empty ids and empty areas are dropped: they cannot be
// clicked and would only shadow whatever is under them.
func (t *hitTable) add(id string, x, y, w, h int) {
	if id == "" || w <= 0 || h <= 0 {
		return
	}
	t.rects = append(t.rects, hitRect{id: id, x: x, y: y, w: w, h: h})
}

// pick returns the id of the topmost rect containing the cell: the table is
// written in paint order, so a badge drawn after its field wins the overlap.
func (t *hitTable) pick(x, y int) (string, bool) {
	for i := len(t.rects) - 1; i >= 0; i-- {
		r := t.rects[i]
		if x >= r.x && x < r.x+r.w && y >= r.y && y < r.y+r.h {
			return r.id, true
		}
	}
	return "", false
}

// find is the last recorded rect with this id (tests, and the debug log).
func (t *hitTable) find(id string) (hitRect, bool) {
	for i := len(t.rects) - 1; i >= 0; i-- {
		if t.rects[i].id == id {
			return t.rects[i], true
		}
	}
	return hitRect{}, false
}

// Hit ids. The keyboard path is the contract; these only name which one a click
// wants, so a click can never drift into different behaviour.
const (
	hitWelcomePrompt = "w:prompt" // the one box
	hitWelcomeAsk    = "w:ask"    // the inline target mini input
	hitWelcomeChip   = "w:chip:"  // + chip index
	hitWelcomeRun    = "w:run:"   // + recent run index (click = open replay)
	hitWelcomeStrip  = "w:strip:" // + segment: target|model|budget
	hitWelcomePal    = "w:pal:"   // + filtered palette row index
	hitRecentToggle  = "w:recent" // the recent trigger line (opens the runs popup)

	hitKeyGroup = "k:group:" // + keymap group index (click = fold)

	hitTxLine  = "tx:"   // + absolute transcript line index
	hitRailRow = "rail:" // + agent index in the snapshot
	hitPill    = "pill"  // the "↓ N new events" pill
	hitPrompt  = "prompt"
	hitTicker  = "ticker" // the status line under the header: opens the drawer

	hitProvRow          = "p:row:"   // + row index (len(profiles) is the connect row)
	hitProvTemplate     = "p:tpl:"   // + template index
	hitProvModel        = "p:model:" // + row index into the filtered model list
	hitProvPrice        = "p:price:" // + price field index
	hitProvRole         = "p:role:"  // + agent role index
	hitProvRoleProvider = "p:rprov:" // + provider index for a role
	hitProvProtocol     = "p:proto:" // + protocol index on the dual-protocol step

	hitProxyRow    = "x:row:" // + proxy entry index
	hitProxyAdd    = "x:add"
	hitProxyTest   = "x:test"
	hitProxyDelete = "x:delete"
	hitProxyMode   = "x:mode"
	hitProxyTarget = "x:target"

	hitSetTab = "s:tab:" // + settings tab index
	hitSetRow = "s:row:" // + row index in the active settings tab

	hitDetailTab  = "d:tab:"  // + vulns|to-do|notes
	hitDetailItem = "d:item:" // + item index in active tab
	hitDetailCopy = "d:copy"

	hitDeviceRow      = "d:row:"   // + device index
	hitDepthRow       = "d:depth:" // + mode index in the depth popup
	hitRunsRow        = "r:row:"   // + run index in the runs panel
	hitRunsLive       = "r:live:"  // + live screen index in the runs panel
	hitDeviceApp      = "d:app:"   // + row index into the filtered app list
	hitDeviceEnsure   = "d:ensure" // the [e] ensure action row
	hitDeviceSkip     = "d:skip"   // the [esc] skip action row
	hitDeviceContinue = "d:cont"   // the [enter] continue action row
)

// hitIndex parses the trailing index of an id like "w:run:2".
func hitIndex(id, prefix string) (int, bool) {
	rest, ok := strings.CutPrefix(id, prefix)
	if !ok {
		return 0, false
	}
	n, err := strconv.Atoi(rest)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// wheelStep is how many rows one wheel notch scrolls.
const wheelStep = 3

// wheelDelta is the row delta one wheel notch applies. Horizontal wheel buttons
// and anything unknown scroll nothing.
func wheelDelta(msg tea.MouseWheelMsg) int {
	switch msg.Button {
	case tea.MouseWheelUp:
		return -wheelStep
	case tea.MouseWheelDown:
		return wheelStep
	}
	return 0
}

// wrapIndex folds i into [0,n) so a wheel step never lands out of range.
func wrapIndex(i, n int) int {
	if n <= 0 {
		return 0
	}
	return ((i % n) + n) % n
}

// Lipgloss rounds its two centring axes differently, and a table built with the
// other rounding would be off by one cell on every odd gap. Both are verified
// against lipgloss v2.0.6 and pinned by TestComposePartsOffsets:
//   - JoinVertical(Center) pads a line's left by ceil(gap/2)  (join.go: split is
//     rounded, then left = w - right).
//   - Place/PlaceHorizontal/PlaceVertical(Center) pad by floor(gap/2) (gap is
//     rounded, then left = gap - split).

// joinPad is the left offset JoinVertical(lipgloss.Center) applies to a line
// that is narrower than its block by gap cells.
func joinPad(gap int) int {
	if gap <= 0 {
		return 0
	}
	return (gap + 1) / 2
}

// placePad is the left/top offset lipgloss.Place(Center, Center) applies.
func placePad(gap int) int {
	if gap <= 0 {
		return 0
	}
	return gap / 2
}

// screenPart is one block of the welcome screen: the text it renders plus the
// clickable rects inside it, in coordinates relative to the block's top-left.
type screenPart struct {
	text string
	hits []hitRect
}

// textPart is a part with nothing clickable in it.
func textPart(s string) screenPart { return screenPart{text: s} }

// blockHeight is the row count of a stack of parts, the way JoinVertical
// stacks them.
func blockHeight(parts []screenPart) int {
	h := 0
	for _, p := range parts {
		h += lipgloss.Height(p.text)
	}
	return h
}

// composeParts joins the welcome parts exactly the way the screen always has —
// JoinVertical(Center) inside Place(Center, Center) — and in the same pass
// translates each part's local rects into frame coordinates. The per-line x
// offset is the one JoinVertical applies to THAT line (a block taller than one
// row has no single left edge); the block offset is the one Place applies.
func composeParts(width, height int, parts []screenPart, t *hitTable) string {
	texts := make([]string, len(parts))
	blockW := 0
	for i, p := range parts {
		texts[i] = p.text
		blockW = max(blockW, lipgloss.Width(p.text))
	}
	blockH := blockHeight(parts)

	w, h := max(width, 1), max(height, 1)
	x0 := placePad(w - blockW)
	y0 := 0
	if blockH <= h { // PlaceVertical is a no-op when the block overflows
		y0 = placePad(h - blockH)
	}

	t.reset()
	top := 0
	for _, p := range parts {
		if len(p.hits) > 0 {
			lines := strings.Split(p.text, "\n")
			for _, r := range p.hits {
				lineW := 0
				if r.y >= 0 && r.y < len(lines) {
					lineW = lipgloss.Width(lines[r.y])
				}
				t.add(r.id, x0+joinPad(blockW-lineW)+r.x, y0+top+r.y, r.w, r.h)
			}
		}
		top += lipgloss.Height(p.text)
	}

	block := lipgloss.JoinVertical(lipgloss.Center, texts...)
	if lipgloss.Height(block) > h {
		return lipgloss.PlaceHorizontal(w, lipgloss.Center, block)
	}
	return lipgloss.Place(w, h, lipgloss.Center, lipgloss.Center, block)
}

// placeBox centres an overlay box and translates the box's own rects (x=2, y=1
// is its first content cell: rounded border + one cell of padding) into frame
// coordinates.
func placeBox(width, height int, box string, local []hitRect, t *hitTable) string {
	w, h := max(width, 1), max(height, 1)
	dx := placePad(w - lipgloss.Width(box))
	dy := placePad(h - lipgloss.Height(box))
	t.reset()
	for _, r := range local {
		t.add(r.id, r.x+dx, r.y+dy, r.w, r.h)
	}
	return lipgloss.Place(w, h, lipgloss.Center, lipgloss.Center, box)
}

// boxRow is the rect of one line inside an overlay box whose content starts at
// (2,1); line is the row index within the box's content.
func boxRow(id string, line, innerW int) hitRect {
	return hitRect{id: id, x: 2, y: 1 + line, w: innerW, h: 1}
}
