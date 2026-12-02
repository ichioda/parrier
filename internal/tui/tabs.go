package tui

import (
	"strings"

	"charm.land/lipgloss/v2"
)

const stripGap = "  "

// tabStrip renders a tab strip and its rule: labels in theme.selected (active)
// or theme.dim, then a rule row whose heavy ━ segment sits under the active
// label (the same grammar as the providers panel and the run rail). ruleW pads
// the rule to the panel's inner width; xs are the labels' x offsets within the
// bar, for hit rects.
func tabStrip(th theme, labels []string, active, ruleW int) (bar, rule string, xs []int) {
	var b, r strings.Builder
	x := 0
	for i, l := range labels {
		if i > 0 {
			b.WriteString(stripGap)
			r.WriteString(th.dim.Render(strings.Repeat("─", len(stripGap))))
			x += len(stripGap)
		}
		w := lipgloss.Width(l)
		xs = append(xs, x)
		if i == active {
			b.WriteString(th.selected.Render(l))
			r.WriteString(th.selected.Render(strings.Repeat("━", w)))
		} else {
			b.WriteString(th.dim.Render(l))
			r.WriteString(th.dim.Render(strings.Repeat("─", w)))
		}
		x += w
	}
	if rest := ruleW - x; rest > 0 {
		r.WriteString(th.dim.Render(strings.Repeat("─", rest)))
	}
	return b.String(), r.String(), xs
}

// tabBar is tabStrip for a boxed panel of the given outer width (border and
// padding take 4 cells).
func tabBar(th theme, width int, labels []string, active int) (string, string) {
	bar, rule, _ := tabStrip(th, labels, active, width-4)
	return bar, rule
}

// tabRects are the tab labels' click cells on a boxed panel's first content
// row (content starts at box cell 2,1 — see boxRow).
func tabRects(ids, labels []string) []hitRect {
	out := make([]hitRect, 0, len(labels))
	x := 0
	for i, l := range labels {
		if i > 0 {
			x += len(stripGap)
		}
		out = append(out, hitRect{id: ids[i], x: 2 + x, y: 1, w: lipgloss.Width(l), h: 1})
		x += lipgloss.Width(l)
	}
	return out
}
