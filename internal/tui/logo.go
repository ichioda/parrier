package tui

import (
	"embed"
	"sort"
	"strings"
	"sync"

	"charm.land/lipgloss/v2"
)

// The welcome brand is the Parrier mark (a blade parrying a red strike, with
// the spark at the point of impact) beside the word "Parrier" in FIGlet's
// ANSI Regular and ANSI Compact faces. Everything is pre-rendered to text so
// the TUI needs neither a font nor an image decoder, and uses only full and
// half blocks, which Windows Terminal, GNOME Terminal, tmux and SSH render
// consistently. Colours are foreground only, so the brand follows light/dark.
//
// The mark comes in two sizes. Each mark_NN.txt has a mark_NN.mask twin of
// the same shape: "r" cells are the strike (theme.markStrike), "w" cells the
// blade (theme.markBlade). Regenerate both from the same drawing; the wordmark
// files keep their width in the name (ANSI Regular 50, ANSI Compact 39).
//
//go:embed assets/logo_*.txt assets/mark_*
var logoFS embed.FS

// logoArts is every embedded size, widest first, each line padded to the
// block width so centring a block never shifts one line against another.
var logoArts = sync.OnceValue(func() []string {
	entries, _ := logoFS.ReadDir("assets")
	var arts []string
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), "logo_") {
			continue
		}
		raw, err := logoFS.ReadFile("assets/" + e.Name())
		if err != nil {
			continue
		}
		lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
		w := 0
		for _, l := range lines {
			w = max(w, lipgloss.Width(l))
		}
		for i, l := range lines {
			lines[i] = l + strings.Repeat(" ", w-lipgloss.Width(l))
		}
		arts = append(arts, strings.Join(lines, "\n"))
	}
	sort.Slice(arts, func(i, j int) bool { return lipgloss.Width(arts[i]) > lipgloss.Width(arts[j]) })
	return arts
})

// markArt is one embedded mark size: its block art and the colour mask.
type markArt struct{ art, mask []string }

// markArts is every embedded mark, widest first.
var markArts = sync.OnceValue(func() []markArt {
	var out []markArt
	entries, _ := logoFS.ReadDir("assets")
	for _, e := range entries {
		name, ok := strings.CutSuffix(e.Name(), ".txt")
		if !ok || !strings.HasPrefix(name, "mark_") {
			continue
		}
		art, err1 := logoFS.ReadFile("assets/" + name + ".txt")
		mask, err2 := logoFS.ReadFile("assets/" + name + ".mask")
		if err1 != nil || err2 != nil {
			continue
		}
		out = append(out, markArt{
			art:  strings.Split(strings.TrimRight(string(art), "\n"), "\n"),
			mask: strings.Split(strings.TrimRight(string(mask), "\n"), "\n"),
		})
	}
	sort.Slice(out, func(i, j int) bool { return markWidth(out[i]) > markWidth(out[j]) })
	return out
})

func markWidth(mk markArt) int {
	w := 0
	for _, l := range mk.art {
		w = max(w, lipgloss.Width(l))
	}
	return w
}

// renderMark colours each cell of the mark by its mask, one style run at a
// time, and pads every line to the mark's width.
func renderMark(mk markArt, th theme) string {
	w := markWidth(mk)
	lines := make([]string, len(mk.art))
	for i, line := range mk.art {
		art, mask := []rune(line), []rune(mk.mask[i])
		var b strings.Builder
		for j := 0; j < len(art); {
			k, c := j, maskAt(mask, j)
			for k < len(art) && maskAt(mask, k) == c {
				k++
			}
			run := string(art[j:k])
			switch c {
			case 'r':
				b.WriteString(th.markStrike.Render(run))
			case 'w':
				b.WriteString(th.markBlade.Render(run))
			default:
				b.WriteString(run)
			}
			j = k
		}
		lines[i] = b.String() + strings.Repeat(" ", w-len(art))
	}
	return strings.Join(lines, "\n")
}

func maskAt(mask []rune, i int) rune {
	if i < len(mask) {
		return mask[i]
	}
	return ' '
}

// brandArts is every brand composition, preferred first: the mark beside the
// wordmark (largest pairs first), then the wordmark alone.
func brandArts(th theme) []string {
	var out []string
	for _, mk := range markArts() {
		mark := renderMark(mk, th)
		for _, word := range logoArts() {
			out = append(out, lipgloss.JoinHorizontal(lipgloss.Center, mark, "    ", th.wordmark.Render(word)))
		}
	}
	for _, word := range logoArts() {
		out = append(out, th.wordmark.Render(word))
	}
	sort.SliceStable(out, func(i, j int) bool { return lipgloss.Width(out[i]) > lipgloss.Width(out[j]) })
	return out
}

// pickLogo is the first brand composition that fits maxW columns and maxH
// rows, or "".
func pickLogo(th theme, maxW, maxH int) string {
	for _, art := range brandArts(th) {
		if lipgloss.Width(art) <= maxW && lipgloss.Height(art) <= maxH {
			return art
		}
	}
	return ""
}
