package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

// The embedded arts are the FIGlet output for "Parrier": several sizes, full
// and half blocks only, every line padded to its block's width.
func TestLogoArtsAreHalfBlockText(t *testing.T) {
	arts := logoArts()
	if len(arts) < 2 {
		t.Fatalf("want several logo sizes, got %d", len(arts))
	}
	for i, art := range arts {
		w := lipgloss.Width(art)
		if i > 0 && w >= lipgloss.Width(arts[i-1]) {
			t.Fatalf("arts must be sorted widest first: %d after %d", w, lipgloss.Width(arts[i-1]))
		}
		for _, line := range strings.Split(art, "\n") {
			if lipgloss.Width(line) != w {
				t.Fatalf("line is %d cells, block is %d: %q", lipgloss.Width(line), w, line)
			}
			if strings.Trim(line, " ▀▄█") != "" {
				t.Fatalf("only full and half blocks are portable to every font: %q", line)
			}
		}
	}
}

// pickLogo takes the widest brand composition inside both limits, falls back
// through the mark sizes to the wordmark alone, and draws nothing when even
// the smallest wordmark does not fit.
func TestPickLogoFitsBothLimits(t *testing.T) {
	th := newTheme(true)
	arts := brandArts(th)
	big, small := arts[0], arts[len(arts)-1]
	if got := pickLogo(th, 200, 200); got != big {
		t.Fatal("with room to spare the widest composition must win")
	}
	if !strings.Contains(stripANSI(big), "▄▄▄") || lipgloss.Width(big) <= lipgloss.Width(logoArts()[0]) {
		t.Fatal("the widest composition must carry the mark beside the wordmark")
	}
	if got := pickLogo(th, lipgloss.Width(big)-1, 200); got == big || got == "" {
		t.Fatal("one column short of the widest must fall back to a smaller composition")
	}
	if got := pickLogo(th, 200, lipgloss.Height(small)); lipgloss.Height(got) > lipgloss.Height(small) || got == "" {
		t.Fatal("a height that only fits the wordmark must still draw something that fits")
	}
	if got := pickLogo(th, lipgloss.Width(small)-1, 200); got != "" {
		t.Fatal("narrower than the smallest art must draw no logo")
	}
}

// Every mark has a mask of the same shape, and only the strike and blade
// colours appear in it.
func TestMarkMasksMatchArt(t *testing.T) {
	marks := markArts()
	if len(marks) < 2 {
		t.Fatalf("want two mark sizes, got %d", len(marks))
	}
	for _, mk := range marks {
		if len(mk.art) != len(mk.mask) {
			t.Fatalf("mask has %d lines, art %d", len(mk.mask), len(mk.art))
		}
		for i := range mk.art {
			art, mask := []rune(mk.art[i]), []rune(mk.mask[i])
			if len(art) != len(mask) {
				t.Fatalf("line %d: art %d cells, mask %d", i, len(art), len(mask))
			}
			for j, c := range mask {
				if (art[j] == ' ') != (c == ' ') || !strings.ContainsRune(" rw", c) {
					t.Fatalf("line %d col %d: art %q vs mask %q", i, j, art[j], c)
				}
			}
			if strings.Trim(mk.art[i], " ▀▄█") != "" {
				t.Fatalf("only full and half blocks are portable: %q", mk.art[i])
			}
		}
	}
}

// The logo is accent foreground only: no background colour that would paint
// a box on a light or dark terminal.
func TestWelcomeLogoIsForegroundOnly(t *testing.T) {
	m := newModel(t.TempDir())
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 50})
	out := m.render()
	if !strings.Contains(out, "█") {
		t.Fatal("the logo is missing at 120x50")
	}
	if strings.Contains(out, "\x1b[48;") || strings.Contains(out, ";48;") {
		t.Fatal("the logo must not paint a background")
	}
}

// The ASCII wordmark replaces the text wordmark when it fits. A terminal too
// short for any art keeps the text wordmark.
func TestWelcomeLogoReplacesTextWordmark(t *testing.T) {
	m := newModel(t.TempDir())
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 40})
	out := stripANSI(m.render())
	frame := strings.Split(out, "\n")
	if len(frame) != 40 {
		t.Fatalf("frame is %d rows, want 40", len(frame))
	}
	logoAt, promptAt := strings.Index(out, "█"), strings.Index(out, "target: none")
	if logoAt < 0 || promptAt < 0 || logoAt > promptAt {
		t.Fatalf("the ASCII wordmark must sit above the prompt (logo at %d, prompt at %d)", logoAt, promptAt)
	}
	if strings.Contains(out, "security testing console") {
		t.Fatal("the removed tagline must not appear under the logo")
	}
	if strings.Contains(out, "PARRIER") {
		t.Fatalf("the text wordmark must not repeat below the ASCII art:\n%s", out)
	}
	// Centred: the block's left and right margins differ by at most a cell.
	left, right := 1<<30, 1<<30
	for _, row := range frame {
		if !strings.ContainsAny(row, "▀▄█") {
			continue
		}
		left = min(left, len(row)-len(strings.TrimLeft(row, " ")))
		right = min(right, len(row)-len(strings.TrimRight(row, " ")))
	}
	if d := left - right; d < -1 || d > 1 {
		// Byte lengths are fine here: only spaces are measured.
		t.Fatalf("logo must be centred: left=%d right=%d", left, right)
	}

	m.Update(tea.WindowSizeMsg{Width: 100, Height: 9})
	short := strings.Split(stripANSI(m.render()), "\n")
	top := ""
	for _, row := range short {
		if strings.TrimSpace(row) != "" {
			top = row
			break
		}
	}
	if !strings.Contains(top, "PARRIER") {
		t.Fatalf("with no room for any art the text wordmark must be on top, got %q", top)
	}
}

// The narrow art is chosen when the wide one cannot fit.
func TestWelcomeLogoUsesWiderArtOnWiderScreen(t *testing.T) {
	width := func(w int) int {
		m := newModel(t.TempDir())
		m.Update(tea.WindowSizeMsg{Width: w, Height: 40})
		for _, row := range strings.Split(stripANSI(m.render()), "\n") {
			if strings.ContainsAny(row, "▀▄█") {
				return lipgloss.Width(row)
			}
		}
		return 0
	}
	if wide, narrow := width(100), width(44); wide <= narrow || narrow == 0 {
		t.Fatalf("wide screen art=%d, narrow screen art=%d: want the wider art on the wider screen", wide, narrow)
	}
}
