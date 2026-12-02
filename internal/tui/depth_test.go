package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"parrier/internal/config"
)

func TestDepthStripShowsConfirmedMode(t *testing.T) {
	m := newModel(t.TempDir())
	if m.depthStrip() != "deep" {
		t.Fatalf("default depth = %q, want deep", m.depthStrip())
	}
	m.scanMode = "standard"
	if m.depthStrip() != "standard" {
		t.Fatalf("strip = %q", m.depthStrip())
	}
}

// TestConfigEffortPresetsUnchanged pins the engine mapping: the popup quotes no
// pricing, so the presets must keep applying unchanged at launch.
func TestConfigEffortPresetsUnchanged(t *testing.T) {
	if configEffort("quick") != config.EffortLite ||
		configEffort("standard") != config.EffortStandard ||
		configEffort("deep") != config.EffortHigh {
		t.Fatal("effort preset mapping changed")
	}
}

func TestDepthPanelOpensOnConfirmedMode(t *testing.T) {
	m := newModel(t.TempDir())
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m.openDepth()
	if m.depthPanel == nil || m.depthPanel.cursor != 2 {
		t.Fatalf("popup should open on the confirmed deep, panel=%v", m.depthPanel)
	}
	m.scanMode = "quick"
	m.openDepth()
	if m.depthPanel == nil || m.depthPanel.cursor != 0 {
		t.Fatalf("popup should open on quick, panel=%v", m.depthPanel)
	}
}

func TestDepthPanelKeyboardFlow(t *testing.T) {
	m := newModel(t.TempDir())
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m.openDepth() // cursor on deep (2)
	m.Update(tea.KeyPressMsg{Code: tea.KeyUp})
	m.Update(tea.KeyPressMsg{Code: tea.KeyUp})
	if m.depthPanel == nil || m.depthPanel.cursor != 0 {
		t.Fatalf("two ups → %v, want cursor 0", m.depthPanel)
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyDown})
	if m.depthPanel == nil || m.depthPanel.cursor != 1 {
		t.Fatalf("down → %v, want cursor 1", m.depthPanel)
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	if m.depthPanel != nil || m.scanMode != "standard" {
		t.Fatalf("enter must confirm and close: panel=%v mode=%q", m.depthPanel, m.scanMode)
	}
	// esc closes without applying
	m.openDepth()
	m.Update(tea.KeyPressMsg{Code: tea.KeyUp}) // standard → quick
	m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	if m.depthPanel != nil || m.scanMode != "standard" {
		t.Fatalf("esc must close without applying: panel=%v mode=%q", m.depthPanel, m.scanMode)
	}
}

func TestDepthPanelDirectNumber(t *testing.T) {
	m := newModel(t.TempDir())
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m.openDepth()
	m.Update(tea.KeyPressMsg{Code: '1'})
	if m.scanMode != "quick" || m.depthPanel != nil {
		t.Fatalf("1 must confirm quick: mode=%q panel=%v", m.scanMode, m.depthPanel)
	}
	m.openDepth()
	m.Update(tea.KeyPressMsg{Code: '3'})
	if m.scanMode != "deep" || m.depthPanel != nil {
		t.Fatalf("3 must confirm deep: mode=%q panel=%v", m.scanMode, m.depthPanel)
	}
}

func TestDepthPanelClickConfirms(t *testing.T) {
	m := newModel(t.TempDir())
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m.openDepth()
	_ = m.View() // render records the hit rects
	r, ok := m.hits.find(hitDepthRow + "1")
	if !ok {
		t.Fatal("d:depth:1 rect not recorded by the render")
	}
	m.Update(clickAt(r.x, r.y))
	if m.scanMode != "standard" || m.depthPanel != nil {
		t.Fatalf("click row 1 must confirm standard: mode=%q panel=%v", m.scanMode, m.depthPanel)
	}
}

func TestDepthPanelDrawsModesWithoutPricing(t *testing.T) {
	m := newModel(t.TempDir())
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m.openDepth()
	out := stripANSI(m.render())
	for _, want := range []string{"scan depth", "quick", "standard", "deep", "fast · fewer checks", "balanced", "exhaustive"} {
		if !strings.Contains(out, want) {
			t.Fatalf("popup missing %q:\n%s", want, out)
		}
	}
	for _, banned := range []string{"$", "t/", "500", "150", "60"} {
		if strings.Contains(out, banned) {
			t.Fatalf("popup must not quote pricing (%q):\n%s", banned, out)
		}
	}
}
