package tui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

func mdPlain(ls []string) string {
	out := make([]string, len(ls))
	for i, l := range ls {
		out[i] = ansi.Strip(l)
	}
	return strings.Join(out, "\n")
}

func TestMdInlineMarkersRendered(t *testing.T) {
	got := mdPlain(mdBody("a **bold** and _ital_ and `code` word", 60, true, false))
	for _, bad := range []string{"**", "_ital_", "`"} {
		if strings.Contains(got, bad) {
			t.Fatalf("raw marker %q left in %q", bad, got)
		}
	}
	for _, w := range []string{"bold", "ital", "code"} {
		if !strings.Contains(got, w) {
			t.Fatalf("word %q lost in %q", w, got)
		}
	}
}

func TestMdFencedCodeAndList(t *testing.T) {
	got := mdPlain(mdBody("- one\n- two\n\n```go\nx := 1\ny := 2\n```", 60, false, false))
	if strings.Contains(got, "```") {
		t.Fatalf("fence left: %q", got)
	}
	var xl, yl bool
	for _, l := range strings.Split(got, "\n") {
		xl = xl || strings.Contains(l, "x := 1") && !strings.Contains(l, "y := 2")
		yl = yl || strings.Contains(l, "y := 2") && !strings.Contains(l, "x := 1")
	}
	if !xl || !yl {
		t.Fatalf("code lines not on their own rows: %q", got)
	}
	if !strings.Contains(got, "• one") || !strings.Contains(got, "• two") {
		t.Fatalf("bullets missing: %q", got)
	}
}

func TestMdWidthRespected(t *testing.T) {
	src := strings.Repeat("word ", 60) + "\n\n- " + strings.Repeat("item ", 30)
	for _, l := range mdBody(src, 40, true, false) {
		if w := ansi.StringWidth(l); w > 40 {
			t.Fatalf("line width %d > 40: %q", w, ansi.Strip(l))
		}
	}
}

func TestMdMasksSecretsAndSurvivesPartials(t *testing.T) {
	secret := "AKIAIOSFODNN7EXAMPLE"
	if got := mdPlain(mdBody("key: **"+secret+"** `"+secret+"`", 60, true, true)); strings.Contains(got, secret) {
		t.Fatalf("secret leaked: %q", got)
	}
	for _, p := range []string{"**unclosed bold", "`tick", "```go\nfunc", "- ", "# "} {
		_ = mdBody(p, 30, true, false)
	}
	if got := mdPlain(mdBody("**unclosed bold", 30, false, false)); !strings.Contains(got, "unclosed bold") {
		t.Fatalf("partial lost its words: %q", got)
	}
}

func TestMdCacheStableAndBounded(t *testing.T) {
	a := mdBody("hello **x**", 50, true, true)
	b := mdBody("hello **x**", 50, true, true)
	if strings.Join(a, "\n") != strings.Join(b, "\n") {
		t.Fatal("cached render differs")
	}
	for i := 0; i < mdCacheCap*2; i++ {
		mdBody(strings.Repeat("x", i%7+1)+string(rune('a'+i%26))+strings.Repeat("y", i), 50, true, true)
	}
	mdMu.Lock()
	n := len(mdCache)
	mdMu.Unlock()
	if n > mdCacheCap {
		t.Fatalf("cache grew to %d", n)
	}
	before := n
	mdBody("partial only **", 50, true, false)
	mdMu.Lock()
	after := len(mdCache)
	mdMu.Unlock()
	if after != before {
		t.Fatal("uncached partial entered the cache")
	}
}

func TestMdForegroundOnlyNoBackground(t *testing.T) {
	sample := "# Heading 1\n\n## Heading 2\n\nInline `select * from users` and [login](https://example.com/login).\n\n```sql\nSELECT 1;\n```\n\n> quoted note"
	for _, dark := range []bool{true, false} {
		lines := mdBody(sample, 60, dark, false)
		joined := strings.Join(lines, "\n")
		if bg := backgroundSGR(joined); len(bg) != 0 {
			t.Fatalf("dark=%v emitted background SGR %v:\n%s", dark, bg, joined)
		}
		for _, bad := range []string{";48;", "\x1b[48;", "\x1b[7m", "\x1b[38;5;30m", "\x1b[38;5;36m", "\x1b[38;5;203m"} {
			if strings.Contains(joined, bad) {
				t.Fatalf("dark=%v leaked disallowed style %q:\n%q", dark, bad, joined)
			}
		}
	}
}
