package tui

import (
	"strings"
	"sync"

	"charm.land/glamour/v2"
	gansi "charm.land/glamour/v2/ansi"
	"charm.land/glamour/v2/styles"
	"github.com/charmbracelet/x/ansi"
)

// mdCacheCap bounds the render cache; at the cap the whole map is dropped
// (ponytail: wholesale reset, an LRU if thrash ever shows up in a profile).
const mdCacheCap = 512

type mdKey struct {
	text  string
	width int
	dark  bool
}

var (
	mdMu    sync.Mutex
	mdCache = map[mdKey][]string{}
)

func mdPtr[T any](v T) *T { return &v }

// mdStyle is the glamour base style for the theme, flattened to fit the
// transcript: no document margin or blank padding, bold (not banner) headings,
// plain-text links, un-highlighted indented code blocks.
func mdStyle(dark bool) gansi.StyleConfig {
	s := styles.LightStyleConfig
	inlineCodeColor := "130"
	codeColor := "240"
	linkColor := "242"
	linkTextColor := "131"
	if dark {
		s = styles.DarkStyleConfig
		inlineCodeColor = "223"
		codeColor = "246"
		linkColor = "246"
		linkTextColor = "174"
	}
	s.Document = gansi.StyleBlock{}
	s.Document.Margin = mdPtr(uint(0))
	for _, h := range []*gansi.StyleBlock{&s.Heading, &s.H1, &s.H2, &s.H3, &s.H4, &s.H5, &s.H6} {
		h.Prefix, h.Suffix, h.BlockSuffix = "", "", ""
		h.BackgroundColor, h.Color = nil, nil
		h.Bold = mdPtr(true)
	}
	s.Code.Prefix, s.Code.Suffix = "", ""
	s.Code.BackgroundColor = nil
	s.Code.Color = &inlineCodeColor
	s.CodeBlock.Chroma = nil
	s.CodeBlock.Theme = ""
	s.CodeBlock.BackgroundColor = nil
	s.CodeBlock.Color = &codeColor
	s.CodeBlock.Margin = mdPtr(uint(2))
	s.Link.Color = &linkColor
	s.LinkText.Color = &linkTextColor
	s.HorizontalRule.Format = "────"
	return s
}

// mdRender renders markdown to width columns. ok=false means glamour failed.
func mdRender(src string, width int, dark bool) ([]string, bool) {
	r, err := glamour.NewTermRenderer(glamour.WithStyles(mdStyle(dark)), glamour.WithWordWrap(width))
	if err != nil {
		return nil, false
	}
	out, err := r.Render(src)
	if err != nil {
		return nil, false
	}
	lines := strings.Split(out, "\n")
	for i, l := range lines {
		// glamour right-pads every row to the wrap width; drop it, keep the styling.
		if w := ansi.StringWidth(strings.TrimRight(ansi.Strip(l), " ")); w < ansi.StringWidth(l) {
			lines[i] = ansi.Truncate(l, w, "") + "\x1b[m"
		}
	}
	for len(lines) > 0 && strings.TrimSpace(ansi.Strip(lines[0])) == "" {
		lines = lines[1:]
	}
	for len(lines) > 0 && strings.TrimSpace(ansi.Strip(lines[len(lines)-1])) == "" {
		lines = lines[:len(lines)-1]
	}
	return lines, len(lines) > 0
}

// mdBody renders agent markdown for the transcript: secrets are masked first,
// then glamour styles it at width. cache=false (streamed partials) skips the
// cache so every-token tails cannot fill it. Any failure falls back to wrapBody.
func mdBody(s string, width int, dark, cache bool) []string {
	s = strings.TrimRight(maskSecrets(s), "\n")
	if s == "" {
		return nil
	}
	width = max(width, 8)
	k := mdKey{s, width, dark}
	if cache {
		mdMu.Lock()
		l, ok := mdCache[k]
		mdMu.Unlock()
		if ok {
			return append([]string(nil), l...)
		}
	}
	lines, ok := mdRender(strings.ReplaceAll(s, "	", "    "), width, dark)
	if !ok {
		return wrapBody(s, width)
	}
	if cache {
		mdMu.Lock()
		if len(mdCache) >= mdCacheCap {
			mdCache = map[mdKey][]string{}
		}
		mdCache[k] = lines
		mdMu.Unlock()
	}
	return append([]string(nil), lines...)
}
