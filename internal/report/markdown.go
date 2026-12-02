package report

import (
	"encoding/json"
	"regexp"
	"sort"
	"strings"

	"github.com/mrueg/goldmark-lint/lint"
	"github.com/mrueg/goldmark-lint/lint/rules"
)

// Heading contract (shared with the prompts): report code owns "#" and "##";
// model text may use "###" and deeper. normalizeProse enforces it.

// lintDisabled are the markdownlint rules switched off for generated reports:
// line length, inline HTML, first-line heading, duplicate headings
// (every finding repeats the same section names), and bare URLs (the fixer
// wraps them in <> and swallows trailing commas).
var lintDisabled = map[string]bool{"MD013": true, "MD033": true, "MD041": true, "MD024": true, "MD034": true}

var reportLinter = func() *lint.Linter {
	var rs []lint.Rule
	for _, r := range rules.DefaultRules() {
		if !lintDisabled[r.ID()] {
			rs = append(rs, r)
		}
	}
	return lint.NewLinter(rs...)
}()

// lintFix auto-fixes generated markdown. It never fails: on any panic the
// original text is returned unchanged. Deterministic (fixed rule set).
func lintFix(text string) string { return lintFixWith(reportLinter.Fix, text) }

func lintFixWith(fix func([]byte) []byte, text string) (out string) {
	defer func() {
		if recover() != nil {
			out = text
		}
	}()
	return string(fix([]byte(text)))
}

// WriteMarkdown lints, auto-fixes, and atomically writes a markdown artifact.
func WriteMarkdown(path, text string) error {
	return AtomicWriteText(path, lintFix(text))
}

var (
	fenceOpenRe = regexp.MustCompile("^ {0,3}(`{3,}|~{3,})(.*)$")
	headingRe   = regexp.MustCompile(`^( {0,3})(#{1,6})([ \t].*|)$`)
)

// fenceTracker follows fenced-code state line by line.
type fenceTracker struct {
	ch byte
	n  int
	in bool
}

// inFence reports whether line is inside (or is a delimiter of) a fenced block.
func (t *fenceTracker) inFence(line string) bool {
	m := fenceOpenRe.FindStringSubmatch(line)
	if !t.in {
		if m != nil && !(m[1][0] == '`' && strings.Contains(m[2], "`")) {
			t.in, t.ch, t.n = true, m[1][0], len(m[1])
			return true
		}
		return false
	}
	if m != nil && m[1][0] == t.ch && len(m[1]) >= t.n && strings.TrimSpace(m[2]) == "" {
		t.in = false
	}
	return true
}

func hasFence(s string) bool {
	var t fenceTracker
	for _, l := range strings.Split(s, "\n") {
		if t.inFence(l) {
			return true
		}
	}
	return false
}

// stripWrappingFence removes ONE fence (plain, markdown or md) wrapping the
// whole text, when that fence is not closed before the last line.
func stripWrappingFence(s string) string {
	s = strings.TrimSpace(s)
	lines := strings.Split(s, "\n")
	if len(lines) < 2 {
		return s
	}
	m := fenceOpenRe.FindStringSubmatch(lines[0])
	if m == nil {
		return s
	}
	switch strings.ToLower(strings.TrimSpace(m[2])) {
	case "", "markdown", "md":
	default:
		return s
	}
	lm := fenceOpenRe.FindStringSubmatch(strings.TrimRight(lines[len(lines)-1], " \t"))
	if lm == nil || lm[1][0] != m[1][0] || len(lm[1]) < len(m[1]) || strings.TrimSpace(lm[2]) != "" {
		return s
	}
	var t fenceTracker
	t.inFence(lines[0])
	for _, l := range lines[1 : len(lines)-1] {
		t.inFence(l)
		if !t.in { // the opener closed early: it does not wrap everything
			return s
		}
	}
	return strings.TrimSpace(strings.Join(lines[1:len(lines)-1], "\n"))
}

// demoteHeadings shifts headings outside fenced code so the shallowest sits at
// level 3 (relative order preserved, capped at 6).
func demoteHeadings(s string) string {
	lines := strings.Split(s, "\n")
	var t fenceTracker
	shallow := 7
	for _, l := range lines {
		if t.inFence(l) {
			continue
		}
		if m := headingRe.FindStringSubmatch(l); m != nil && len(m[2]) < shallow {
			shallow = len(m[2])
		}
	}
	if shallow >= 3 {
		return s
	}
	shift := 3 - shallow
	t = fenceTracker{}
	for i, l := range lines {
		if t.inFence(l) {
			continue
		}
		if m := headingRe.FindStringSubmatch(l); m != nil {
			n := len(m[2]) + shift
			if n > 6 {
				n = 6
			}
			lines[i] = m[1] + strings.Repeat("#", n) + m[3]
		}
	}
	return strings.Join(lines, "\n")
}

// normalizeProse prepares model-written prose for insertion under a "##"
// section heading: one wrapping fence stripped, headings demoted to ### or lower.
func normalizeProse(s string) string {
	return strings.TrimSpace(demoteHeadings(stripWrappingFence(s)))
}

var (
	httpReqRe    = regexp.MustCompile(`^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|TRACE|CONNECT) \S+( HTTP/[0-9.]+)?$`)
	httpRespRe   = regexp.MustCompile(`^HTTP/[0-9.]+ \d{3}`)
	httpHeaderRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]*: `)
	pyRe         = regexp.MustCompile(`(?m)^(import \w|from \S+ import |def \w+\(|class \w+.*:$|print\()`)
	nodeRe       = regexp.MustCompile(`(?m)^(const |let |var \w+ ?=|require\(|console\.log|async function|function \w+\(|import .* from )`)
	shellCmdRe   = regexp.MustCompile(`^(curl|wget|nmap|sqlmap|nc|ncat|ffuf|gobuster|nikto|echo|cat|python3?|sudo|ssh|git|docker|export|for|while) `)
)

// sniffLang guesses a fence language for raw output or PoC code: python, node,
// bash, sh, http, json, or text.
func sniffLang(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "text"
	}
	lines := strings.Split(s, "\n")
	first := strings.TrimSpace(lines[0])
	if strings.HasPrefix(first, "#!") {
		switch {
		case strings.Contains(first, "python"):
			return "python"
		case strings.Contains(first, "node"):
			return "node"
		case strings.HasSuffix(first, "/sh"), strings.HasSuffix(first, " sh"):
			return "sh"
		case strings.Contains(first, "bash"), strings.Contains(first, "zsh"):
			return "bash"
		}
		return "text"
	}
	if s[0] == '{' || s[0] == '[' {
		if json.Valid([]byte(s)) || (s[0] == '{' && strings.HasSuffix(s, "}")) {
			return "json"
		}
	}
	second := ""
	if len(lines) > 1 {
		second = strings.TrimSpace(lines[1])
	}
	if httpRespRe.MatchString(first) || httpReqRe.MatchString(first) && (strings.Contains(first, " HTTP/") || httpHeaderRe.MatchString(second)) {
		return "http"
	}
	if pyRe.MatchString(s) {
		return "python"
	}
	if nodeRe.MatchString(s) {
		return "node"
	}
	if strings.HasPrefix(first, "$ ") || strings.HasPrefix(first, "# ") || shellCmdRe.MatchString(first) {
		return "bash"
	}
	return "text"
}

// fenceEvidence leaves already-fenced or prose evidence alone and wraps raw
// output (requests, responses, JSON, shell sessions, logs) in a language-tagged fence.
func fenceEvidence(s string) string {
	s = strings.Trim(s, "\r\n")
	if strings.TrimSpace(s) == "" || hasFence(s) {
		return s
	}
	lang := sniffLang(s)
	if lang == "text" && !looksLikeRawOutput(s) {
		return s
	}
	fence := safeFence(s)
	return fence + lang + "\n" + s + "\n" + fence
}

// looksLikeRawOutput: any indented line, or multi-line text where fewer than
// half the non-blank lines read as sentences or markdown list items.
func looksLikeRawOutput(s string) bool {
	total, prose := 0, 0
	for _, l := range strings.Split(s, "\n") {
		t := strings.TrimSpace(l)
		if t == "" {
			continue
		}
		total++
		if strings.HasPrefix(l, "    ") || strings.HasPrefix(l, "\t") {
			return true
		}
		if strings.HasSuffix(t, ".") || strings.HasSuffix(t, "!") || strings.HasSuffix(t, "?") || strings.HasSuffix(t, ":") ||
			strings.HasPrefix(t, "- ") || strings.HasPrefix(t, "* ") || strings.HasPrefix(t, "> ") {
			prose++
		}
	}
	return total >= 2 && prose*2 < total
}

// cell escapes a value for a markdown table cell; empty becomes an em dash.
func cell(s string) string {
	s = strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ", "|", `\|`).Replace(strings.TrimSpace(s))
	if s == "" {
		return "—"
	}
	return s
}

func sevSortRank(s string) int {
	if r, ok := severityOrder[strings.ToLower(strings.TrimSpace(s))]; ok {
		return r
	}
	return 5
}

// FindingsSummary renders the "## Findings Summary" section from confirmed
// findings (leads and rejected entries excluded), sorted by severity then ID.
func FindingsSummary(findings []Finding) string {
	var rows []Finding
	for _, f := range findings {
		if f.EffectiveStatus() == "confirmed" {
			rows = append(rows, f)
		}
	}
	if len(rows) == 0 {
		return "## Findings Summary\n\nNo confirmed findings.\n"
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if a, b := sevSortRank(rows[i].Severity), sevSortRank(rows[j].Severity); a != b {
			return a < b
		}
		return rows[i].ID < rows[j].ID
	})
	var b strings.Builder
	b.WriteString("## Findings Summary\n\n| ID | Title | Severity | CVSS | Endpoint |\n| --- | --- | --- | --- | --- |\n")
	for _, f := range rows {
		cvss, ep := "", f.Endpoint
		if f.CVSS != nil {
			cvss = trimFloat(*f.CVSS)
		}
		if ep == "" {
			ep = strings.Join(f.Endpoints, ", ")
		}
		b.WriteString("| " + cell(f.ID) + " | " + cell(f.Title) + " | " + cell(strings.ToUpper(f.Severity)) + " | " + cell(cvss) + " | " + cell(ep) + " |\n")
	}
	return b.String()
}

// ComposeBody builds the three model-written report sections under the
// "## Executive Summary" / "## Methodology" / "## Technical Analysis" headings.
func ComposeBody(summary, methodology, technical string) string {
	return "## Executive Summary\n\n" + normalizeProse(summary) +
		"\n\n## Methodology\n\n" + normalizeProse(methodology) +
		"\n\n## Technical Analysis\n\n" + normalizeProse(technical)
}
