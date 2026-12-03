package agent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"

	"parrier/internal/tools"
)

const (
	sharedStateMaxFindings = 20
	sharedStateMaxCoverage = 30
	sharedStateMaxNotes    = 15
)

type sharedStateArgs struct {
	Query string `json:"query,omitempty" jsonschema:"description=Case-insensitive filter on endpoint, title, CWE or vuln class (e.g. /api/users or IDOR). Omit for the most recent entries."`
}

// NewSharedStateTool is the worker's read-only view of what the run already
// knows: findings (with lead/confirmed status), coverage rows and the tail of
// notes.md. Workers call it before filing or probing so they skip surfaces
// siblings already covered and do not treat unconfirmed leads as fact.
func NewSharedStateTool(lc *lifecycle, ws *tools.Workspace) (tool.InvokableTool, error) {
	return utils.InferTool("shared_state",
		"Read-only view of what the run already knows: findings (status lead/confirmed/rejected), coverage rows and recent shared notes. Check it before testing a surface or filing a finding. Pass query to filter by endpoint, title, CWE or vuln class.",
		func(ctx context.Context, in *sharedStateArgs) (string, error) {
			q := strings.ToLower(strings.TrimSpace(in.Query))
			match := func(fields ...string) bool {
				if q == "" {
					return true
				}
				for _, f := range fields {
					if strings.Contains(strings.ToLower(f), q) {
						return true
					}
				}
				return false
			}
			clip := func(s string, n int) string {
				if r := []rune(s); len(r) > n {
					return string(r[:n]) + "…"
				}
				return s
			}
			var b strings.Builder

			var fl []string
			for _, f := range lc.Findings() {
				if match(f.Title, f.Endpoint, strings.Join(f.Endpoints, " "), f.CWE, f.CVE, f.FindingClass) {
					fl = append(fl, fmt.Sprintf("  - %s [%s] %s (%s) %s", f.ID, f.Severity, clip(f.Title, 80), f.EffectiveStatus(), clip(f.Endpoint, 80)))
				}
			}
			fmt.Fprintf(&b, "findings (%d):\n%s", len(fl), tailLines(fl, sharedStateMaxFindings))

			var cl []string
			for _, e := range lc.CoverageEntries() {
				if match(e.Surface, e.RiskArea, e.VulnClass) {
					cl = append(cl, fmt.Sprintf("  - %s — %s (%s)%s", clip(e.Surface, 80), clip(e.RiskArea, 40), e.Outcome, coverageTag(e)))
				}
			}
			fmt.Fprintf(&b, "coverage (%d):\n%s", len(cl), tailLines(cl, sharedStateMaxCoverage))

			var nl []string
			if raw, err := os.ReadFile(filepath.Join(ws.Root, "notes.md")); err == nil {
				for _, ln := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
					if ln != "" && match(ln) {
						nl = append(nl, "  "+clip(ln, 200))
					}
				}
			}
			fmt.Fprintf(&b, "notes (%d):\n%s", len(nl), tailLines(nl, sharedStateMaxNotes))
			return b.String(), nil
		})
}

// tailLines keeps the newest n lines; "  none\n" when empty.
func tailLines(lines []string, n int) string {
	if len(lines) == 0 {
		return "  none\n"
	}
	var b strings.Builder
	if len(lines) > n {
		fmt.Fprintf(&b, "  …%d older omitted (narrow with query)\n", len(lines)-n)
		lines = lines[len(lines)-n:]
	}
	return b.String() + strings.Join(lines, "\n") + "\n"
}
