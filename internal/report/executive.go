package report

import (
	"path/filepath"
	"strings"
)

// WriteExecutiveReport writes penetration_test_report.md with the fixed
// preamble. Body is markdown (see ComposeBody); for a no-model run it must
// state plainly that no analysis happened. Section order: Executive Summary,
// Findings Summary (generated from the confirmed findings), Methodology,
// Technical Analysis. A body without a "## Methodology" heading gets the
// findings summary appended.
func WriteExecutiveReport(runDir, body, generatedAt string, findings []Finding) error {
	var b strings.Builder
	b.WriteString("# Security Penetration Test Report\n\n")
	b.WriteString("**Generated:** " + generatedAt + "\n\n")
	body = strings.TrimSpace(body)
	summary := FindingsSummary(findings)
	if i := strings.Index(body, "\n## Methodology\n"); i >= 0 {
		b.WriteString(body[:i] + "\n\n" + summary + body[i:])
	} else {
		b.WriteString(body + "\n\n" + summary)
	}
	b.WriteString("\n")
	return WriteMarkdown(filepath.Join(runDir, "penetration_test_report.md"), b.String())
}
