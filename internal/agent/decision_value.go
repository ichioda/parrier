package agent

import "strings"

// decisionValue maps an operator decision to the resume value the interrupted
// tool expects: approval -> *ApprovalDecision, decision -> the chosen answer.
// Shared by the lead's resume path and background workers' resume path.
func decisionValue(kind string, it OperatorItem) any {
	switch kind {
	case "approval":
		return &ApprovalDecision{
			Approved: strings.EqualFold(strings.TrimSpace(it.Decision), "approve"),
			Scope:    it.Scope,
			Reason:   it.Reason,
		}
	case "decision":
		return it.Decision
	default:
		return nil
	}
}
