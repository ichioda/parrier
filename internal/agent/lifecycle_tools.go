package agent

import (
	"context"
	"fmt"
	"strings"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"
)

// LifecycleTools builds the lead's run-mutating tools.
func LifecycleTools(l *lifecycle) ([]tool.InvokableTool, error) {
	return LifecycleToolsFor(l, "lead", true)
}

// LifecycleToolsFor builds the shared finding/coverage tools for one agent.
// finish_scan is lead-only; workers terminate with agent_finish instead.
func LifecycleToolsFor(l *lifecycle, agentName string, includeFinish bool) ([]tool.InvokableTool, error) {
	findingDesc := "Record or revise a security finding. The engine allocates a durable vuln-NNNN id: omit id to create, or pass an existing id to update it. Report text fields (description, evidence, impact, remediation, poc) render as GitHub Markdown: lead with impact, be specific (endpoints, parameters, payloads), use ### or deeper for headings only, fenced code blocks with a language tag for evidence and payloads, no filler or emojis. Required on create: title and severity (informational/low/medium/high/critical). Optional: description, impact, evidence, assumptions, poc, poc_script_code, cvss_score (0.0-10.0), cvss_vector, cvss_breakdown, endpoint, endpoints, method, cve, cwe, remediation, counterevidence, severity_change_conditions, confidence, confidence_rationale, http_exchange_ids, detected_at (RFC 3339; defaults to now). Before creating, check the RUN STATE findings list. A new finding with the same normalized title, an overlapping endpoint (or no endpoint), and compatible CWE/CVE is merged into the existing id. Updating an existing id records changed and dropped dependent fields in update_history. The findings artifacts are written before this returns."
	if l != nil && l.objectivePattern != "" {
		findingDesc += fmt.Sprintf("\n\nThe run objective is /%s/: at least one recorded finding must match it (id, title, description, evidence or poc) before finish_scan will succeed.", l.objectivePattern)
	}
	recordFinding, err := utils.InferTool("record_finding", findingDesc,
		func(ctx context.Context, args *recordFindingArgs) (string, error) {
			return l.RecordFinding(agentName, *args)
		})
	if err != nil {
		return nil, err
	}

	deleteFinding, err := utils.InferTool("delete_finding",
		"Delete a finding by its durable id. The JSON/CSV/markdown artifacts are rewritten immediately; ids are never reused and the withdrawal is recorded in run.json.",
		func(ctx context.Context, args *deleteFindingArgs) (string, error) {
			return l.DeleteFinding(agentName, args.ID, args.Reason)
		})
	if err != nil {
		return nil, err
	}

	coverageDesc := "Record that you reviewed a surface, and how that review closed. Record a row whenever you finish assessing a surface for a risk, including clean results. Outcomes: reported, no_issue_found, ruled_out, not_applicable, needs_follow_up. Evidence is required for every outcome except reported. Re-recording the same surface + risk area updates the row and keeps the previous outcome and evidence as history; closing a needs_follow_up row with unchanged evidence is refused. Optional vuln_class (e.g. CWE-89, OWASP-A01, SSRF, IDOR), identity (role/tenant/session tested as, e.g. user-a, admin) and depth (probe|exploit|chain, defaults to probe; unknown values are refused) turn this row into a cell in the coverage matrix the reviewer checks for gaps. Class rows are independent: one surface can and should carry several vuln_class rows (one record_coverage call per class), each judged on its own."
	if l != nil {
		// Direct field/map read, same convention as l.objectivePattern above:
		// this builds a tool description at setup time, before concurrent
		// access to the lifecycle begins.
		if classes := coverageProfileClasses[l.coverageProfile]; len(classes) > 0 {
			coverageDesc += fmt.Sprintf(" Active coverage profile %q: finish_scan refuses unless every surface you recorded has a row for each of these classes (any outcome; not_applicable needs evidence): %s.", l.coverageProfile, strings.Join(classes, ", "))
		} else {
			coverageDesc += " Active coverage profile: light (no class gate on finish_scan)."
		}
	}
	recordCoverage, err := utils.InferTool("record_coverage", coverageDesc,
		func(ctx context.Context, args *recordCoverageArgs) (string, error) {
			return l.RecordCoverage(agentName, *args)
		})
	if err != nil {
		return nil, err
	}

	leadDesc := "Record or revise a LEAD: an unconfirmed finding, same fields as record_finding (title and severity required on create), but never in the customer-facing report (vulnerabilities.json/csv, markdown) until confirm_finding promotes it, or drop_lead closes it as rejected. Use this instead of record_finding when you have not yet reproduced the issue. A new lead with the same identity as an existing finding merges into it, confirmed or not."
	recordLead, err := utils.InferTool("record_lead", leadDesc,
		func(ctx context.Context, args *recordFindingArgs) (string, error) {
			return l.RecordLead(agentName, *args)
		})
	if err != nil {
		return nil, err
	}

	confirmDesc := "Upgrade an open lead to a confirmed finding, with reproduction evidence. Refused for an unknown id, empty evidence, or a finding that is not currently an open lead."
	confirmFinding, err := utils.InferTool("confirm_finding", confirmDesc,
		func(ctx context.Context, args *confirmFindingArgs) (string, error) {
			return l.ConfirmFinding(agentName, *args)
		})
	if err != nil {
		return nil, err
	}

	impactDesc := "Record whether a finding's impact is proven (escalation demonstrated, e.g. IDOR -> token -> admin) or not_exploitable (ruled out, with evidence). A confirmed medium/high/critical finding starts unproven until this is called (or pursue_finding records it); finish_scan refuses while any such finding stays unproven."
	recordImpact, err := utils.InferTool("record_impact", impactDesc,
		func(ctx context.Context, args *recordImpactArgs) (string, error) {
			return l.RecordImpact(agentName, *args)
		})
	if err != nil {
		return nil, err
	}

	dropDesc := "Close an open lead as rejected, with a reason. Refused for an unknown id, an empty reason, or a finding that is not currently an open lead."
	dropLead, err := utils.InferTool("drop_lead", dropDesc,
		func(ctx context.Context, args *dropLeadArgs) (string, error) {
			return l.DropLead(agentName, args.ID, args.Reason)
		})
	if err != nil {
		return nil, err
	}

	finishDesc := "Finalize the scan and persist the customer-facing report. This is a terminal action: call it exactly once when all three prose sections are finished. Preconditions, checked in order: no active child agents; at least one coverage row recorded with record_coverage; the run objective (when configured) met by a recorded finding; every confirmed medium+ finding has a proven or not_exploitable impact (pursue_finding / record_impact); no open leads (confirm_finding / drop_lead); when a non-light coverage profile is active, every surface you recorded has a row for each of the profile's classes (or not_applicable with evidence); review_scan passed if required; and non-empty executive_summary, methodology and technical_analysis. Its arguments become the three report sections verbatim, rendered as GitHub Markdown in the client report: the report owns # and ## headings so use ### or deeper only; put evidence, requests, responses, command output and payloads in fenced code blocks with a language tag; write exactly None identified. for a section with nothing to report rather than inventing content; no emojis."
	if l != nil && l.objectivePattern != "" {
		finishDesc += fmt.Sprintf("\n\nThe run objective is /%s/.", l.objectivePattern)
	}
	if l != nil {
		if classes := coverageProfileClasses[l.coverageProfile]; len(classes) > 0 {
			finishDesc += fmt.Sprintf("\n\nActive coverage profile %q classes: %s.", l.coverageProfile, strings.Join(classes, ", "))
		}
	}
	finishScan, err := utils.InferTool("finish_scan", finishDesc,
		func(ctx context.Context, args *finishScanArgs) (string, error) {
			return l.Finish(*args)
		})
	if err != nil {
		return nil, err
	}

	out := []tool.InvokableTool{
		recordFinding, deleteFinding, recordCoverage,
		recordLead, confirmFinding, recordImpact, dropLead,
	}
	if includeFinish {
		out = append(out, finishScan)
		if l != nil && l.stopWhenDone {
			taskDone, err := utils.InferTool("task_done", "End the run because the operator's task is accomplished. Call it only when the task given in the operator instruction is actually accomplished, citing the CONFIRMED finding that proves it (a captured flag or secret must be in that finding's evidence). Refused for an unknown id, a lead or rejected finding, or an empty reason. On success the run stops immediately and the coverage and review gates are skipped, so never call it for leads or partial progress.",
				func(ctx context.Context, args *taskDoneArgs) (string, error) {
					return l.TaskDone(args.FindingID, args.Reason)
				})
			if err != nil {
				return nil, err
			}
			out = append(out, taskDone)
		}
	}
	return out, nil
}

func softenToolError(t tool.InvokableTool) tool.InvokableTool {
	return utils.WrapInvokableToolWithErrorHandler(t, func(_ context.Context, err error) string {
		return "ERROR: " + err.Error()
	})
}

type deleteFindingArgs struct {
	ID     string `json:"id" jsonschema:"description=Durable finding id, e.g. vuln-0001"`
	Reason string `json:"reason,omitempty" jsonschema:"description=Why the finding is withdrawn"`
}

type taskDoneArgs struct {
	FindingID string `json:"finding_id" jsonschema:"description=Id of the confirmed finding that proves the task is accomplished, e.g. vuln-0001"`
	Reason    string `json:"reason" jsonschema:"description=One line: how this finding accomplishes the operator's task"`
}

type dropLeadArgs struct {
	ID     string `json:"id" jsonschema:"description=Open lead finding id to close, e.g. vuln-0001"`
	Reason string `json:"reason" jsonschema:"description=Why this lead is being dropped"`
}
