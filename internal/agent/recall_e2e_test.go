package agent

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"parrier/internal/report"
)

// leadLeadReply is coverageReply/findingReply's lead-only sibling: it files a
// LEAD instead of a confirmed finding.
func leadLeadReply() scriptReply {
	return scriptReply{
		prompt: 100, completion: 15,
		tools: []scriptTool{{id: "call-lead", name: "record_lead", args: `{
			"title":"Possible SQL injection in login","severity":"high",
			"description":"500 on a quote character; not yet reproduced deterministically.",
			"evidence":"single anomalous 500 response"
		}`}},
	}
}

// TestE2ELeadStaysOutOfVulnerabilitiesUntilConfirmed is the recall-v1 report
// separation scenario: a lead is never in the customer-facing report
// (vulnerabilities.json/csv) while open — it lives in leads.json, the
// audit trail — until confirm_finding promotes it.
func TestE2ELeadStaysOutOfVulnerabilitiesUntilConfirmed(t *testing.T) {
	script := &providerScript{replies: []scriptReply{
		coverageReply(), leadLeadReply(),
		{content: "still thinking 0", prompt: 20, completion: 5},
		{content: "still thinking 1", prompt: 20, completion: 5},
		{content: "still thinking 2", prompt: 20, completion: 5},
		{content: "still thinking 3", prompt: 20, completion: 5},
	}}
	server := script.server(t)
	defer server.Close()

	var out strings.Builder
	opts := pricedOptions(t, &out, server.URL, 0)
	res, err := RunHeadless(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	// The open lead refuses finish_scan (never reached here: the script runs
	// out first), so the run stops as text_only_stop — finalize still writes
	// every artifact for the work done so far.
	if res.ExitCode != 3 || res.Reason != "text_only_stop" {
		t.Fatalf("result=%+v", res)
	}

	var findings []report.Finding
	readJSONFile(t, filepath.Join(res.RunDir, "vulnerabilities.json"), &findings)
	if len(findings) != 0 {
		t.Fatalf("an open lead must not be in vulnerabilities.json: %+v", findings)
	}
	var leads []report.Finding
	readJSONFile(t, filepath.Join(res.RunDir, "leads.json"), &leads)
	if len(leads) != 1 || leads[0].ID != "vuln-0001" || leads[0].Status != "lead" {
		t.Fatalf("leads.json=%+v", leads)
	}
	if leads[0].Title != "Possible SQL injection in login" {
		t.Fatalf("lead content missing: %+v", leads[0])
	}

	evs := parseEvents(t, out.String())
	leadEvents := decodeTyped[struct {
		ID string `json:"id"`
	}](t, evs, "finding_lead_recorded")
	if len(leadEvents) != 1 || leadEvents[0].ID != "vuln-0001" {
		t.Fatalf("finding_lead_recorded events=%+v", leadEvents)
	}
	if n := decodeTyped[struct{}](t, evs, "finding_recorded"); len(n) != 0 {
		t.Fatalf("a lead must not emit finding_recorded: %d", len(n))
	}
}

// TestE2ELeadConfirmedEndsUpInVulnerabilitiesNotLeads completes the scenario:
// record_lead -> confirm_finding -> confirmed. The promoted finding is in
// vulnerabilities.json; leads.json is empty (nothing stays open).
func TestE2ELeadConfirmedEndsUpInVulnerabilitiesNotLeads(t *testing.T) {
	confirmArgs := marshalJSON(map[string]any{
		"id": "vuln-0001", "evidence": "reproduced: ' OR 1=1 -- returns every row",
		"validated_by": "lead", "repro_transcript": "see workspace/.tool-output/req-1",
	})
	impactArgs := marshalJSON(map[string]any{
		"finding_id": "vuln-0001", "status": "not_exploitable", "evidence": "no escalation path found",
	})
	script := &providerScript{replies: []scriptReply{
		coverageReply(),
		leadLeadReply(),
		{prompt: 100, completion: 15, tools: []scriptTool{{id: "call-confirm", name: "confirm_finding", args: confirmArgs}}},
		{prompt: 100, completion: 10, tools: []scriptTool{{id: "call-impact", name: "record_impact", args: impactArgs}}},
		finishReply(),
		finalReply(),
	}}
	server := script.server(t)
	defer server.Close()

	var out strings.Builder
	opts := pricedOptions(t, &out, server.URL, 0)
	res, err := RunHeadless(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 2 || res.Reason != "finished_by_tool" {
		t.Fatalf("result=%+v", res)
	}

	var findings []report.Finding
	readJSONFile(t, filepath.Join(res.RunDir, "vulnerabilities.json"), &findings)
	if len(findings) != 1 || findings[0].ID != "vuln-0001" || findings[0].Status != "confirmed" ||
		findings[0].ValidatedBy != "lead" || findings[0].ImpactStatus != "not_exploitable" {
		t.Fatalf("vulnerabilities.json=%+v", findings)
	}
	var leads []report.Finding
	readJSONFile(t, filepath.Join(res.RunDir, "leads.json"), &leads)
	if len(leads) != 0 {
		t.Fatalf("a confirmed finding must not remain in leads.json: %+v", leads)
	}
}

// TestE2EPursueFindingDelegatesToOwningWorker is pursue_finding's delegation
// path: the lead hands a finding with unproven impact to the worker that
// already recorded it (resolved via lifecycle.touched), continuing that
// worker's own transcript for a follow-up turn. The worker records
// impact_status=proven; finish_scan then succeeds with no unproven impact
// left.
func TestE2EPursueFindingDelegatesToOwningWorker(t *testing.T) {
	leadSpawn := scriptReply{prompt: 100, completion: 10, tools: []scriptTool{{id: "spawn", name: "spawn_agents", args: `{"agents":[{"role":"exploit","task":"find and escalate the login flaw"}]}`}}}
	leadInvoke := scriptReply{prompt: 100, completion: 10, tools: []scriptTool{{id: "call", name: "exploit", args: `{"request":"find and escalate the login flaw"}`}}}
	leadCoverage := scriptReply{prompt: 100, completion: 10, tools: []scriptTool{{id: "cov", name: "record_coverage", args: `{"surface":"POST /login","risk_area":"SQL injection","outcome":"reported","evidence":"worker reproduced it"}`}}}
	leadPursue := scriptReply{prompt: 100, completion: 10, tools: []scriptTool{{id: "pursue", name: "pursue_finding", args: `{"finding_id":"vuln-0001","instruction":"escalate past the login form if possible"}`}}}
	leadFinish := finishReply()
	leadFinal := finalReply()

	workerFinding := scriptReply{prompt: 100, completion: 20, tools: []scriptTool{{id: "wf", name: "record_finding", args: `{"title":"SQLi in login","severity":"critical","description":"confirmed injection","evidence":"' OR 1=1 --","cvss_score":9.8}`}}}
	workerFinish1 := scriptReply{prompt: 100, completion: 10, tools: []scriptTool{{id: "wfin1", name: "agent_finish", args: `{"summary":"found and filed SQLi","success":true}`}}}
	workerImpact := scriptReply{prompt: 100, completion: 15, tools: []scriptTool{{id: "wimp", name: "record_impact", args: `{"finding_id":"vuln-0001","status":"proven","evidence":"dumped admin credentials and authenticated as admin","escalation_path":["SQLi","dump admin creds","full account takeover"],"capabilities":["READ","CRED"]}`}}}
	workerFinish2 := scriptReply{prompt: 100, completion: 10, tools: []scriptTool{{id: "wfin2", name: "agent_finish", args: `{"summary":"escalated to full takeover","success":true}`}}}

	script := &routingProvider{queues: map[string][]scriptReply{
		"lead":   {leadSpawn, leadInvoke, waitWorkersReply(), leadCoverage, leadPursue, waitWorkersReply(), leadFinish, leadFinal},
		"worker": {workerFinding, workerFinish1, workerImpact, workerFinish2},
	}}
	server := script.server(t)
	defer server.Close()

	var out strings.Builder
	opts := graphOptions(t, &out, server.URL, 0)
	// Two wait_for_workers turns (worker run, then the pursuit) on top of the
	// six scripted lead turns.
	opts.Settings.MaxTurns = 12
	res, err := RunHeadless(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 2 || res.Reason != "finished_by_tool" {
		t.Fatalf("result=%+v", res)
	}

	var findings []report.Finding
	readJSONFile(t, filepath.Join(res.RunDir, "vulnerabilities.json"), &findings)
	if len(findings) != 1 || findings[0].ID != "vuln-0001" || findings[0].ImpactStatus != "proven" ||
		len(findings[0].Capabilities) != 2 || len(findings[0].EscalationPath) != 3 {
		t.Fatalf("vulnerabilities.json=%+v", findings)
	}

	evs := parseEvents(t, out.String())
	pursuit := decodeTyped[struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}](t, evs, "pursuit_started")
	if len(pursuit) != 1 || pursuit[0].ID != "vuln-0001" || pursuit[0].Name != "exploit" {
		t.Fatalf("pursuit_started=%+v", pursuit)
	}
	proven := decodeTyped[struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}](t, evs, "impact_proven")
	if len(proven) != 1 || proven[0].ID != "vuln-0001" || proven[0].Name != "exploit" {
		t.Fatalf("impact_proven=%+v", proven)
	}
	transitions := decodeTyped[struct {
		ID         string `json:"id"`
		FromStatus string `json:"from_status"`
		ToStatus   string `json:"to_status"`
	}](t, evs, "finding_status_changed")
	// ImpactStatus starts empty (read as unproven for medium+ findings, see
	// report.Finding.ImpactStatus); record_impact's transition reflects that.
	found := false
	for _, tr := range transitions {
		if tr.ID == "vuln-0001" && tr.FromStatus == "impact:" && tr.ToStatus == "impact:proven" {
			found = true
		}
	}
	if !found || len(transitions) != 1 {
		t.Fatalf("finding_status_changed impact transition missing/duplicated: %+v", transitions)
	}
}
