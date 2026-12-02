package report

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// WriteLeads writes leads.json: the audit trail of unconfirmed findings
// (Status == lead). It is never part of the customer-facing report
// (vulnerabilities.json/csv, markdown) — confirm_finding promotes an
// entry out of it, drop_lead closes it as rejected.
func WriteLeads(runDir string, leads []Finding) error {
	if leads == nil {
		leads = []Finding{}
	}
	return WriteJSON(filepath.Join(runDir, "leads.json"), leads)
}

// ReadLeads reads leads.json. A missing file means no open leads (including
// every pre-recall-v1 run, which never wrote one).
func ReadLeads(runDir string) ([]Finding, error) {
	data, err := os.ReadFile(filepath.Join(runDir, "leads.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return []Finding{}, nil
		}
		return nil, err
	}
	var leads []Finding
	if err := json.Unmarshal(data, &leads); err != nil {
		return nil, err
	}
	if leads == nil {
		leads = []Finding{}
	}
	return leads, nil
}
