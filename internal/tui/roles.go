package tui

import (
	"fmt"
	"strings"

	"parrier/internal/config"
)

// roleModelAssignment is the persisted, secret-free role route. The provider
// profile owns credentials; this is only a reference plus a model id.
type roleModelAssignment struct {
	ProviderID string `json:"provider_id"`
	Model      string `json:"model"`
}

type roleContract struct {
	ID       string
	Function string
}

// agentRoleContracts is the TUI's canonical role list. Lead uses the selected
// provider profile; every other role may override it here.
var agentRoleContracts = []roleContract{
	{ID: "lead", Function: "Plan, coordinate, and finish the engagement"},
	{ID: "recon", Function: "Map surfaces · never confirms findings"},
	{ID: "exploit", Function: "Test promising attack paths within scope"},
	{ID: "validate", Function: "Reproduce or reject findings · verify impact"},
	{ID: "report", Function: "Turn validated evidence into artifacts"},
	{ID: "cleanup", Function: "Restore target and device state"},
	{ID: "reviewer", Function: "Independently audit evidence and coverage"},
}

func copyRoleAssignments(in map[string]roleModelAssignment) map[string]roleModelAssignment {
	out := make(map[string]roleModelAssignment, len(in))
	for role, assignment := range in {
		out[role] = assignment
	}
	return out
}

func profileByID(profiles []providerProfile, id string) (providerProfile, bool) {
	for _, pr := range profiles {
		if pr.ID == id {
			return pr, true
		}
	}
	return providerProfile{}, false
}

// resolveRoleModels turns the TUI's secret-free assignments into complete
// launch connections. Incomplete pricing is returned separately so launch can
// go unbudgeted instead of charging one provider's rates for another.
func resolveRoleModels(assignments map[string]roleModelAssignment, profiles []providerProfile) (config.RoleModels, bool, error) {
	out := config.RoleModels{}
	incompletePricing := false
	for _, contract := range agentRoleContracts {
		role := contract.ID
		if role == "lead" {
			continue
		}
		assignment, ok := assignments[role]
		if !ok {
			continue
		}
		pr, found := profileByID(profiles, assignment.ProviderID)
		if !found || strings.TrimSpace(assignment.Model) == "" {
			return nil, incompletePricing, fmt.Errorf("%s needs a provider/model assignment", role)
		}
		out[role] = config.RoleModel{
			Model: assignment.Model, APIKey: pr.APIKey, BaseURL: pr.BaseURL, Protocol: pr.Protocol,
		}
		if pr.Prices != nil {
			rm := out[role]
			rm.InputMtok, rm.CachedInputMtok, rm.OutputMtok = pr.Prices.InputMtok, pr.Prices.CachedInputMtok, pr.Prices.OutputMtok
			out[role] = rm
		}
		incompletePricing = incompletePricing || !pr.Prices.complete()
	}
	return out, incompletePricing, nil
}

// roleAssignmentLabel is one panel row's route, including a broken provider
// reference honestly instead of silently inheriting the lead.
func roleAssignmentLabel(role string, assignments map[string]roleModelAssignment, profiles []providerProfile) string {
	assignment, ok := assignments[role]
	if !ok {
		return "inherit lead"
	}
	pr, found := profileByID(profiles, assignment.ProviderID)
	if !found || strings.TrimSpace(assignment.Model) == "" {
		return "needs assignment"
	}
	return pr.Label + " · " + assignment.Model
}

// roleModelSummary makes the launch/welcome strip show which roles diverge.
func roleModelSummary(assignments map[string]roleModelAssignment) string {
	if len(assignments) == 0 {
		return ""
	}
	parts := make([]string, 0, len(agentRoleContracts))
	for _, contract := range agentRoleContracts {
		if contract.ID == "lead" {
			continue
		}
		if a, ok := assignments[contract.ID]; ok {
			parts = append(parts, contract.ID+":"+a.Model)
		}
	}
	inherited := len(agentRoleContracts) - 1 - len(parts)
	if inherited > 0 {
		parts = append(parts, fmt.Sprintf("%d use lead", inherited))
	}
	return strings.Join(parts, " · ")
}

func roleSuffix(assignments map[string]roleModelAssignment) string {
	if summary := roleModelSummary(assignments); summary != "" {
		return " | " + summary
	}
	return ""
}
