package tui

import (
	"strconv"
	"strings"

	tea "charm.land/bubbletea/v2"
)

// modelProfileID is the provider whose catalog the model picker is showing.
// Non-lead assignment must not change the lead's selected provider.
func (p *providersPanel) modelProfileID() string {
	if p.roleTarget != "" && p.roleTarget != "lead" {
		return p.roleProvider
	}
	return p.selected
}

func (p *providersPanel) handleRolesKey(key string) tea.Cmd {
	switch key {
	case "esc":
		p.closed = true
	case "up":
		p.cursor = (p.cursor - 1 + len(agentRoleContracts)) % len(agentRoleContracts)
	case "down":
		p.cursor = (p.cursor + 1) % len(agentRoleContracts)
	case "i":
		role := agentRoleContracts[p.cursor].ID
		if role != "lead" {
			delete(p.roleModels, role)
			p.persist()
			if p.errText == "" {
				p.errText = role + " now inherits lead"
			}
		}
	case "enter":
		role := agentRoleContracts[p.cursor].ID
		p.roleTarget = role
		p.roleProvider = p.selected
		if a, ok := p.roleModels[role]; ok {
			p.roleProvider = a.ProviderID
		}
		p.stage = stageRoleProviders
		for i, pr := range p.profiles {
			if pr.ID == p.roleProvider {
				p.cursor = i
				break
			}
		}
	}
	return nil
}

func (p *providersPanel) handleRoleProvidersKey(key string) tea.Cmd {
	switch key {
	case "esc", "tab":
		p.stage, p.roleTarget, p.roleProvider = stageRoles, "", ""
		return nil
	case "up":
		if len(p.profiles) > 0 {
			p.cursor = (p.cursor - 1 + len(p.profiles)) % len(p.profiles)
		}
	case "down":
		if len(p.profiles) > 0 {
			p.cursor = (p.cursor + 1) % len(p.profiles)
		}
	case "enter":
		if p.cursor < len(p.profiles) {
			return p.openRoleProvider(p.profiles[p.cursor].ID)
		}
	}
	return nil
}

// openRoleProvider reuses the normal model-fetch/picker path without making a
// non-lead role's provider the run's new default.
func (p *providersPanel) openRoleProvider(id string) tea.Cmd {
	if p.roleTarget == "lead" {
		p.selected = id
	}
	p.roleProvider = id
	pr, _ := p.profileByID(id)
	if len(pr.Models) == 0 {
		return p.fetchModels(id, false)
	}
	p.stage = stageModels
	p.modelSel = 0
	p.filter.SetValue("")
	p.errText = ""
	return p.focus()
}

func (p *providersPanel) chooseRoleModel(choice string) tea.Cmd {
	if strings.TrimSpace(choice) == "" {
		p.errText = "pick a model"
		return nil
	}
	pr, ok := p.profileByID(p.modelProfileID())
	if !ok {
		p.errText = "provider not found · pick another"
		return nil
	}
	role := p.roleTarget
	if role == "lead" {
		pr.DefaultModel = choice
		p.setProfile(pr)
		p.selected = pr.ID
	} else {
		p.roleModels[role] = roleModelAssignment{ProviderID: pr.ID, Model: choice}
	}
	p.roleTarget, p.roleProvider = "", ""
	p.stage = stageRoles
	for i, contract := range agentRoleContracts {
		if contract.ID == role {
			p.cursor = i
			break
		}
	}
	p.persist()
	if p.errText == "" {
		p.errText = role + " · " + pr.Label + " · " + choice
	}
	return p.focus()
}

func (p *providersPanel) roleRows(top, inner int) ([]string, []hitRect) {
	lines := []string{p.muted("agent roles · choose a role to assign")}
	var hits []hitRect
	for i, contract := range agentRoleContracts {
		row := padRight(contract.ID, 10) + padRight(contract.Function, 52) + roleAssignmentLabel(contract.ID, p.roleModels, p.profiles)
		lines = append(lines, p.row(i == p.cursor, p.hover == hitProvRole+strconv.Itoa(i), row))
		hits = append(hits, boxRow(hitProvRole+strconv.Itoa(i), top+len(lines)-1, inner))
	}
	lines = append(lines, "", p.muted("↑↓ select · enter assign · i use lead · tab providers · esc done"))
	return lines, hits
}

func (p *providersPanel) roleProviderRows(top, inner int) ([]string, []hitRect) {
	lines := []string{p.muted("agent roles › " + p.roleTarget + " · choose a provider")}
	var hits []hitRect
	if len(p.profiles) == 0 {
		lines = append(lines, p.muted("no providers yet · connect one on the providers tab"))
	}
	for i, pr := range p.profiles {
		row := padRight(pr.Label, 24) + pr.BaseURL
		lines = append(lines, p.row(i == p.cursor, p.hover == hitProvRoleProvider+strconv.Itoa(i), row))
		hits = append(hits, boxRow(hitProvRoleProvider+strconv.Itoa(i), top+len(lines)-1, inner))
	}
	lines = append(lines, "", p.muted("↑↓ select · enter choose model · esc roles"))
	return lines, hits
}

// clickRole is the mouse equivalent of the two role-list keyboards. As with
// the provider list, the first click selects and the second activates.
func (p *providersPanel) clickRole(id string) (bool, tea.Cmd) {
	switch {
	case strings.HasPrefix(id, hitProvRole):
		n, ok := hitIndex(id, hitProvRole)
		if !ok || p.stage != stageRoles || n >= len(agentRoleContracts) {
			return true, nil
		}
		if p.cursor == n {
			return true, p.handleRolesKey("enter")
		}
		p.cursor = n
		return true, nil
	case strings.HasPrefix(id, hitProvRoleProvider):
		n, ok := hitIndex(id, hitProvRoleProvider)
		if !ok || p.stage != stageRoleProviders || n >= len(p.profiles) {
			return true, nil
		}
		if p.cursor == n {
			return true, p.handleRoleProvidersKey("enter")
		}
		p.cursor = n
		return true, nil
	}
	return false, nil
}

// settingsTab is which /settings tab this panel is showing: roles while a
// role is being assigned, model otherwise.
func (p *providersPanel) settingsTab() int {
	if p.stage == stageRoles || p.stage == stageRoleProviders || p.roleTarget != "" {
		return setRoles
	}
	return setModel
}

// atTabLevel is true on the two list stages, where tab keys and tab clicks
// switch tabs. Mid-flow stages (a key being typed, a fetch) keep them: esc
// backs out first, so a stray click never abandons a connect.
func (p *providersPanel) atTabLevel() bool {
	return (p.stage == stageProfiles && !p.confirmDelete) || p.stage == stageRoles
}

// gotoTab switches between this panel's two tabs, or closes it with goTab
// set so the welcome screen opens the panel that owns the tab.
func (p *providersPanel) gotoTab(n int) {
	switch n = wrapIndex(n, len(settingsTabs)); n {
	case setModel:
		p.stage, p.cursor = stageProfiles, 0
		p.clampCursor()
	case setRoles:
		p.stage, p.cursor = stageRoles, 0
	default:
		p.goTab, p.closed = n, true
	}
}
