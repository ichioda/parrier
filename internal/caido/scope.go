package caido

import (
	"context"
	"fmt"
	"sort"
	"strings"
)

// Scope is one Caido scope (allow/deny glob rules).
type Scope struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Allowlist []string `json:"allowlist"`
	Denylist  []string `json:"denylist"`
	Indexed   bool     `json:"indexed,omitempty"`
}

const scopeFull = `fragment ScopeFull on Scope { id name allowlist denylist indexed }`

// ScopeRules performs one scope CRUD action and returns the payload the tool
// layer reports. Empty allowlist means "allow all"; denylist always wins.
func (c *Client) ScopeRules(ctx context.Context, action string, allowlist, denylist []string, scopeID, scopeName string) (map[string]any, error) {
	if err := c.EnsureToken(ctx); err != nil {
		return nil, err
	}
	action = strings.ToLower(strings.TrimSpace(action))
	scopeID = strings.TrimSpace(scopeID)
	scopeName = strings.TrimSpace(scopeName)
	switch action {
	case "list":
		var data struct {
			Scopes []wireScope `json:"scopes"`
		}
		if err := c.query(ctx, `query Scopes { scopes { ...ScopeFull } } `+scopeFull, nil, &data); err != nil {
			return nil, err
		}
		scopes := make([]Scope, 0, len(data.Scopes))
		for _, wire := range data.Scopes {
			scopes = append(scopes, wire.toScope())
		}
		if len(scopes) > maxScopes {
			scopes = scopes[:maxScopes]
		}
		return map[string]any{"scopes": scopes}, nil
	case "get":
		if scopeID == "" {
			return nil, fmt.Errorf("scope_id is required for action=get")
		}
		var data struct {
			Scope *wireScope `json:"scope"`
		}
		if err := c.query(ctx, `query Scope($id:ID!){ scope(id:$id){ ...ScopeFull } } `+scopeFull, map[string]any{"id": scopeID}, &data); err != nil {
			return nil, err
		}
		if data.Scope == nil {
			return nil, fmt.Errorf("Caido scope %s not found", scopeID)
		}
		scope := data.Scope.toScope()
		return map[string]any{"scope": scope}, nil
	case "create":
		if scopeName == "" {
			return nil, fmt.Errorf("scope_name is required for action=create")
		}
		input := map[string]any{"name": scopeName, "allowlist": nonNil(allowlist), "denylist": nonNil(denylist)}
		var data struct {
			CreateScope scopePayload `json:"createScope"`
		}
		if err := c.query(ctx, `mutation CreateScope($input:CreateScopeInput!){ createScope(input:$input){ error{__typename code} scope{ ...ScopeFull } } } `+scopeFull, map[string]any{"input": input}, &data); err != nil {
			return nil, err
		}
		return data.CreateScope.result("create")
	case "update":
		if scopeID == "" || scopeName == "" {
			return nil, fmt.Errorf("scope_id and scope_name are required for action=update")
		}
		input := map[string]any{"name": scopeName, "allowlist": nonNil(allowlist), "denylist": nonNil(denylist)}
		var data struct {
			UpdateScope scopePayload `json:"updateScope"`
		}
		if err := c.query(ctx, `mutation UpdateScope($id:ID!,$input:UpdateScopeInput!){ updateScope(id:$id,input:$input){ error{__typename code} scope{ ...ScopeFull } } } `+scopeFull, map[string]any{"id": scopeID, "input": input}, &data); err != nil {
			return nil, err
		}
		return data.UpdateScope.result("update")
	case "delete":
		if scopeID == "" {
			return nil, fmt.Errorf("scope_id is required for action=delete")
		}
		var data struct {
			DeleteScope struct {
				DeletedID string `json:"deletedId"`
			} `json:"deleteScope"`
		}
		if err := c.query(ctx, `mutation DeleteScope($id:ID!){ deleteScope(id:$id){ deletedId } }`, map[string]any{"id": scopeID}, &data); err != nil {
			return nil, err
		}
		return map[string]any{"deleted": data.DeleteScope.DeletedID}, nil
	default:
		return nil, fmt.Errorf("unknown scope action %q (want get, list, create, update, or delete)", action)
	}
}

const maxScopes = 100

type wireScope struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Allowlist []string `json:"allowlist"`
	Denylist  []string `json:"denylist"`
	Indexed   bool     `json:"indexed"`
}

func (w wireScope) toScope() Scope {
	return Scope{ID: w.ID, Name: w.Name, Allowlist: nonNil(w.Allowlist), Denylist: nonNil(w.Denylist), Indexed: w.Indexed}
}

type scopePayload struct {
	Error *struct {
		TypeName string   `json:"__typename"`
		Code     string   `json:"code"`
		Terms    []string `json:"terms"`
	} `json:"error"`
	Scope *wireScope `json:"scope"`
}

func (p scopePayload) result(action string) (map[string]any, error) {
	if p.Error != nil {
		detail := strings.TrimSpace(p.Error.Code)
		if len(p.Error.Terms) > 0 {
			sort.Strings(p.Error.Terms)
			detail += " terms=" + strings.Join(p.Error.Terms, ",")
		}
		return nil, fmt.Errorf("Caido scope %s failed: %s %s", action, p.Error.TypeName, detail)
	}
	if p.Scope == nil {
		return nil, fmt.Errorf("Caido scope %s returned no scope", action)
	}
	scope := p.Scope.toScope()
	return map[string]any{"scope": scope}, nil
}

func nonNil(items []string) []string {
	if items == nil {
		return []string{}
	}
	return items
}
