package agent

import (
	"sort"
	"sync"

	"parrier/internal/report"
)

// agentRegistry is the runtime's actual agent state. coverage.json's
// machine_observed.agents is populated from this, not from agent claims.
type agentRegistry struct {
	mu     sync.Mutex
	agents map[string]*report.ObservedAgent
}

func newAgentRegistry() *agentRegistry {
	return &agentRegistry{agents: map[string]*report.ObservedAgent{}}
}

func (r *agentRegistry) Add(a report.ObservedAgent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cpy := a
	cpy.Skills = append([]string(nil), a.Skills...)
	r.agents[a.AgentName] = &cpy
}

func (r *agentRegistry) Status(name, status string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if a := r.agents[name]; a != nil {
		a.Status = status
	}
}

func (r *agentRegistry) Snapshot() []report.ObservedAgent {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]report.ObservedAgent, 0, len(r.agents))
	for _, a := range r.agents {
		cpy := *a
		cpy.Skills = append([]string(nil), a.Skills...)
		out = append(out, cpy)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].IsRoot != out[j].IsRoot {
			return out[i].IsRoot
		}
		return out[i].AgentName < out[j].AgentName
	})
	return out
}
