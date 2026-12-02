package agent

import (
	"math"
	"sync"
	"time"

	"github.com/cloudwego/eino/schema"

	"parrier/internal/events"
	"parrier/internal/llm"
	"parrier/internal/report"
)

// workerReserveFraction is where workers stop so the lead keeps ~10% of the
// cap for synthesis/reporting. The cap itself is enforced on the run total.
const workerReserveFraction = 0.9

type agentUsage struct {
	id         string
	name       string
	model      string
	priceKey   string // role-specific pricing route; empty means model
	started    time.Time
	spent      float64
	requests   int
	input      int64
	output     int64
	cached     int64
	cacheWrite int64
	reasoning  int64
	entries    []report.UsageEntry
}

// meter is the run-wide, per-agent usage and cost meter. It enforces the
// shared cap on the run total (lead full cap, workers 90%) and reports
// partial/unknown pricing as cost_complete=false rather than free spend.
type meter struct {
	mu         sync.Mutex
	capUSD     float64
	pricing    llm.PricingTable
	started    time.Time
	spent      float64
	requests   int
	input      int64
	output     int64
	cached     int64
	cacheWrite int64
	reasoning  int64
	entries    []report.UsageEntry
	agents     map[string]*agentUsage
	// agentCaps are opt-in per-agent budget ceilings (USD) raised by the
	// operator's extend command. They are runtime-only and reset on restart.
	agentCaps map[string]float64
	order     []string
	// costComplete starts true and becomes sticky false when any meterable
	// turn had an unknown/partial price.
	costComplete bool
	emit         func(*events.Event)
}

func newMeter(started time.Time, capUSD float64, pricing llm.PricingTable, emit func(*events.Event)) *meter {
	return &meter{
		capUSD: capUSD, pricing: pricing, started: started,
		agents: map[string]*agentUsage{}, agentCaps: map[string]float64{},
		costComplete: true, emit: emit,
	}
}

func (m *meter) setPricing(table llm.PricingTable) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pricing = table
}

func (m *meter) priceFor(refs ...string) llm.Price {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pricing.For(refs...)
}

// restore rehydrates run totals and per-agent rows from run.json. Previous
// spend counts against the resumed run's cap, so a run stopped at its budget
// cannot silently continue as if it were free.
func (m *meter) restore(u report.LLMUsage, costComplete bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.spent = u.Cost
	m.requests = u.Requests
	m.input = int64(u.InputTokens)
	m.output = int64(u.OutputTokens)
	m.cached = 0
	for _, d := range u.InputTokensDetails {
		m.cached += int64(d.CachedTokens)
		m.cacheWrite += int64(d.CacheWriteTokens)
	}
	for _, d := range u.OutputTokensDetails {
		m.reasoning += int64(d.ReasoningTokens)
	}
	m.entries = append([]report.UsageEntry{}, u.RequestUsageEntries...)
	m.costComplete = costComplete
	m.agents = map[string]*agentUsage{}
	m.order = nil
	for _, a := range u.Agents {
		cached := int64(0)
		cacheWrite := int64(0)
		for _, d := range a.InputTokensDetails {
			cached += int64(d.CachedTokens)
			cacheWrite += int64(d.CacheWriteTokens)
		}
		reasoning := int64(0)
		for _, d := range a.OutputTokensDetails {
			reasoning += int64(d.ReasoningTokens)
		}
		m.agents[a.AgentID] = &agentUsage{
			id: a.AgentID, name: a.AgentName, model: a.Model, started: time.Now(),
			spent: a.Cost, requests: a.Requests, input: int64(a.InputTokens), output: int64(a.OutputTokens),
			cached: cached, cacheWrite: cacheWrite, reasoning: reasoning,
			entries: append([]report.UsageEntry{}, a.RequestUsageEntries...),
		}
		m.order = append(m.order, a.AgentID)
	}
}

// begin registers an agent and starts its elapsed-time clock.
func (m *meter) begin(id, name, model string, at time.Time, priceKey ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.agents[id]; ok {
		return
	}
	if at.IsZero() {
		at = time.Now()
	}
	key := ""
	if len(priceKey) > 0 {
		key = priceKey[0]
	}
	m.agents[id] = &agentUsage{id: id, name: name, model: model, priceKey: key, started: at, entries: []report.UsageEntry{}}
	m.order = append(m.order, id)
}

// record adds one model turn for agentID. It returns true when that agent has
// reached its stop boundary (lead: full cap; worker: 90% reserve).
func (m *meter) record(agentID, modelRef string, u *schema.TokenUsage) bool {
	if u == nil {
		return false
	}
	in := int64(u.PromptTokens)
	cached := int64(u.PromptTokenDetails.CachedTokens)
	out := int64(u.CompletionTokens)
	cacheWrite := int64(u.PromptTokenDetails.CacheWriteTokens)
	reasoning := int64(u.CompletionTokensDetails.ReasoningTokens)
	if cached < 0 {
		cached = 0
	}
	if cached > in {
		cached = in
	}

	m.mu.Lock()
	a := m.agents[agentID]
	if a == nil {
		a = &agentUsage{id: agentID, name: agentID, model: modelRef, started: m.started, entries: []report.UsageEntry{}}
		m.agents[agentID] = a
		m.order = append(m.order, agentID)
	}
	if modelRef == "" {
		modelRef = a.model
	}
	priceKey := a.priceKey
	if priceKey == "" {
		priceKey = a.model
	}
	price := m.pricing.For(modelRef, priceKey, a.model)
	cost, complete := price.Cost(in, cached, out)
	if !complete {
		m.costComplete = false
	}
	entry := report.UsageEntry{
		InputTokens:        int(in),
		OutputTokens:       int(out),
		TotalTokens:        int(in + out),
		InputTokensDetail:  report.InputTokensDetail{CacheWriteTokens: u.PromptTokenDetails.CacheWriteTokens, CachedTokens: int(cached)},
		OutputTokensDetail: report.OutputTokensDetail{ReasoningTokens: u.CompletionTokensDetails.ReasoningTokens},
	}
	a.spent += cost
	a.requests++
	a.input += in
	a.output += out
	a.cached += cached
	a.cacheWrite += cacheWrite
	a.reasoning += reasoning
	a.entries = append(a.entries, entry)
	m.spent += cost
	m.requests++
	m.input += in
	m.output += out
	m.cached += cached
	m.cacheWrite += cacheWrite
	m.reasoning += reasoning
	m.entries = append(m.entries, entry)

	agentSpent, agentIn, agentOut, agentCached := a.spent, a.input, a.output, a.cached
	elapsed := time.Since(a.started).Milliseconds()
	runSpent, runInput, runCached := m.spent, m.input, m.cached
	runComplete := m.costComplete
	stop := m.stopBoundaryLocked(agentID)
	m.mu.Unlock()

	m.emit(events.NewUsage(agentID, roundUSD(agentSpent), agentIn, agentOut, agentCached, pct1(agentCached, agentIn), elapsed))
	m.emit(events.NewBudget(roundUSD(runSpent), m.capUSD, runInput, runCached, &runComplete))
	return stop
}

// stopBoundaryLocked is true when the run-wide cap OR the agent's explicit
// per-worker cap is reached. The per-worker cap is opt-in (extend) and applies
// even on an otherwise unbudgeted run.
func (m *meter) stopBoundaryLocked(agentID string) bool {
	if m.capUSD > 0 && m.spent >= m.limitLocked(agentID) {
		return true
	}
	if capUSD := m.agentCaps[agentID]; capUSD > 0 {
		if a := m.agents[agentID]; a != nil && a.spent >= capUSD {
			return true
		}
	}
	return false
}

// limitLocked is agentID's stop threshold in USD (lead: full cap; workers: 90%).
func (m *meter) limitLocked(agentID string) float64 {
	if agentID == "lead" || agentID == "" {
		return m.capUSD
	}
	return m.capUSD * workerReserveFraction
}

// wouldExceed is the pre-call budget check: recorded spend plus the estimated
// input cost of a request of inTokens reaching agentID's stop boundary. Output
// is not estimated, and cache hits are ignored (upper bound). An unpriced input
// rate estimates zero, so it never blocks a call the post-hoc check would allow.
func (m *meter) wouldExceed(agentID string, inTokens int64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	agentCap := m.agentCaps[agentID]
	if m.capUSD <= 0 && agentCap <= 0 {
		return false
	}
	var price llm.Price
	if a := m.agents[agentID]; a != nil {
		key := a.priceKey
		if key == "" {
			key = a.model
		}
		price = m.pricing.For(key, a.model)
	}
	if price.Input == nil {
		return false
	}
	estimate := float64(inTokens) * *price.Input / 1e6
	if m.capUSD > 0 && m.spent+estimate >= m.limitLocked(agentID) {
		return true
	}
	if agentCap > 0 {
		if a := m.agents[agentID]; a != nil && a.spent+estimate >= agentCap {
			return true
		}
	}
	return false
}

// capReached is the gate check: full cap for the lead, worker reserve for
// every other agent.
func (m *meter) capReached(agentID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.stopBoundaryLocked(agentID)
}

// ExtendAgentBudget raises one worker's explicit spend ceiling by addUSD. The
// base is the greater of the current cap and what the worker already spent, so
// an extension always buys at least addUSD more. Returns the effective cap.
func (m *meter) ExtendAgentBudget(agentID string, addUSD float64) float64 {
	if addUSD <= 0 || agentID == "" {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.agentCaps == nil {
		m.agentCaps = map[string]float64{}
	}
	base := m.agentCaps[agentID]
	spent := float64(0)
	if a := m.agents[agentID]; a != nil {
		spent = a.spent
	}
	if spent > base {
		base = spent
	}
	capUSD := base + addUSD
	m.agentCaps[agentID] = capUSD
	return capUSD
}

// AgentBudget returns the worker's explicit cap (0 when none).
func (m *meter) AgentBudget(agentID string) float64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.agentCaps[agentID]
}

func (m *meter) overCap() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.capUSD > 0 && m.spent >= m.capUSD
}

func (m *meter) overWorkerReserve() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.capUSD > 0 && m.spent >= m.capUSD*workerReserveFraction
}

func (m *meter) spentUSD() float64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.spent
}

func (m *meter) isCostComplete() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.costComplete
}

func (m *meter) usage() report.LLMUsage {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := report.EmptyLLMUsage()
	u.Requests = m.requests
	u.InputTokens = int(m.input)
	u.OutputTokens = int(m.output)
	u.TotalTokens = int(m.input + m.output)
	u.InputTokensDetails = []report.InputTokensDetail{{CacheWriteTokens: int(m.cacheWrite), CachedTokens: int(m.cached)}}
	u.OutputTokensDetails = []report.OutputTokensDetail{{ReasoningTokens: int(m.reasoning)}}
	u.RequestUsageEntries = append([]report.UsageEntry{}, m.entries...)
	u.Cost = roundUSD(m.spent)
	u.Agents = make([]report.AgentUsage, 0, len(m.order))
	for _, id := range m.order {
		a := m.agents[id]
		u.Agents = append(u.Agents, report.AgentUsage{
			UsageTotals: report.UsageTotals{
				Requests:            a.requests,
				InputTokens:         int(a.input),
				InputTokensDetails:  []report.InputTokensDetail{{CacheWriteTokens: int(a.cacheWrite), CachedTokens: int(a.cached)}},
				OutputTokens:        int(a.output),
				OutputTokensDetails: []report.OutputTokensDetail{{ReasoningTokens: int(a.reasoning)}},
				TotalTokens:         int(a.input + a.output),
				RequestUsageEntries: append([]report.UsageEntry{}, a.entries...),
			},
			AgentID: a.id, AgentName: a.name, Model: a.model, Cost: roundUSD(a.spent),
		})
	}
	return u
}

func (m *meter) totals() *events.Totals {
	m.mu.Lock()
	defer m.mu.Unlock()
	complete := m.costComplete
	return &events.Totals{
		SpentUSD: roundUSD(m.spent), InputTokens: uint64(m.input),
		CachedInputTokens: uint64(m.cached), CacheHitPct: pct1(m.cached, m.input),
		CostComplete: &complete,
	}
}

func pct1(part, total int64) float64 {
	if total == 0 {
		return 0
	}
	return math.Round(float64(part)/float64(total)*1000) / 10
}

func roundUSD(v float64) float64 { return math.Round(v*1e6) / 1e6 }
