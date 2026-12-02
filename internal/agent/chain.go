package agent

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"

	"parrier/internal/report"
)

// chain.go is a read-only capability-chain PLANNER: it reasons over findings
// already on the board (confirmed + open leads) into short, evidence-oriented
// hypotheses of how a medium finding could escalate into a critical one, so
// the model is not left to re-derive (or forget) that path on its own. It
// makes no network call, sends no payload, and proposes no new exploit
// primitive — it only recombines Capabilities the engine already tracks on
// report.Finding (explicit, or inferred conservatively from title/
// description/CWE) through a fixed set of short templates. Every chain it
// returns carries required_tests that name the existing probe/identity/
// record_impact tools the lead must actually run before claiming the chain;
// chain_propose itself proves nothing.

// chainCapabilities is the fixed vocabulary this planner reasons over. It
// mirrors report.Finding.Capabilities' documented set (READ, WRITE, EXEC,
// SSRF, AUTHZ, CRED, INFO).
const (
	capRead  = "READ"
	capWrite = "WRITE"
	capExec  = "EXEC"
	capSSRF  = "SSRF"
	capAuthz = "AUTHZ"
	capCred  = "CRED"
	capInfo  = "INFO"
)

// chainStepSpec is one template step: a finding qualifies for it if its
// capability set intersects allowed.
type chainStepSpec struct {
	allowed []string
}

// chainTemplate is a short, named escalation shape. Order matters: step i
// must be satisfiable before step i+1 is attempted.
type chainTemplate struct {
	name  string
	steps []chainStepSpec
}

// chainTemplates are intentionally short (2-4 steps) and evidence-oriented:
// each hop is a plausible capability handoff a real attacker would need to
// demonstrate, not a hop this planner invents evidence for.
var chainTemplates = []chainTemplate{
	// A data leak exposes credentials; the credentials enable an authz
	// bypass; the bypass yields code execution or a write primitive.
	{name: "info-cred-authz-exec", steps: []chainStepSpec{
		{allowed: []string{capInfo, capRead}},
		{allowed: []string{capCred}},
		{allowed: []string{capAuthz}},
		{allowed: []string{capExec, capWrite}},
	}},
	// SSRF reaches an internal service that leaks credentials or info,
	// which is then used for an authz bypass or execution.
	{name: "ssrf-pivot", steps: []chainStepSpec{
		{allowed: []string{capSSRF}},
		{allowed: []string{capCred, capInfo}},
		{allowed: []string{capAuthz, capExec}},
	}},
	// A straight IDOR/BOLA authz bypass reaching a data read or write.
	{name: "authz-data", steps: []chainStepSpec{
		{allowed: []string{capAuthz}},
		{allowed: []string{capRead, capWrite}},
	}},
	// A leaked/guessed credential enables an authz bypass that yields
	// execution.
	{name: "cred-authz-exec", steps: []chainStepSpec{
		{allowed: []string{capCred}},
		{allowed: []string{capAuthz}},
		{allowed: []string{capExec}},
	}},
}

// Enumeration is deliberately bounded: this is a planning aid over a run's
// findings (tens, not millions), and the cap keeps a pathological run from
// making chain_propose itself expensive.
const (
	chainMaxCandidatesPerStep = 4
	chainMaxPerTemplate       = 50
	chainDefaultMaxChains     = 5
	chainHardMaxChains        = 20
)

// findingCap is one pool entry: a finding plus its normalized capability set
// and whether that set was explicit (Finding.Capabilities) or inferred.
type findingCap struct {
	f        report.Finding
	caps     []string
	explicit bool
}

func (c findingCap) confirmed() bool { return c.f.EffectiveStatus() == "confirmed" }

// normalizeCapabilitySlice upper-cases, trims, dedupes and sorts a capability
// list so set-intersection and output are both deterministic.
func normalizeCapabilitySlice(caps []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(caps))
	for _, c := range caps {
		u := strings.ToUpper(strings.TrimSpace(c))
		if u == "" || seen[u] {
			continue
		}
		seen[u] = true
		out = append(out, u)
	}
	sort.Strings(out)
	return out
}

// containsAny reports whether s contains any of subs.
func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// inferCapabilities conservatively maps a finding's title/description/CWE to
// a capability set when Finding.Capabilities was never set. Each branch is a
// documented, single judgment call — not a general classifier:
//
//   - SSRF                                            -> SSRF
//   - IDOR/BOLA/authz/access control                  -> AUTHZ, READ
//   - credential/password/token/secret/API key        -> CRED
//   - RCE/command injection/deserialization/upload    -> EXEC, WRITE
//   - info leak/disclosure/path traversal              -> INFO, READ
//   - SQLi                                             -> READ
//   - XSS -> AUTHZ: a stolen session lets the attacker act as the victim,
//     which is an authorization bypass primitive, not a direct data read.
//   - anything else                                    -> INFO (the most
//     conservative, least-escalatory default)
func inferCapabilities(f report.Finding) []string {
	text := strings.ToLower(f.Title + " " + f.Description + " " + f.CWE)
	switch {
	case containsAny(text, "ssrf", "server-side request forgery", "server side request forgery", "cwe-918"):
		return []string{capSSRF}
	case containsAny(text, "idor", "bola", "authz", "access control", "authorization", "broken object level authorization", "cwe-639", "cwe-862", "cwe-863"):
		return []string{capAuthz, capRead}
	case containsAny(text, "credential", "password", "token", "secret", "api key", "apikey", "cwe-798", "cwe-522"):
		return []string{capCred}
	case containsAny(text, "remote code execution", " rce", "command injection", "deserialization", "deserialize", "unrestricted upload", "file upload", "cwe-78", "cwe-502", "cwe-434"):
		return []string{capExec, capWrite}
	case containsAny(text, "information disclosure", "info disclosure", "information leak", "info leak", "path traversal", "directory traversal", "cwe-200", "cwe-22"):
		return []string{capInfo, capRead}
	case containsAny(text, "sqli", "sql injection", "cwe-89"):
		return []string{capRead}
	case containsAny(text, "xss", "cross-site scripting", "cross site scripting", "cwe-79"):
		return []string{capAuthz}
	default:
		return []string{capInfo}
	}
}

// findingCapabilities returns a finding's normalized capability set and
// whether it was explicit (Finding.Capabilities non-empty) or inferred.
func findingCapabilities(f report.Finding) ([]string, bool) {
	if len(f.Capabilities) > 0 {
		return normalizeCapabilitySlice(f.Capabilities), true
	}
	return inferCapabilities(f), false
}

func intersects(a, b []string) bool {
	for _, x := range a {
		for _, y := range b {
			if x == y {
				return true
			}
		}
	}
	return false
}

// stepCandidates returns pool entries whose capabilities intersect allowed,
// in pool order (callers pass a pool already sorted by finding id for
// determinism).
func stepCandidates(pool []findingCap, allowed []string) []findingCap {
	var out []findingCap
	for _, c := range pool {
		if intersects(c.caps, allowed) {
			out = append(out, c)
		}
	}
	return out
}

// chainStep is one hop in a proposed chain.
type chainStep struct {
	FindingID    string   `json:"finding_id"`
	Title        string   `json:"title"`
	Status       string   `json:"status"` // confirmed | unconfirmed
	Capabilities []string `json:"capabilities"`
	Role         string   `json:"role"` // entry | pivot | terminal
}

// proposedChain is one chain_propose result entry.
type proposedChain struct {
	Steps         []chainStep `json:"steps"`
	Impact        string      `json:"impact"`
	RequiredTests []string    `json:"required_tests"`
	Confidence    string      `json:"confidence"` // low | medium | high
	MissingStep   string      `json:"missing_step,omitempty"`
}

// chainProposeArgs is chain_propose's payload.
type chainProposeArgs struct {
	FindingIDs []string `json:"finding_ids,omitempty" jsonschema:"description=Restrict the planner to these finding ids; omit to consider every confirmed finding and open lead"`
	MaxChains  int      `json:"max_chains,omitempty" jsonschema:"description=Maximum chains to return (default 5, max 20)"`
}

// chainProposeResult is chain_propose's JSON return shape.
type chainProposeResult struct {
	Chains             []proposedChain `json:"chains"`
	FindingsConsidered []string        `json:"findings_considered"`
}

// buildChainStep renders one pool entry into its JSON step shape. role is
// assigned by the caller once the chain's final length is known.
func buildChainStep(c findingCap, role string) chainStep {
	status := "unconfirmed"
	if c.confirmed() {
		status = "confirmed"
	}
	return chainStep{
		FindingID: c.f.ID, Title: c.f.Title, Status: status,
		Capabilities: append([]string(nil), c.caps...), Role: role,
	}
}

// confidenceOf scores a completed or partial chain. A partial chain (missing
// != "") is always low: an incomplete path is not evidence of anything. A
// complete chain is high only when every step is both confirmed and carries
// an explicit (not inferred) capability; medium when it is one or the other;
// low otherwise.
func confidenceOf(chain []findingCap, missing string) string {
	if missing != "" {
		return "low"
	}
	allConfirmed, allExplicit := true, true
	for _, c := range chain {
		if !c.confirmed() {
			allConfirmed = false
		}
		if !c.explicit {
			allExplicit = false
		}
	}
	switch {
	case allConfirmed && allExplicit:
		return "high"
	case allConfirmed || allExplicit:
		return "medium"
	default:
		return "low"
	}
}

// buildProposedChain renders a chain (complete or, with missing set, a
// partial prefix) into the result shape, including the required_tests
// description list. No test here is executable by this tool: each one names
// an existing probe/identity/record_impact tool the lead must run.
func buildProposedChain(chain []findingCap, missing string) proposedChain {
	steps := make([]chainStep, len(chain))
	for i, c := range chain {
		role := "pivot"
		switch {
		case i == 0:
			role = "entry"
		case i == len(chain)-1 && missing == "":
			role = "terminal"
		}
		steps[i] = buildChainStep(c, role)
	}
	var tests []string
	for i := 0; i < len(chain)-1; i++ {
		tests = append(tests, fmt.Sprintf(
			"identity replay / credential-use test proving %s's capability actually reaches %s (no live exploit run by this planner)",
			chain[i].f.ID, chain[i+1].f.ID))
	}
	terminal := chain[len(chain)-1]
	tests = append(tests, fmt.Sprintf(
		"impact proof on terminal finding %s via record_impact(status=proven, evidence=...) before this chain is claimed",
		terminal.f.ID))

	var capPath []string
	for _, c := range chain {
		capPath = append(capPath, strings.Join(c.caps, "/"))
	}
	impact := fmt.Sprintf("%s finding %s (%s) may escalate via %s",
		chain[0].f.Severity, chain[0].f.ID, chain[0].f.Title, strings.Join(capPath, " -> "))
	if missing != "" {
		impact += fmt.Sprintf(" — incomplete: %s", missing)
	} else {
		impact += fmt.Sprintf(" to %s (%s)", terminal.f.Title, terminal.f.ID)
	}

	return proposedChain{
		Steps: steps, Impact: impact, RequiredTests: tests,
		Confidence: confidenceOf(chain, missing), MissingStep: missing,
	}
}

// generateTemplateChains enumerates chains for one template over pool,
// backtracking step by step. Branching is capped per step
// (chainMaxCandidatesPerStep) and in total (chainMaxPerTemplate) so a run
// with many findings cannot make this planner itself expensive. A chain
// shorter than two steps is not a chain (no compatible capability pair was
// found) and is dropped; a chain that got at least one hop in but then found
// no candidate for the next step is kept as a partial chain with
// missing_step set, so the lead sees the gap instead of a silently dropped
// hypothesis.
func generateTemplateChains(tmpl chainTemplate, pool []findingCap) []proposedChain {
	var out []proposedChain
	var rec func(stepIdx int, used map[string]bool, chain []findingCap)
	rec = func(stepIdx int, used map[string]bool, chain []findingCap) {
		if len(out) >= chainMaxPerTemplate {
			return
		}
		if stepIdx == len(tmpl.steps) {
			if len(chain) >= 2 {
				out = append(out, buildProposedChain(append([]findingCap(nil), chain...), ""))
			}
			return
		}
		var avail []findingCap
		for _, c := range stepCandidates(pool, tmpl.steps[stepIdx].allowed) {
			if !used[c.f.ID] {
				avail = append(avail, c)
			}
		}
		if len(avail) == 0 {
			if len(chain) >= 2 {
				missing := fmt.Sprintf("no open finding carries capability %s to continue past %s",
					strings.Join(tmpl.steps[stepIdx].allowed, "/"), chain[len(chain)-1].f.ID)
				out = append(out, buildProposedChain(append([]findingCap(nil), chain...), missing))
			}
			return
		}
		if len(avail) > chainMaxCandidatesPerStep {
			avail = avail[:chainMaxCandidatesPerStep]
		}
		for _, c := range avail {
			if len(out) >= chainMaxPerTemplate {
				return
			}
			used2 := make(map[string]bool, len(used)+1)
			for k := range used {
				used2[k] = true
			}
			used2[c.f.ID] = true
			rec(stepIdx+1, used2, append(chain, c))
		}
	}
	rec(0, map[string]bool{}, nil)
	return out
}

// chainKey is the ordered-finding-id identity used to dedupe chains that
// different templates (or different backtracking paths) arrived at the same
// way.
func chainKey(c proposedChain) string {
	ids := make([]string, len(c.Steps))
	for i, s := range c.Steps {
		ids[i] = s.FindingID
	}
	return strings.Join(ids, "->")
}

func endsExecOrWrite(c proposedChain) bool {
	if len(c.Steps) == 0 {
		return false
	}
	last := c.Steps[len(c.Steps)-1]
	return intersects(last.Capabilities, []string{capExec, capWrite})
}

func allStepsConfirmed(c proposedChain) bool {
	for _, s := range c.Steps {
		if s.Status != "confirmed" {
			return false
		}
	}
	return true
}

func confidenceRank(level string) int {
	switch level {
	case "high":
		return 2
	case "medium":
		return 1
	default:
		return 0
	}
}

// chainBetter reports whether a should rank ahead of b: complete chains
// before partial, chains ending in EXEC/WRITE before READ-only impact,
// fully-confirmed chains before any chain touching a lead, then by
// confidence, then by length (a deeper, demonstrated chain is more
// informative), then a stable id-based tiebreak.
func chainBetter(a, b proposedChain) bool {
	if af, bf := a.MissingStep == "", b.MissingStep == ""; af != bf {
		return af
	}
	if ae, be := endsExecOrWrite(a), endsExecOrWrite(b); ae != be {
		return ae
	}
	if ac, bc := allStepsConfirmed(a), allStepsConfirmed(b); ac != bc {
		return ac
	}
	if ar, br := confidenceRank(a.Confidence), confidenceRank(b.Confidence); ar != br {
		return ar > br
	}
	if len(a.Steps) != len(b.Steps) {
		return len(a.Steps) > len(b.Steps)
	}
	return chainKey(a) < chainKey(b)
}

// ChainPropose is chain_propose's implementation: a deterministic, read-only
// pass over the lifecycle's findings. It never touches the network, the
// workspace, or any identity/probe tool — it only reads findings already on
// the board and recombines their capabilities through chainTemplates.
func ChainPropose(lc *lifecycle, args chainProposeArgs) (string, error) {
	maxChains := args.MaxChains
	if maxChains <= 0 {
		maxChains = chainDefaultMaxChains
	}
	if maxChains > chainHardMaxChains {
		maxChains = chainHardMaxChains
	}

	idFilter := map[string]bool{}
	for _, id := range args.FindingIDs {
		if id = strings.TrimSpace(id); id != "" {
			idFilter[id] = true
		}
	}

	all := lc.Findings()
	sort.Slice(all, func(i, j int) bool {
		ni, nj := findingNumber(all[i].ID), findingNumber(all[j].ID)
		if ni != nj {
			return ni < nj
		}
		return all[i].ID < all[j].ID
	})

	var pool []findingCap
	considered := make([]string, 0, len(all))
	for _, f := range all {
		status := f.EffectiveStatus()
		if status != "confirmed" && status != "lead" {
			continue // rejected findings are closed work, not chain material
		}
		if len(idFilter) > 0 && !idFilter[f.ID] {
			continue
		}
		caps, explicit := findingCapabilities(f)
		pool = append(pool, findingCap{f: f, caps: caps, explicit: explicit})
		considered = append(considered, f.ID)
	}

	var chains []proposedChain
	for _, tmpl := range chainTemplates {
		chains = append(chains, generateTemplateChains(tmpl, pool)...)
	}

	seen := map[string]bool{}
	deduped := make([]proposedChain, 0, len(chains))
	for _, c := range chains {
		key := chainKey(c)
		if seen[key] {
			continue
		}
		seen[key] = true
		deduped = append(deduped, c)
	}

	sort.SliceStable(deduped, func(i, j int) bool { return chainBetter(deduped[i], deduped[j]) })
	if len(deduped) > maxChains {
		deduped = deduped[:maxChains]
	}

	result := chainProposeResult{Chains: deduped, FindingsConsidered: considered}
	if result.Chains == nil {
		result.Chains = []proposedChain{}
	}
	return marshalJSON(result), nil
}

// NewChainProposeTool builds the lead-only chain_propose tool. It is wired
// into the lead's tool set only (run.go), never a worker's: workers execute
// assigned tracks, the lead reasons about the whole board.
func NewChainProposeTool(lc *lifecycle) (tool.InvokableTool, error) {
	desc := "Lead-only, read-only planning tool: reasons over existing findings (confirmed findings and open leads; rejected findings are excluded) into short capability-chain hypotheses, e.g. an info leak exposing credentials that enable an authz bypass that yields exec/write, so a medium finding is not left forgotten as a path to a critical impact. Capabilities come from Finding.Capabilities when set, otherwise are inferred conservatively from title/description/CWE (documented, approximate — not a classifier). No network access, no probing, no new exploit logic: it returns deterministic chain hypotheses plus required_tests, which are descriptions only (identity replay, credential use, impact proof) naming the existing probe/identity tools to actually run. Test each step, then confirm_finding/record_impact on the terminal finding with real evidence — never claim a chain without that proof. finding_ids optionally restricts the pool to those ids; max_chains caps the result (default 5, max 20). Chains ending in EXEC/WRITE and fully confirmed (no lead step) are preferred in the ordering."
	return utils.InferTool("chain_propose", desc,
		func(ctx context.Context, args *chainProposeArgs) (string, error) {
			return ChainPropose(lc, *args)
		})
}
