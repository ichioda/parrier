package bench

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"parrier/internal/config"
)

// Variant is a named harness configuration: a Settings mutation applied on top
// of the bench's base settings. Every score must be reported with its variant,
// because the harness (state block, loop detection, review gate...) changes
// the result as much as the model does.
type Variant struct {
	Name  string
	Apply func(*config.Settings)
}

// DefaultVariant is the variant name used when none is selected, and the one a
// scoreboard entry without a "variant" field is treated as.
const DefaultVariant = "full"

// harnessFlags are the ablatable harness switches, keyed by flag name.
var harnessFlags = map[string]func(*config.Settings, bool){
	"state":    func(s *config.Settings, v bool) { s.StateBlock = v },
	"loop":     func(s *config.Settings, v bool) { s.LoopDetect = v },
	"review":   func(s *config.Settings, v bool) { s.RequireReview = v },
	"sessions": func(s *config.Settings, v bool) { s.Sessions = v },
	"toolmask": func(s *config.Settings, v bool) { s.ToolMask = v },
	"lessons":  func(s *config.Settings, v bool) { s.Lessons = v },
}

func applyFull(s *config.Settings) {
	// "full" = the shipped defaults for the harness flags.
	s.StateBlock, s.LoopDetect, s.RequireReview = true, true, true
	s.Sessions, s.ToolMask, s.Lessons = false, false, false
}

func applyBaseline(s *config.Settings) {
	for _, set := range harnessFlags {
		set(s, false)
	}
}

// ParseVariant resolves "baseline", "full", or a single-flag ablation of full:
// "-state|-loop|-review" (switch a default off) and "+sessions|+toolmask|+lessons"
// (switch an opt-in on). A leading "+"/"-" is accepted for any flag.
func ParseVariant(name string) (Variant, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	switch name {
	case "baseline":
		return Variant{Name: name, Apply: applyBaseline}, nil
	case "full", "":
		return Variant{Name: DefaultVariant, Apply: applyFull}, nil
	}
	if len(name) > 1 && (name[0] == '+' || name[0] == '-') {
		if set, ok := harnessFlags[name[1:]]; ok {
			on := name[0] == '+'
			return Variant{Name: name, Apply: func(s *config.Settings) { applyFull(s); set(s, on) }}, nil
		}
	}
	flags := make([]string, 0, len(harnessFlags))
	for k := range harnessFlags {
		flags = append(flags, k)
	}
	sort.Strings(flags)
	return Variant{}, fmt.Errorf("unknown harness variant %q (want baseline, full, or +/-{%s})", name, strings.Join(flags, ","))
}

// ParseVariants parses a comma-separated variant list.
func ParseVariants(raw string) ([]Variant, error) {
	var out []Variant
	for _, part := range strings.Split(raw, ",") {
		if strings.TrimSpace(part) == "" {
			continue
		}
		v, err := ParseVariant(part)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no harness variants selected")
	}
	return out, nil
}

// variantKey is the baseline-key suffix: empty for "full" (and for legacy
// entries with no variant), so old scoreboard files stay valid.
func variantKey(variant string) string {
	if variant == "" || variant == DefaultVariant {
		return ""
	}
	return "/" + variant
}

func variantLabel(variant string) string {
	if variant == "" {
		return DefaultVariant
	}
	return variant
}

// Milestone is one partial-credit step of a fixture. Match is a regexp tried
// against the run's findings, coverage and event log (raw JSON text). Steps are
// listed in expected order, but each is credited independently.
type Milestone struct {
	Name  string `json:"name"`
	Match string `json:"match"`
}

// Depth holds the quality metrics read from a run's artifacts.
type Depth struct {
	MilestonesHit      int      `json:"milestones_hit,omitempty"`
	MilestonesTotal    int      `json:"milestones_total,omitempty"`
	MilestoneScore     float64  `json:"milestone_score,omitempty"`
	MilestoneNames     []string `json:"milestone_names_hit,omitempty"`
	FollowUpsCreated   int      `json:"follow_ups_created"`
	FollowUpsResolved  int      `json:"follow_ups_resolved"`
	FollowUpsOpen      int      `json:"follow_ups_open"`
	Recloses           int      `json:"recloses"`
	FinishReason       string   `json:"finish_reason,omitempty"`
	ReviewScans        int      `json:"review_scans"`
	FindingsReviewed   int      `json:"findings_reviewed,omitempty"`
	FindingsUnreviewed int      `json:"findings_unreviewed,omitempty"`
}

// inspectDepth reads coverage.json, events.ndjson and vulnerabilities.json.
// Every source is optional; absence just leaves the metric at zero.
func (d *Depth) inspectDepth(runDir string, milestones []Milestone) {
	read := func(name string) string {
		data, _ := os.ReadFile(filepath.Join(runDir, name))
		return string(data)
	}
	vulns, cov, evs := read("vulnerabilities.json"), read("coverage.json"), read("events.ndjson")

	type row struct {
		Outcome string `json:"outcome"`
	}
	var covDoc struct {
		Entries []row `json:"entries"`
	}
	if json.Unmarshal([]byte(cov), &covDoc) == nil {
		for _, e := range covDoc.Entries {
			if e.Outcome == "needs_follow_up" {
				d.FollowUpsOpen++
			}
		}
	}

	var findings []map[string]any
	if json.Unmarshal([]byte(vulns), &findings) == nil {
		for _, f := range findings {
			if v, ok := f["reviewed"].(bool); ok {
				if v {
					d.FindingsReviewed++
				} else {
					d.FindingsUnreviewed++
				}
			}
		}
	}

	type state struct {
		open     bool
		closed   bool
		evidence string
	}
	rows := map[string]*state{}
	for _, line := range strings.Split(strings.TrimSpace(evs), "\n") {
		var env struct {
			Event struct {
				Type     string `json:"type"`
				Tool     string `json:"tool"`
				Status   string `json:"status"`
				Surface  string `json:"surface"`
				RiskArea string `json:"risk_area"`
				Outcome  string `json:"outcome"`
				Evidence string `json:"evidence"`
			} `json:"event"`
		}
		if json.Unmarshal([]byte(line), &env) != nil {
			continue
		}
		ev := env.Event
		switch {
		case ev.Type == "run_finished":
			d.FinishReason = ev.Status
		case ev.Type == "tool_call" && ev.Tool == "review_scan":
			d.ReviewScans++
		case ev.Type == "coverage_recorded":
			key := ev.Surface + "|" + ev.RiskArea
			s := rows[key]
			if s == nil {
				s = &state{}
				rows[key] = s
			}
			if ev.Outcome == "needs_follow_up" {
				if !s.open {
					d.FollowUpsCreated++
				}
				s.open, s.closed, s.evidence = true, false, ev.Evidence
				continue
			}
			if s.open {
				// Resolved only if closed on different evidence than the park note.
				if strings.TrimSpace(ev.Evidence) != strings.TrimSpace(s.evidence) {
					d.FollowUpsResolved++
				}
				s.open = false
			} else if s.closed {
				d.Recloses++
			}
			s.closed = true
		}
	}

	d.MilestonesTotal = len(milestones)
	hay := vulns + "\n" + cov + "\n" + evs
	for _, m := range milestones {
		if re, err := regexp.Compile(m.Match); err == nil && re.MatchString(hay) {
			d.MilestonesHit++
			d.MilestoneNames = append(d.MilestoneNames, m.Name)
		}
	}
	if d.MilestonesTotal > 0 {
		d.MilestoneScore = float64(d.MilestonesHit) / float64(d.MilestonesTotal)
	}
}

// row is the common shape of Entry and LiveEntry for aggregation.
type row struct {
	Cell, Variant, Finish       string
	Resolved                    bool
	Precision, Recall, MS, Open float64
	HasMS                       bool
	Cost                        float64
}

func (e Entry) row() row {
	return row{
		Cell:    fmt.Sprintf("%s/%s/%s/%s", e.Fixture, e.Mode, boolName(e.Compaction), variantLabel(e.Variant)),
		Variant: variantLabel(e.Variant), Finish: e.FinishReason, Resolved: e.Resolved,
		Precision: e.Precision, Recall: e.Recall, MS: e.MilestoneScore, HasMS: e.MilestonesTotal > 0,
		Open: float64(e.FollowUpsOpen), Cost: e.CostUSD,
	}
}

func (e LiveEntry) row() row {
	return row{
		Cell:    fmt.Sprintf("%s/%s/%s", e.Target, e.Mode, variantLabel(e.Variant)),
		Variant: variantLabel(e.Variant), Finish: e.FinishReason, Resolved: e.Resolved,
		Precision: e.Precision, Recall: e.Recall, MS: e.MilestoneScore, HasMS: e.MilestonesTotal > 0,
		Open: float64(e.FollowUpsOpen), Cost: e.CostUSD,
	}
}

// Cell aggregates the trials of one fixture/mode/compaction/variant cell.
type Cell struct {
	Cell      string  `json:"cell"`
	Trials    int     `json:"trials"`
	Resolved  int     `json:"resolved"`
	PassAtK   bool    `json:"pass_at_k"`  // any trial resolved
	PassPowK  bool    `json:"pass_pow_k"` // every trial resolved
	MeanScore float64 `json:"mean_milestone_score"`
	MeanCost  float64 `json:"mean_cost_usd"`
}

func cellsOf(rows []row) []Cell {
	var order []string
	byKey := map[string]*Cell{}
	for _, r := range rows {
		c := byKey[r.Cell]
		if c == nil {
			c = &Cell{Cell: r.Cell, PassPowK: true}
			byKey[r.Cell] = c
			order = append(order, r.Cell)
		}
		c.Trials++
		c.MeanScore += r.MS
		c.MeanCost += r.Cost
		if r.Resolved {
			c.Resolved++
			c.PassAtK = true
		} else {
			c.PassPowK = false
		}
	}
	out := make([]Cell, 0, len(order))
	for _, k := range order {
		c := byKey[k]
		c.MeanScore /= float64(c.Trials)
		c.MeanCost /= float64(c.Trials)
		out = append(out, *c)
	}
	return out
}

// variantTable renders variants side by side plus per-cell trial statistics.
func variantTable(rows []row) string {
	var order []string
	groups := map[string][]row{}
	for _, r := range rows {
		if _, ok := groups[r.Variant]; !ok {
			order = append(order, r.Variant)
		}
		groups[r.Variant] = append(groups[r.Variant], r)
	}
	var b strings.Builder
	b.WriteString("\n### Harness variants (disclose the variant with any score)\n\n")
	b.WriteString("| variant | runs | resolved | precision | recall | milestones | open follow-ups | finish mix | mean cost |\n")
	b.WriteString("|---|---:|---:|---:|---:|---:|---:|---|---:|\n")
	for _, v := range order {
		g := groups[v]
		var res, msN int
		var prec, rec, open, cost float64
		mix := map[string]int{}
		for _, r := range g {
			if r.Resolved {
				res++
			}
			prec += r.Precision
			rec += r.Recall
			open += r.Open
			cost += r.Cost
			if r.HasMS {
				msN++
			}
			f := r.Finish
			if f == "" {
				f = "unknown"
			}
			mix[f]++
		}
		n := float64(len(g))
		msScore := "n/a"
		if msN > 0 {
			var sum float64
			for _, r := range g {
				if r.HasMS {
					sum += r.MS
				}
			}
			msScore = fmt.Sprintf("%.2f", sum/float64(msN))
		}
		keys := make([]string, 0, len(mix))
		for k := range mix {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, fmt.Sprintf("%s:%d", k, mix[k]))
		}
		fmt.Fprintf(&b, "| %s | %d | %.2f | %.2f | %.2f | %s | %.2f | %s | $%.6f |\n",
			v, len(g), float64(res)/n, prec/n, rec/n, msScore, open/n, strings.Join(parts, " "), cost/n)
	}
	cells := cellsOf(rows)
	multi := false
	for _, c := range cells {
		if c.Trials > 1 {
			multi = true
		}
	}
	if multi {
		b.WriteString("\n| cell | trials | resolved | pass@k | pass^k | mean milestones | mean cost |\n|---|---:|---:|---:|---:|---:|---:|\n")
		for _, c := range cells {
			fmt.Fprintf(&b, "| %s | %d | %d | %t | %t | %.2f | $%.6f |\n", c.Cell, c.Trials, c.Resolved, c.PassAtK, c.PassPowK, c.MeanScore, c.MeanCost)
		}
	}
	return b.String()
}

// VariantMarkdown compares the offline scoreboard's variants side by side.
func VariantMarkdown(board Scoreboard) string {
	rows := make([]row, 0, len(board.Entries))
	for _, e := range board.Entries {
		rows = append(rows, e.row())
	}
	return variantTable(rows)
}

// LiveVariantMarkdown compares the live scoreboard's variants side by side.
func LiveVariantMarkdown(board LiveScoreboard) string {
	rows := make([]row, 0, len(board.Entries))
	for _, e := range board.Entries {
		rows = append(rows, e.row())
	}
	return variantTable(rows)
}
