package tui

import (
	"sort"
	"strings"
)

// The slash palette (the keymap overlay "UI v2 brief" — Principle 3). One table is the
// whole welcome command surface: the palette lists it, the fuzzy filter matches
// it, and the slash parser executes it. The description is also the honest
// answer for a command that only exists on another screen.
type paletteCmd struct {
	name string
	desc string
	arg  bool // enter with no argument prefills the box with "/name "
}

var paletteCommands = []paletteCmd{
	{"target", "set the target: URL, host, android://pkg, or an app file", true},
	{"model", "choose a provider and model", false},
	{"devices", "pick an Android device and app", false},
	{"proxy", "add and test outbound proxies", false},
	{"settings", "all settings: model, roles, proxy, privacy, scope, limits, sandbox", false},
	{"depth", "scan depth: quick · standard · deep", false},
	{"posture", "traffic posture: quiet · balanced · loud", false},
	{"privacy", "hide target data from the provider: on / off", false},
	{"coverage", "coverage gate: light · web-default · api-default · android", false},
	{"stop-when-done", "end the run when the task is accomplished", false},
	{"runmode", "interactive or full auto for the next run", false},
	{"effort", "reasoning effort: auto · none · low · medium · high · max", false},
	{"budget", "spend cap in USD (0 = no cap)", true},
	{"runs", "switch to a live run or open a past one (ctrl+r)", false},
	{"extend", "continue a past run with a new instruction", false},
	{"report", "open the report of a finished run", false},
	{"help", "keys and commands", false},
	{"quit", "leave the console · ends live runs", false},
	{"clear", "clear the draft and attachments", false},
}

// paletteAliases keeps the older spellings working: the palette names are
// canonical, aliases only resolve on input.
var paletteAliases = map[string]string{
	"providers": "model",
	"provider":  "model",
	"open":      "runs",
	"q":         "quit",
	"usage":     "help",
	"auto":      "runmode",
}

// paletteLookup resolves a typed command name (or alias) to its table entry.
func paletteLookup(name string) (paletteCmd, bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	if canon, ok := paletteAliases[name]; ok {
		name = canon
	}
	for _, c := range paletteCommands {
		if c.name == name {
			return c, true
		}
	}
	return paletteCmd{}, false
}

// paletteFilter is the fuzzy rule: the typed filter's first rune must start the
// command name (or one of its aliases), and the rest must appear in order —
// "/tgt" finds target, "/t" does not drag in budget. Exact prefixes rank first.
func paletteFilter(q string) []int {
	q = strings.ToLower(strings.TrimSpace(q))
	type scored struct{ idx, score int }
	out := make([]scored, 0, len(paletteCommands))
	for i, c := range paletteCommands {
		if q == "" {
			out = append(out, scored{i, 0})
			continue
		}
		score, ok := paletteMatch(c, q)
		if ok {
			out = append(out, scored{i, score})
		}
	}
	sort.SliceStable(out, func(a, b int) bool { return out[a].score < out[b].score })
	idx := make([]int, len(out))
	for i, s := range out {
		idx[i] = s.idx
	}
	return idx
}

// paletteMatch scores one command against the filter: 0 = name prefix, 1 =
// alias prefix, 2 = subsequence from the same first rune.
func paletteMatch(c paletteCmd, q string) (int, bool) {
	keys := append([]string{c.name}, paletteAliasesOf(c.name)...)
	best := 3
	for i, k := range keys {
		k = strings.ToLower(k)
		if k == "" || k[0] != q[0] || !isSubsequence(q, k) {
			continue
		}
		score := 2
		if i == 0 {
			score = 0
		} else if strings.HasPrefix(k, q) || strings.HasPrefix(strings.ToLower(c.name), q) {
			score = 1
		}
		best = min(best, score)
	}
	return best, best < 3
}

// paletteAliasesOf lists the aliases that resolve to a canonical name.
func paletteAliasesOf(name string) []string {
	out := make([]string, 0, 2)
	for alias, canon := range paletteAliases {
		if canon == name {
			out = append(out, alias)
		}
	}
	sort.Strings(out)
	return out
}

func isSubsequence(needle, hay string) bool {
	for _, r := range needle {
		i := strings.IndexRune(hay, r)
		if i < 0 {
			return false
		}
		hay = hay[i+len(string(r)):]
	}
	return true
}

// paletteNames is the one-line command list /help prints.
func paletteNames() string {
	names := make([]string, len(paletteCommands))
	for i, c := range paletteCommands {
		names[i] = c.name
	}
	return strings.Join(names, " ")
}
