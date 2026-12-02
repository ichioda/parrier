// Package tools is Parrier's tiny v0 tool set: shell execution inside a
// workspace jail, file read/write, and on-demand skill loading.
//
// Skills are never preloaded into the prompt: only name + description are
// listed, and a body arrives inline from a confident search_skills hit or an
// explicit load_skill. That keeps the system prompt bounded as the skill
// library grows.
package tools

import (
	"bufio"

	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

const workspaceAlias = "/workspace"

// Workspace confines file and exec tools to one directory.
type Workspace struct {
	Root string
}

// NewWorkspace creates root if absent and returns its resolved absolute path.
func NewWorkspace(root string) (*Workspace, error) {
	if strings.TrimSpace(root) == "" {
		return nil, fmt.Errorf("workspace root is empty")
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(abs, 0o755); err != nil {
		return nil, err
	}
	return &Workspace{Root: abs}, nil
}

// resolve maps a model-supplied path into the workspace. It accepts relative
// paths, the /workspace alias, and absolute paths that are genuinely inside the
// workspace. Traversal and symlink escapes (including dangling symlinks that
// point outside) are refused.
func (w *Workspace) resolve(p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", fmt.Errorf("path is required")
	}
	var full string
	switch {
	case hasAliasPrefix(p, workspaceAlias), hasAliasPrefix(p, `\workspace`):
		tail := strings.TrimPrefix(p, workspaceAlias)
		tail = strings.TrimPrefix(tail, `\workspace`)
		tail = strings.TrimLeft(tail, "\\/")
		full = filepath.Join(w.Root, filepath.FromSlash(tail))
	case filepath.IsAbs(p) || (len(p) > 1 && p[1] == ':'):
		clean := filepath.Clean(p)
		rootReal, _ := filepath.EvalSymlinks(w.Root)
		if !pathWithin(w.Root, clean) && (rootReal == "" || !pathWithin(rootReal, clean)) {
			return "", fmt.Errorf("absolute path is outside the workspace: %s", p)
		}
		full = clean
	default:
		if strings.HasPrefix(p, "/") || strings.HasPrefix(p, `\`) {
			return "", fmt.Errorf("absolute path is outside the workspace: %s", p)
		}
		clean := filepath.Clean(p)
		if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
			return "", fmt.Errorf("path escapes the workspace: %s", p)
		}
		full = filepath.Join(w.Root, clean)
	}
	if !pathWithin(w.Root, full) {
		return "", fmt.Errorf("path escapes the workspace: %s", p)
	}
	if err := ensureNoSymlinkEscape(w.Root, full); err != nil {
		return "", err
	}
	return full, nil
}

func hasAliasPrefix(p, alias string) bool {
	if p == alias {
		return true
	}
	if !strings.HasPrefix(p, alias) {
		return false
	}
	next := p[len(alias)]
	return next == '/' || next == '\\'
}

func pathWithin(root, candidate string) bool {
	cleanRoot := filepath.Clean(root)
	cleanCandidate := filepath.Clean(candidate)
	rel, err := filepath.Rel(cleanRoot, cleanCandidate)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

// ensureNoSymlinkEscape walks the existing components of candidate and rejects
// any symlink whose resolved target leaves the workspace. A dangling symlink is
// refused rather than treated as a nonexistent path.
func ensureNoSymlinkEscape(root, candidate string) error {
	rootReal, err := filepath.EvalSymlinks(root)
	if err != nil {
		rootReal = filepath.Clean(root)
	}
	rel, err := filepath.Rel(root, candidate)
	if err != nil {
		return fmt.Errorf("path escapes the workspace: %s", candidate)
	}
	cur := root
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				continue // no deeper component can be a symlink yet
			}
			return err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			continue
		}
		real, err := filepath.EvalSymlinks(cur)
		if err != nil {
			return fmt.Errorf("path contains a dangling or unsafe symlink: %s", cur)
		}
		if !pathWithin(rootReal, real) {
			return fmt.Errorf("path escapes the workspace through a symlink: %s", cur)
		}
	}
	return nil
}

type Catalog struct {
	root   string
	skills map[string]Skill
	// forced skills are inlined on top of the standing set for this run (e.g.
	// android_dynamic_frida for an android:// target). Written before agents
	// start; read-only afterwards.
	forced []string
}

// Skill is one indexed skill.
type Skill struct {
	Name        string
	Description string
	Path        string
	// metaHaystack is the curated metadata (name+description+triggers+mitre):
	// what the skill is ABOUT. bodyHaystack adds the body text: what it merely
	// mentions. The ranker weighs meta matches far above body matches, so a
	// skill whose description is command injection outranks one that only
	// name-drops it in passing.
	metaHaystack string
	haystack     string
}

// LoadCatalog indexes <root>/**/*.md. A missing root yields an empty catalog;
// unreadable files are skipped so one bad skill cannot break a run.
func LoadCatalog(root string) (*Catalog, error) {
	c := &Catalog{root: root, skills: map[string]Skill{}}
	if strings.TrimSpace(root) == "" {
		return c, nil
	}
	info, err := os.Stat(root)
	if err != nil {
		if os.IsNotExist(err) {
			return c, nil
		}
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("skill root is not a directory: %s", root)
	}
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() || !strings.HasSuffix(strings.ToLower(d.Name()), ".md") {
			return nil
		}
		// README/index files are not skills: they pollute the catalog and the
		// ranking (a "README" hit is never the playbook the model needs).
		if strings.EqualFold(d.Name(), "README.md") {
			return nil
		}
		skill, err := readSkill(path)
		if err != nil || skill.Name == "" || skill.Description == "" {
			return nil
		}
		if _, dup := c.skills[skill.Name]; !dup {
			c.skills[skill.Name] = skill
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return c, nil
}

// Names returns the sorted skill names.
func (c *Catalog) Names() []string {
	if c == nil {
		return nil
	}
	out := make([]string, 0, len(c.skills))
	for name := range c.skills {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// EssentialSkillNames get pasted in full into every agent prompt instead of
// being left to the model's judgment about calling load_skill. OPSEC discipline
// and CVE/vulnerability intelligence have to hold across every task, and a
// hundred-entry catalog is far too easy for a model to skip over.
var EssentialSkillNames = []string{"opsec_noise_discipline", "vulnerability_intel", "evidence_artifacts"}

// Essential renders the bodies of the always-active skills, each labelled as a
// standing rule rather than a load-on-demand entry. The list comes from
// PARRIER_FORCE_SKILLS (comma-separated) when that is set, otherwise from
// EssentialSkillNames; ForceLoad names are always appended. Names that do not
// resolve are dropped so a typo cannot break a run. Result is empty when
// nothing resolves.
func (c *Catalog) Essential() string {
	if c == nil {
		return ""
	}
	names := append([]string(nil), EssentialSkillNames...)
	if env := strings.TrimSpace(os.Getenv("PARRIER_FORCE_SKILLS")); env != "" {
		names = nil
		for _, n := range strings.Split(env, ",") {
			if n = strings.TrimSpace(n); n != "" {
				names = append(names, n)
			}
		}
	}
	names = append(names, c.forced...)
	seen := make(map[string]struct{}, len(names))
	var b strings.Builder
	for _, name := range names {
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		body, err := c.Load(name)
		if err != nil {
			continue
		}
		if b.Len() == 0 {
			b.WriteString("Standing rules — always in force for every step, " +
				"already inlined here (no load_skill call needed):\n\n")
		}
		b.WriteString("## " + name + "\n\n" + strings.TrimSpace(body) + "\n\n")
	}
	return b.String()
}

// ForceLoad marks skills to inline in every agent prompt for this run, on top
// of EssentialSkillNames and PARRIER_FORCE_SKILLS. Use it for run-shape
// guarantees: an android:// engagement must carry the dynamic-instrumentation
// playbook even if the model never calls load_skill. Call it before the run's
// agents start; Essential is read concurrently after that.
func (c *Catalog) ForceLoad(names ...string) {
	if c == nil {
		return
	}
	for _, name := range names {
		if name = strings.TrimSpace(name); name != "" {
			c.forced = append(c.forced, name)
		}
	}
}

// Prompt lists "name — description" only. No skill body is ever inlined.
func (c *Catalog) Prompt() string {
	if c == nil || len(c.skills) == 0 {
		return ""
	}
	names := c.Names()
	var b strings.Builder
	b.WriteString("Available skills (load with load_skill when relevant; bodies are not preloaded):\n")
	for _, name := range names {
		b.WriteString("- " + name + " — " + c.skills[name].Description + "\n")
	}
	return b.String()
}

// skillHit is one catalog entry scored against a query.
type skillHit struct {
	name, desc string
	score      float64
}

const (
	defaultSkillLimit = 8
	// search/inline tuning. Weighted so a lone blob term (1) or two of them (2)
	// is not enough to dump a body, while a name hit (3+1..2 blob = 4+) or an
	// adjacency phrase (pair bonus 4/3 on top of its terms) clears the bar.
	skillInlineMinScore = 5
	// A skill body bigger than this is cut before inlining so one enormous
	// skill cannot swallow the turn; load_skill pages through the whole thing.
	skillInlineMaxBytes = 6 * 1024
	// load_skill page size; offset reaches the rest of a longer body.
	skillLoadMaxBytes = 20 * 1024
	// ponytail: plain term counts, no IDF weighting. A two-word vague query whose
	// rare-ish word lands in some skill's name ("web app" -> electron-desktop-apps)
	// can still inline a mediocre body. Upgrade to IDF scores if that shows up.
)

// RankSkills scores every skill against the query words found in its name,
// description, triggers and mitre metadata, with name hits counting for more.
//
// A confident top hit is delivered inline: the body is appended above the
// ranked list. Models reliably call search_skills but not the follow-up
// load_skill, so a name list alone left on-demand skills unread. Only the
// single best body is inlined — the rest stay load_skill material and a weak
// query inlines nothing.
func (c *Catalog) RankSkills(query string, limit int) string {
	if c == nil || len(c.skills) == 0 {
		return "the skill catalog is empty"
	}
	if limit <= 0 {
		limit = defaultSkillLimit
	}
	terms := strings.Fields(strings.ToLower(query))
	if len(terms) == 0 {
		return "no keywords supplied; pass terms such as \"jwt key confusion\" or \"nginx ssrf\""
	}
	hits := c.rankSkills(terms)
	if len(hits) == 0 {
		return "nothing matched those terms; try broader or different keywords, or read the full skill list in the system prompt"
	}
	if len(hits) > limit {
		hits = hits[:limit]
	}
	var b strings.Builder
	if c.confident(terms, hits[0].score) && c.marginClear(hits) {
		b.WriteString(c.inlineSkill(hits[0].name))
	}
	b.WriteString("Best skill matches — load_skill whichever fits:\n")
	for _, h := range hits {
		b.WriteString("- " + h.name + " — " + h.desc + "\n")
	}
	return b.String()
}

// marginClear requires the top hit to clearly beat the runner-up before a
// body is inlined: a near-tie means the query is ambiguous, and inlining the
// winner would hand the model the wrong playbook. A runaway top hit (or a
// single hit) always clears.
func (c *Catalog) marginClear(hits []skillHit) bool {
	if len(hits) == 1 {
		return true
	}
	if hits[1].score <= 0 {
		return true
	}
	return hits[0].score >= 1.25*hits[1].score
}

// confident reports whether the query earned an inline body: the top hit must
// clear skillInlineMinScore and at least one query term must be rare in the
// catalog. Filler words ("security", "testing") match dozens of skills, so a
// hit built only from them is a generic query, not a confident one — they still
// score high on blob and adjacency bonuses alone.
func (c *Catalog) confident(terms []string, topScore float64) bool {
	if topScore < skillInlineMinScore {
		return false
	}
	rare := len(c.skills) / 5 // a term in >20% of the catalog is a filler word
	if rare < 3 {
		rare = 3 // tiny catalogs would call every term common
	}
	// ponytail: single-term confidence stays score-gated; requiring two rare
	// terms would reject honest one-word queries like "jwt" or "sqlmap".
	rareCount := 0
	for _, t := range terms {
		df := 0
		for _, sk := range c.skills {
			// Rarity is measured on the curated metadata, not the body: a term
			// is specific when few skills are ABOUT it, not when few mention it
			// in passing. (The body inflated df and made every term look common.)
			if strings.Contains(sk.metaHaystack, t) {
				df++
			}
		}
		if df <= rare {
			rareCount++
		}
	}
	// A two-word generic query needs BOTH words rare to count as specific;
	// one filler pair matching many descriptions is not confidence.
	return rareCount >= 2 || (rareCount >= 1 && len(terms) == 1)
}

// rankSkills scores every skill against terms and returns the hits best first.
// Scoring is IDF-weighted (a term's rarity across the catalog sets its value)
// and word-boundary aware on names: a term that is a WHOLE token of the skill
// name ("sql" in sql-injection) is the strongest signal, a name substring is
// weaker, and a bare body mention is weighted only by rarity. This kills the
// two classic false positives: "sql injection" ranking nosql-injection first
// (sql is not a whole token there), and generic words like "misconfiguration"
// or "confusion" dragging unrelated skills to the top (they are common, so
// their IDF is near zero).
func (c *Catalog) rankSkills(terms []string) []skillHit {
	n := len(c.skills)
	// Two document frequencies: a term common in NAMES ("injection" labels a
	// dozen playbooks) must earn a small name bonus, while a term rare in names
	// ("sql") earns a large one. Body rarity is measured separately, so the two
	// signals are never conflated.
	nameDF := map[string]int{}
	bodyDF := map[string]int{}
	metaDF := map[string]int{}
	tokensOf := map[string]map[string]bool{}
	for name := range c.skills {
		tokensOf[name] = nameTokens(strings.ToLower(name))
	}
	for _, t := range terms {
		for name, sk := range c.skills {
			if tokensOf[name][t] {
				nameDF[t]++
			}
			if strings.Contains(sk.metaHaystack, t) {
				metaDF[t]++
			}
			if strings.Contains(sk.haystack, t) {
				bodyDF[t]++
			}
		}
	}
	nameIDF := func(t string) float64 { return math.Log(float64(n+1)/float64(nameDF[t]+1)) + 1 }
	metaIDF := func(t string) float64 { return math.Log(float64(n+1)/float64(metaDF[t]+1)) + 1 }
	bodyIDF := func(t string) float64 { return math.Log(float64(n+1)/float64(bodyDF[t]+1)) + 1 }
	var hits []skillHit
	// A hit must cover at least half the query terms: a single incidental
	// English word ("nonexistent") in one body must not rank a playbook for a
	// nonsense query, while genuine topical hits (which cover most terms) pass.
	minCoverage := (len(terms) + 1) / 2
	for name, sk := range c.skills {
		nameLower := strings.ToLower(name)
		tokens := tokensOf[name]
		score := 0.0
		covered := 0
		for _, t := range terms {
			hit := false
			switch {
			case tokens[t]:
				score += 5 * nameIDF(t) // whole-token name match, weighted by name rarity
				hit = true
			case strings.Contains(nameLower, t):
				score += 2 * nameIDF(t) // substring of the name
				hit = true
			}
			if strings.Contains(sk.metaHaystack, t) {
				score += 3 * metaIDF(t) // curated metadata: what the skill is about
				hit = true
			} else if strings.Contains(sk.haystack, t) {
				score += bodyIDF(t) // body-only mention: what it merely names
				hit = true
			}
			if hit {
				covered++
			}
		}
		if covered < minCoverage {
			continue
		}
		// Adjacency bonus: an exact phrase in the curated metadata is a strong
		// topical signal; the same phrase in the body is weaker.
		for i := 0; i+1 < len(terms); i++ {
			pair := terms[i] + " " + terms[i+1]
			switch {
			case strings.Contains(nameLower, pair):
				score += 4
			case strings.Contains(sk.metaHaystack, pair):
				score += 5 // exact phrase in the curated metadata: strongly topical
			case strings.Contains(sk.haystack, pair):
				score += 1
			}
		}
		if score > 0 {
			hits = append(hits, skillHit{name, sk.Description, score})
		}
	}
	// The rarest term is the query's most discriminative signal: skills that
	// actually cover it rank ahead of those that only hit the generic terms.
	// "nginx misconfiguration" must surface nginx playbooks, not generic
	// cloud-misconfiguration ones; "command injection shell" must surface
	// skills that discuss shells, not every skill with "injection" in the name.
	rarest := terms[0]
	for _, t := range terms {
		if bodyDF[t] < bodyDF[rarest] {
			rarest = t
		}
	}
	sort.Slice(hits, func(i, j int) bool {
		ci := strings.Contains(c.skills[hits[i].name].haystack, rarest)
		cj := strings.Contains(c.skills[hits[j].name].haystack, rarest)
		if ci != cj {
			return ci
		}
		if hits[i].score != hits[j].score {
			return hits[i].score > hits[j].score
		}
		return hits[i].name < hits[j].name
	})
	return hits
}

// nameTokens splits a skill name into whole lowercase tokens on non-letter
// boundaries, so "sql-injection" yields {sql, injection} and "nosql-injection"
// yields {nosql, injection} — "sql" is a token only of the first.
func nameTokens(name string) map[string]bool {
	out := map[string]bool{}
	for _, tok := range strings.FieldsFunc(name, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	}) {
		out[tok] = true
	}
	return out
}

// inlineSkill renders one skill body as a labelled block for inline delivery,
// capped at skillInlineMaxBytes and noting where it was cut. Empty on error so
// a broken skill file degrades to the plain name list.
func (c *Catalog) inlineSkill(name string) string {
	body, err := c.Load(name)
	if err != nil {
		return ""
	}
	body = strings.TrimSpace(body)
	note := ""
	if len(body) > skillInlineMaxBytes {
		full := len(body)
		cut := skillInlineMaxBytes
		if nl := strings.LastIndexByte(body[:cut], '\n'); nl > cut/2 {
			cut = nl
		}
		body = strings.TrimSpace(strings.ToValidUTF8(body[:cut], ""))
		note = fmt.Sprintf("\n[truncated: %d of %d bytes shown — load_skill %s for the rest]\n", cut, full, name)
	}
	return "--- Loaded skill: " + name + " ---\n" + body + "\n" + note + "--- end loaded skill ---\n\n"
}

// Load returns the skill body after frontmatter.
func (c *Catalog) Load(name string) (string, error) {
	if c == nil {
		return "", fmt.Errorf("no skill catalog is configured")
	}
	skill, ok := c.skills[strings.TrimSpace(name)]
	if !ok {
		msg := fmt.Sprintf("unknown skill %q", name)
		if near := c.closestNames(name, 5); len(near) > 0 {
			msg += "; closest: " + strings.Join(near, ", ")
		}
		return "", fmt.Errorf("%s; use search_skills to find the right one", msg)
	}
	data, err := os.ReadFile(skill.Path)
	if err != nil {
		return "", err
	}
	body := stripFrontmatter(string(data))
	if strings.TrimSpace(body) == "" {
		return "", fmt.Errorf("skill %q is empty", name)
	}
	return body, nil
}

// LoadPage is load_skill's view of Load: at most skillLoadMaxBytes from byte
// offset, cut on a line (or rune) boundary, with the offset to resume from.
func (c *Catalog) LoadPage(name string, offset int) (string, error) {
	body, err := c.Load(name)
	if err != nil {
		return "", err
	}
	offset = max(offset, 0)
	if offset >= len(body) {
		return "", fmt.Errorf("offset %d is past the end of skill %q (%d bytes)", offset, name, len(body))
	}
	end := offset + skillLoadMaxBytes
	if end >= len(body) {
		return body[offset:], nil
	}
	if nl := strings.LastIndexByte(body[offset:end], '\n'); nl > skillLoadMaxBytes/2 {
		end = offset + nl + 1
	}
	for end > offset+1 && !utf8.RuneStart(body[end]) {
		end--
	}
	return body[offset:end] + fmt.Sprintf("\n[truncated: bytes %d-%d of %d shown — load_skill name=%s offset=%d for the rest]", offset, end, len(body), strings.TrimSpace(name), end), nil
}

// closestNames ranks skill names against a mistyped one: a substring match in
// either direction beats shared name tokens. Zero-score names are dropped.
func (c *Catalog) closestNames(name string, n int) []string {
	q := strings.ToLower(strings.TrimSpace(name))
	if q == "" {
		return nil
	}
	qt := nameTokens(q)
	score := map[string]int{}
	var out []string
	for _, cand := range c.Names() {
		lc := strings.ToLower(cand)
		s := 0
		if strings.Contains(lc, q) || strings.Contains(q, lc) {
			s += 2
		}
		for tok := range nameTokens(lc) {
			if qt[tok] {
				s++
			}
		}
		if s > 0 {
			score[cand] = s
			out = append(out, cand)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return score[out[i]] > score[out[j]] })
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func readSkill(path string) (Skill, error) {
	f, err := os.Open(path)
	if err != nil {
		return Skill{}, err
	}
	defer f.Close()

	skill := Skill{Name: strings.TrimSuffix(filepath.Base(path), filepath.Ext(path)), Path: path}
	var meta string
	scanner := bufio.NewScanner(f)
	inFront := false
	sawFront := false
	for scanner.Scan() {
		line := scanner.Text()
		if !sawFront && strings.TrimSpace(line) == "---" {
			inFront, sawFront = true, true
			continue
		}
		if inFront {
			if strings.TrimSpace(line) == "---" {
				break
			}
			key, value, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			value = strings.TrimSpace(value)
			switch strings.TrimSpace(key) {
			case "name":
				if value != "" {
					skill.Name = value
				}
			case "description":
				skill.Description = value
			case "triggers", "mitre_attack":
				meta += " " + value
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return Skill{}, err
	}
	if !sawFront {
		return Skill{}, nil
	}
	if skill.Description == "" {
		skill.Description = "no description"
	}
	// The haystack includes the BODY (capped): technologies a skill covers are
	// usually named in its body, not its frontmatter, so a query like "nginx"
	// or "graphql" must find the skills that actually discuss them. The IDF
	// weighting in rankSkills keeps long bodies from dominating the score.
	var body strings.Builder
	for scanner.Scan() {
		body.WriteString(scanner.Text())
		body.WriteByte(' ')
		if body.Len() >= 8192 {
			break
		}
	}
	skill.metaHaystack = strings.ToLower(skill.Name + " " + skill.Description + " " + meta)
	skill.haystack = strings.ToLower(skill.metaHaystack + " " + body.String())
	return skill, nil
}

func stripFrontmatter(md string) string {
	if !strings.HasPrefix(strings.TrimSpace(md), "---") {
		return md
	}
	lines := strings.Split(md, "\n")
	if len(lines) > 0 && strings.TrimSpace(lines[0]) == "" {
		lines = lines[1:]
	}
	if len(lines) == 0 || strings.TrimSpace(lines[0]) != "---" {
		return md
	}
	for i := 1; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "---" {
			if i+1 >= len(lines) {
				return ""
			}
			return strings.TrimLeft(strings.Join(lines[i+1:], "\n"), "\n")
		}
	}
	return md
}

// SkillByName exposes one indexed skill for external tools (skill-embed).
func (c *Catalog) SkillByName(name string) (Skill, bool) {
	sk, ok := c.skills[name]
	return sk, ok
}
