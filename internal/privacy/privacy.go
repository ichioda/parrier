// Package privacy implements the LLM privacy gateway: a per-run reversible
// tokenization vault that keeps target data off the model provider's wire.
//
// Design contract (see docs/PRIVACY.md):
//   - The model only ever reasons about placeholders: every message content is
//     masked before it reaches the provider, including the system prompt.
//   - Tools act on real data: tool arguments are rehydrated at dispatch time,
//     locally, only in the argument position the model wrote them into.
//   - Tool output is re-masked before it re-enters model context, so a value
//     that escaped detection on the way out cannot survive the way back.
//   - Deterministic: the same real value maps to the same placeholder for the
//     whole run, so multi-turn reasoning about one host stays coherent.
//   - The mapping never leaves the process: it lives in memory, per run, and
//     there is deliberately no tool that resolves a placeholder for the model.
package privacy

import (
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// Category names the token families. The default set is deliberately small —
// high-value, low-ambiguity — per the incremental-boundary strategy: widening
// it (URL, PATH, ...) trades model blindness for coverage and should be
// measured before shipping.
type Category string

const (
	Cred   Category = "CRED"
	Email  Category = "EMAIL"
	IP     Category = "IP"
	Domain Category = "DOMAIN"
	User   Category = "USER"
)

// tokenShape matches only tokens this vault issued: CATEGORY_NNN. Anchored so
// a model-invented token is distinguishable from prose (Unmask ignores it).
var tokenShape = regexp.MustCompile(`\b(CRED|EMAIL|IP|DOMAIN|USER)_(\d{3})\b`)

var (
	emailRe  = regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`)
	ipRe     = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	domainRe = regexp.MustCompile(`\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|io|br|pt|dev|app|cloud|xyz|me|co|edu|gov|info)\b`)
	ansiRe   = regexp.MustCompile("\x1b\\[[0-9;?]*[ -/]*[@-~]")
)

// Vault is the per-run, in-memory, reversible tokenizer. Safe for concurrent
// use: tools may dispatch in parallel while the model stream is masked.
type Vault struct {
	mu     sync.Mutex
	next   map[Category]int
	tokens map[string]string // real value -> placeholder
	reals  map[string]string // placeholder -> real value
}

func NewVault() *Vault {
	return &Vault{
		next:   make(map[Category]int),
		tokens: make(map[string]string),
		reals:  make(map[string]string),
	}
}

// Register adds an explicit value under a category (credentials are
// register-only by policy: they are never regex-detected from free text,
// because a reformatted secret is the one leak an output pass cannot catch).
// Idempotent: re-registering a known value returns its existing token.
func (v *Vault) Register(value, cat string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.lockedToken(value, Category(cat))
}

// lockedToken maps or mints the placeholder for value. Callers hold v.mu.
func (v *Vault) lockedToken(value string, cat Category) string {
	if tok, ok := v.tokens[value]; ok {
		return tok
	}
	v.next[cat]++
	tok := string(cat) + "_" + strconv.Itoa(100+v.next[cat])
	v.tokens[value] = tok
	v.reals[tok] = value
	return tok
}

func (v *Vault) token(value string, cat Category) string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.lockedToken(value, cat)
}

// Mask replaces every detected or registered value in text with its
// placeholder. ANSI escapes are stripped first: they glue to values and defeat
// word-boundary detection. Registered values (longest first) are replaced
// before pattern detection so a registered domain is not partially eaten by
// the domain regex.
func (v *Vault) Mask(text string) string {
	if text == "" {
		return text
	}
	text = ansiRe.ReplaceAllString(text, "")
	// Registered values, longest first, so overlapping entries lose the
	// shorter one.
	v.mu.Lock()
	known := make([]string, 0, len(v.tokens))
	for k := range v.tokens {
		known = append(known, k)
	}
	v.mu.Unlock()
	for i := 0; i < len(known); i++ { // tiny n: insertion sort by length desc
		for j := i + 1; j < len(known); j++ {
			if len(known[j]) > len(known[i]) {
				known[i], known[j] = known[j], known[i]
			}
		}
	}
	for _, k := range known {
		if k != "" && strings.Contains(text, k) {
			text = strings.ReplaceAll(text, k, v.token(k, Category("")))
		}
	}
	// Detection order matters: emails embed domains, IPs are not domains.
	text = emailRe.ReplaceAllStringFunc(text, func(m string) string { return v.token(m, Email) })
	text = ipRe.ReplaceAllStringFunc(text, func(m string) string {
		if ip := net.ParseIP(m); ip != nil && ip.To4() != nil {
			return v.token(m, IP)
		}
		return m // not a real IPv4 (version fragments like 17.10.1 stay real)
	})
	text = domainRe.ReplaceAllStringFunc(text, func(m string) string { return v.token(m, Domain) })
	return text
}

// Unmask restores every token THIS vault issued. A token the model invented
// (wrong number, unknown category) is passed through untouched: refusing to
// guess is what keeps restoration unambiguous.
func (v *Vault) Unmask(text string) string {
	return tokenShape.ReplaceAllStringFunc(text, func(m string) string {
		v.mu.Lock()
		real, ok := v.reals[m]
		v.mu.Unlock()
		if !ok {
			return m // not ours: leave in place, never fabricate
		}
		return real
	})
}

// Size reports how many values are mapped (run diagnostics, tests).
func (v *Vault) Size() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.tokens)
}
