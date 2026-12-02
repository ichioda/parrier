// Package policy gates target admission for scan launches: operator domain
// bans and exemptions that override them.
//
// Matching is label-boundary only:
// a host is banned iff it equals a banned pattern or ends with ".<pattern>" —
// never a substring — so x.gov.evil.io is admitted while sub.agency.gov is
// refused by a "gov" ban. IP literals (loopback and RFC1918/ULA included) are
// never banned, keeping local labs and CTF boxes scannable.
package policy

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Verdict is the outcome of an admission check. The zero value admits the
// host; Banned refuses it, naming the matching rule.
type Verdict struct {
	Banned bool
	Rule   string
	// Exempt is set when an allow-domain admitted a host that a ban rule
	// would otherwise have caught (or could have caught).
	Exempt bool
	// Private is set for loopback/private IP literals so callers can label
	// local-lab targets; those hosts are never banned.
	Private bool
	Host    string
}

// Allowed is the admitting zero verdict.
var Allowed = Verdict{}

// Refusal renders the operator-facing refusal for a banned verdict.
func (v Verdict) Refusal(original string) string {
	return fmt.Sprintf(
		"Refusing to scan target '%s': host '%s' is on the operator ban list ('%s'). "+
			"Parrier excludes banned targets from its scan range.",
		original, v.Host, v.Rule,
	)
}

// Rules is a rule set as loaded or defaulted; NewChecker compiles it.
type Rules struct {
	BannedDomains  []string
	AllowedDomains []string
}

// DefaultRules is empty: no targets are banned out of the box. Operators who
// want bans configure them (PARRIER_TARGET_BANS / _BANS_FILE) and allow
// exemptions (PARRIER_TARGET_ALLOW / _ALLOW_FILE).
func DefaultRules() Rules {
	return Rules{}
}

// Environment names.
var (
	bansFileEnv    = []string{"PARRIER_TARGET_BANS_FILE"}
	allowFileEnv   = []string{"PARRIER_TARGET_ALLOW_FILE"}
	bansInlineEnv  = []string{"PARRIER_TARGET_BANS"}
	allowInlineEnv = []string{"PARRIER_TARGET_ALLOW"}
)

// Checker is a compiled, read-only rule set; safe for concurrent use.
type Checker struct {
	domains []string
	allowed []string
}

// NewChecker normalizes rule patterns (case, surrounding whitespace, leading
// dots), dedupes and sorts them, and compiles them for matching.
func NewChecker(rules Rules) *Checker {
	return &Checker{
		domains: normalizePatterns(rules.BannedDomains),
		allowed: normalizePatterns(rules.AllowedDomains),
	}
}

func normalizePatterns(raw []string) []string {
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, pattern := range raw {
		pattern = normalizePattern(pattern)
		if pattern == "" {
			continue
		}
		if _, dup := seen[pattern]; dup {
			continue
		}
		seen[pattern] = struct{}{}
		out = append(out, pattern)
	}
	sort.Strings(out)
	return out
}

func normalizePattern(pattern string) string {
	return strings.TrimLeft(strings.ToLower(strings.TrimSpace(pattern)), ".")
}

// Check decides admission for one host. Exemptions win over bans; matching is
// exact or dot-boundary, never substring.
func (c *Checker) Check(host string) Verdict {
	h := strings.TrimSuffix(strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]"), ".")
	if ip := net.ParseIP(h); ip != nil {
		return Verdict{Host: h, Private: ip.IsLoopback() || ip.IsPrivate()}
	}
	if !hostChars(h) {
		return Allowed
	}
	if rule, ok := matchRule(c.allowed, h); ok {
		return Verdict{Host: h, Rule: rule, Exempt: true}
	}
	if rule, ok := matchRule(c.domains, h); ok {
		return Verdict{Host: h, Rule: rule, Banned: true}
	}
	return Allowed
}

// matchRule reports the first pattern h equals or sits under at a label
// boundary: "gov" matches agency.gov and sub.agency.gov but never
// x.gov.evil.io.
func matchRule(patterns []string, h string) (string, bool) {
	for _, pattern := range patterns {
		if h == pattern || strings.HasSuffix(h, "."+pattern) {
			return pattern, true
		}
	}
	return "", false
}

// CheckTargetString decides admission for a raw target string. Strings that
// carry no checkable host (non-host schemes, local paths, package ids) are
// admitted.
func (c *Checker) CheckTargetString(s string) Verdict {
	host, ok := HostOf(s)
	if !ok {
		return Allowed
	}
	return c.Check(host)
}

// CheckURL decides admission for an absolute URL.
func (c *Checker) CheckURL(raw string) Verdict {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return Allowed
	}
	return c.Check(u.Hostname())
}

var hostSchemes = map[string]struct{}{"http": {}, "https": {}, "git": {}}

// HostOf extracts the admission-checkable host from a raw target string.
// Only http/https/git URLs carry a network host; other schemes (android://,
// postman://) carry a package or collection id. A scheme-less candidate must
// itself look like a dotted host (git@host:path scp-syntax accepted); ports,
// userinfo and IPv6 brackets are dropped.
func HostOf(raw string) (string, bool) {
	candidate := strings.TrimSpace(raw)
	if candidate == "" || strings.Contains(candidate, "\\") {
		return "", false
	}
	if strings.Contains(candidate, "://") {
		// Schemes are case-insensitive (RFC 3986), but Go's parser rejects
		// an uppercase first scheme letter — normalize before parsing.
		if i := strings.Index(candidate, "://"); i >= 0 {
			candidate = strings.ToLower(candidate[:i]) + candidate[i:]
		}
		u, err := url.Parse(candidate)
		if err != nil {
			return "", false
		}
		if _, ok := hostSchemes[u.Scheme]; !ok {
			return "", false
		}
		return lowerHost(u.Hostname())
	}
	if strings.HasPrefix(strings.ToLower(candidate), "git@") {
		// git@host:path — scp-style syntax no URL parser accepts.
		candidate = candidate[len("git@"):]
		if i := strings.IndexByte(candidate, ':'); i >= 0 {
			candidate = candidate[:i]
		}
	} else {
		if i := strings.IndexByte(candidate, '/'); i >= 0 {
			candidate = candidate[:i]
		}
		if i := strings.LastIndexByte(candidate, '@'); i >= 0 {
			candidate = candidate[i+1:]
		}
	}
	if !validDottedHost(strings.TrimSuffix(candidate, ".")) {
		return "", false
	}
	u, err := url.Parse("https://" + strings.TrimSuffix(candidate, "."))
	if err != nil {
		return "", false
	}
	return lowerHost(u.Hostname())
}

// validDottedHost rejects path fragments ("." or "..") and empty labels so a
// local path can never be mistaken for a hostname.
func validDottedHost(candidate string) bool {
	if candidate == "" || candidate == "." || candidate == ".." || !strings.Contains(candidate, ".") {
		return false
	}
	if strings.HasPrefix(candidate, ".") || strings.HasSuffix(candidate, ".") || strings.Contains(candidate, "..") {
		return false
	}
	return hostChars(candidate)
}

func lowerHost(host string) (string, bool) {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" {
		return "", false
	}
	return host, true
}

// hostChars reports whether s is hostname-shaped: ASCII letters, digits,
// dots, hyphens, underscores. Bytes >= 0x80 pass through because IDNA
// punycode rewrites only non-ASCII labels — ASCII labels and dot boundaries
// survive encoding, so raw dot-boundary matching equals punycode matching.
func hostChars(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.' || c == '-' || c == '_' || c >= 0x80:
		default:
			return false
		}
	}
	return true
}

// patternsPayload is a decoded policy document: {"domains": [...],
// "allow": [...]}. Bare carries a plain comma-separated pattern list (inline
// env variant).
type patternsPayload struct {
	domains []string
	allow   []string
	bare    []string
}

// LoadRules starts from DefaultRules and layers, in order:
// bans file (JSON, wins over inline), inline bans (JSON object or
// comma-separated domain list), then allow file and inline allow. Malformed
// policy input is an error — a typo'd rule file must fail loud, never
// silently narrow the bans.
func LoadRules(env func(string) string) (Rules, error) {
	rules := DefaultRules()

	if src := firstEnv(env, bansFileEnv); src != "" {
		payload, err := patternsFromFile(src)
		if err != nil {
			return Rules{}, err
		}
		rules.BannedDomains = append(rules.BannedDomains, payload.domains...)
	} else if inline := firstEnv(env, bansInlineEnv); inline != "" {
		payload, err := patternsFromInline(inline)
		if err != nil {
			return Rules{}, fmt.Errorf("cannot parse %s inline JSON: %w", bansInlineEnv[0], err)
		}
		if payload.bare != nil {
			rules.BannedDomains = append(rules.BannedDomains, payload.bare...)
		} else {
			rules.BannedDomains = append(rules.BannedDomains, payload.domains...)
		}
	}

	if src := firstEnv(env, allowFileEnv); src != "" {
		payload, err := patternsFromFile(src)
		if err != nil {
			return Rules{}, err
		}
		rules.AllowedDomains = append(rules.AllowedDomains, payload.domains...)
		rules.AllowedDomains = append(rules.AllowedDomains, payload.allow...)
	} else if inline := firstEnv(env, allowInlineEnv); inline != "" {
		payload, err := patternsFromInline(inline)
		if err != nil {
			return Rules{}, fmt.Errorf("cannot parse %s inline JSON: %w", allowInlineEnv[0], err)
		}
		if payload.bare != nil {
			rules.AllowedDomains = append(rules.AllowedDomains, payload.bare...)
		} else {
			rules.AllowedDomains = append(rules.AllowedDomains, payload.domains...)
			rules.AllowedDomains = append(rules.AllowedDomains, payload.allow...)
		}
	}

	return rules, nil
}

func firstEnv(env func(string) string, names []string) string {
	for _, name := range names {
		if v := strings.TrimSpace(env(name)); v != "" {
			return v
		}
	}
	return ""
}

func patternsFromFile(path string) (patternsPayload, error) {
	data, err := os.ReadFile(expandHome(path))
	if err != nil {
		return patternsPayload{}, fmt.Errorf("cannot read target policy file %q: %w", path, err)
	}
	payload, err := decodePatterns(data)
	if err != nil {
		return patternsPayload{}, fmt.Errorf("cannot read target policy file %q: %w", path, err)
	}
	return payload, nil
}

// patternsFromInline accepts a JSON object or a plain comma-separated pattern
// list; anything that looks like JSON but fails to parse is an error.
func patternsFromInline(raw string) (patternsPayload, error) {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		return decodePatterns([]byte(trimmed))
	}
	return patternsPayload{bare: splitCommaList(trimmed)}, nil
}

func decodePatterns(data []byte) (patternsPayload, error) {
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		return patternsPayload{}, fmt.Errorf("target policy payload must be a JSON object: %w", err)
	}
	if _, removed := doc["suffixes"]; removed {
		return patternsPayload{}, fmt.Errorf(`"suffixes" is no longer supported: list those hosts under "domains"`)
	}
	return patternsPayload{
		domains: patternList(doc["domains"]),
		allow:   patternList(doc["allow"]),
	}, nil
}

func patternList(raw any) []string {
	items, ok := raw.([]any)
	if !ok {
		return nil
	}
	var out []string
	for _, item := range items {
		s, ok := item.(string)
		if !ok {
			continue
		}
		if pattern := normalizePattern(s); pattern != "" {
			out = append(out, pattern)
		}
	}
	return out
}

func splitCommaList(raw string) []string {
	var out []string
	for _, item := range strings.Split(raw, ",") {
		if pattern := normalizePattern(item); pattern != "" {
			out = append(out, pattern)
		}
	}
	return out
}

func expandHome(path string) string {
	if path != "~" && !strings.HasPrefix(path, "~/") && !strings.HasPrefix(path, `~\`) {
		return path
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return path
	}
	if path == "~" {
		return home
	}
	return filepath.Join(home, path[2:])
}

// networkCommands are commands whose bare-host arguments are network targets,
// not file names or prose. Bare dotted tokens are only checked for these, so
// `echo agency.gov` does not become a false positive while
// `nmap agency.gov` and `curl agency.gov` fail closed.
var networkCommands = map[string]bool{
	"curl": true, "wget": true, "nmap": true, "masscan": true, "naabu": true,
	"dig": true, "host": true, "nslookup": true, "ping": true, "traceroute": true,
	"nc": true, "netcat": true, "ncat": true, "ssh": true, "scp": true, "sftp": true,
	"git": true, "httpx": true, "ffuf": true, "gobuster": true, "dirb": true,
	"nikto": true, "sqlmap": true, "openssl": true, "python": true, "python3": true,
	"node": true, "ruby": true, "perl": true, "php": true, "go": true,
	"whatweb": true, "wafw00f": true, "subfinder": true, "amass": true,
	"nuclei": true, "katana": true, "gospider": true, "dnsx": true,
	"browser": true, "agent-browser": true,
}

// CheckCommand applies target bans to a shell command string. It checks URLs,
// git remotes and bare hosts passed to network tools; bare dotted tokens in
// non-network commands are left alone to avoid trivial false positives. Clear
// banned targets fail closed.
func (c *Checker) CheckCommand(command string) *Verdict {
	trimmed := strings.TrimSpace(command)
	if trimmed == "" {
		return nil
	}
	fields := strings.Fields(trimmed)
	if len(fields) == 0 {
		return nil
	}
	networkTool := false
	first := ""
	var rest []string
	for i, raw := range fields {
		name := strings.ToLower(strings.Trim(raw, `"'()[]{},;`))
		if name == "sudo" || name == "env" {
			continue
		}
		if strings.Contains(name, "=") && !strings.HasPrefix(name, "-") {
			continue // leading VAR=value assignment
		}
		first = filepathBase(name)
		rest = fields[i+1:]
		break
	}
	if first == "git" {
		networkTool = gitNetworkSubcommand(rest)
	} else if networkCommands[first] {
		networkTool = true
	}
	for _, raw := range fields {
		token := strings.Trim(raw, `"'()[]{},;`+"`")
		if token == "" {
			continue
		}
		// --flag=value spellings
		if i := strings.IndexByte(token, '='); i >= 0 {
			token = strings.Trim(token[i+1:], `"'()[]{},;`+"`")
		}
		if token == "" {
			continue
		}
		if strings.HasPrefix(token, "//") {
			token = "https:" + token
		}
		if strings.Contains(token, "://") || strings.HasPrefix(strings.ToLower(token), "git@") {
			if v := c.CheckTargetString(token); v.Banned && !v.Exempt {
				return &v
			}
			continue
		}
		if networkTool {
			if strings.Contains(token, "@") {
				if v := c.CheckTargetString(token); v.Banned && !v.Exempt {
					return &v
				}
				continue
			}
			candidate := token
			if i := strings.IndexByte(candidate, '/'); i > 0 {
				candidate = candidate[:i]
			}
			if looksLikeBareHost(candidate) {
				if v := c.Check(candidate); v.Banned && !v.Exempt {
					return &v
				}
			}
		}
	}
	return nil
}

func filepathBase(s string) string {
	if i := strings.LastIndexAny(s, `/\`); i >= 0 {
		s = s[i+1:]
	}
	return strings.TrimSuffix(strings.ToLower(s), ".exe")
}

func gitNetworkSubcommand(args []string) bool {
	for _, arg := range args {
		arg = strings.Trim(arg, `"'()[]{},;`)
		if strings.HasPrefix(arg, "-") {
			continue
		}
		switch arg {
		case "clone", "fetch", "pull", "push", "ls-remote", "remote", "submodule":
			return true
		default:
			return false
		}
	}
	return false
}

func looksLikeBareHost(token string) bool {
	if strings.ContainsAny(token, `/\=@ `) || strings.HasPrefix(token, "-") {
		return false
	}
	if host, _, err := net.SplitHostPort(token); err == nil {
		token = host
	}
	if net.ParseIP(strings.Trim(token, "[]")) != nil {
		return true
	}
	if !strings.Contains(token, ".") || strings.HasPrefix(token, ".") || strings.HasSuffix(token, ".") {
		return false
	}
	for _, part := range strings.Split(token, ".") {
		if part == "" {
			return false
		}
	}
	return hostChars(token)
}
