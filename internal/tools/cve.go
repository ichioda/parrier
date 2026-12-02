package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"
)

// CVESearchInput is the cve_search schema.
type CVESearchInput struct {
	Product string `json:"product" jsonschema:"description=Product name from recon, e.g. Apache Tomcat"`
	Version string `json:"version,omitempty" jsonschema:"description=Exact version if known"`
	Vendor  string `json:"vendor,omitempty" jsonschema:"description=Optional vendor hint (CPE form)"`
	Limit   int    `json:"limit,omitempty" jsonschema:"description=Maximum results (1-20, default 10)"`
}

type cveSummary struct {
	CVE           string         `json:"cve"`
	Title         string         `json:"title,omitempty"`
	Description   string         `json:"description,omitempty"`
	Published     string         `json:"published,omitempty"`
	Severity      map[string]any `json:"severity,omitempty"`
	VersionMatch  string         `json:"version_match,omitempty"`
	AffectedRange []string       `json:"affected_ranges,omitempty"`
}

func newCVETool(cfg CVEConfig) (tool.InvokableTool, error) {
	if cfg.Client == nil {
		cfg.Client = &http.Client{Timeout: 30 * time.Second}
	}
	return utils.InferTool("cve_search",
		"Search known CVEs for a product/version fingerprint via CIRCL Vulnerability-Lookup. Returns advisory summaries ordered by CVSS. Version matching is best-effort; 'unknown' means unverified, never safe. Network failures return success=false with a reason.",
		func(ctx context.Context, in *CVESearchInput) (string, error) {
			return cveSearch(ctx, cfg, in)
		})
}

func cveSearch(ctx context.Context, cfg CVEConfig, in *CVESearchInput) (string, error) {
	if !cfg.Enabled {
		return cveJSON(map[string]any{"success": false, "error": "CVE lookup is disabled (PARRIER_CVE_LOOKUP=off)"}), nil
	}
	product := strings.TrimSpace(in.Product)
	if product == "" {
		return "", fmt.Errorf("product is required")
	}
	limit := in.Limit
	if limit <= 0 {
		limit = 10
	}
	if limit > 20 {
		limit = 20
	}
	candidates := cveCandidates(product, in.Vendor)
	if len(candidates) == 0 {
		return cveJSON(map[string]any{"success": false, "error": "product name has no searchable terms"}), nil
	}
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		base = "https://vulnerability.circl.lu"
	}
	type fetchResult struct {
		records []cveRecord
		total   int
	}
	var chosen *fetchResult
	var tried []string
	for _, pair := range candidates {
		endpoint := fmt.Sprintf("%s/api/search/%s/%s?per_page=%d&page=1", base, url.PathEscape(pair[0]), url.PathEscape(pair[1]), limit)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("User-Agent", browserUserAgent)
		resp, err := cfg.Client.Do(req)
		if err != nil {
			return cveJSON(map[string]any{"success": false, "error": "CVE search network error: " + err.Error()}), nil
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
		resp.Body.Close()
		if readErr != nil {
			return cveJSON(map[string]any{"success": false, "error": "CVE search response read failed"}), nil
		}
		if resp.StatusCode == http.StatusNotFound {
			tried = append(tried, pair[0]+"/"+pair[1])
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return cveJSON(map[string]any{"success": false, "error": fmt.Sprintf("CVE search rejected the request (HTTP %d)", resp.StatusCode)}), nil
		}
		var payload struct {
			TotalCount int              `json:"total_count"`
			Results    map[string][]any `json:"results"`
		}
		if err := json.Unmarshal(body, &payload); err != nil {
			return cveJSON(map[string]any{"success": false, "error": "CVE search returned an unexpected response"}), nil
		}
		records := flattenCVERecords(payload.Results)
		tried = append(tried, pair[0]+"/"+pair[1])
		if len(records) > 0 {
			chosen = &fetchResult{records: records, total: payload.TotalCount}
			break
		}
	}
	if chosen == nil {
		return cveJSON(map[string]any{
			"success": true, "query": cveQuery(product, versionOr(in.Version), in.Vendor, limit),
			"results": []any{}, "candidates_tried": tried,
			"note": "no indexed records found for the product candidates",
		}), nil
	}
	summaries := make([]cveSummary, 0, len(chosen.records))
	for _, rec := range chosen.records {
		sum := cveSummary{CVE: rec.CVE, Title: rec.Title, Description: rec.Description, Published: rec.Published, Severity: rec.Severity, AffectedRange: rec.AffectedRange}
		if strings.TrimSpace(in.Version) != "" {
			sum.VersionMatch = cveVersionMatch(rec.record, in.Version)
			if sum.VersionMatch == "" {
				sum.VersionMatch = "unknown"
			}
		}
		summaries = append(summaries, sum)
	}
	sort.SliceStable(summaries, func(i, j int) bool {
		return cvssScore(summaries[i].Severity) > cvssScore(summaries[j].Severity)
	})
	truncated := len(summaries) > limit || (chosen.total > 0 && chosen.total > limit)
	if len(summaries) > limit {
		summaries = summaries[:limit]
	}
	out := map[string]any{
		"success": true, "query": cveQuery(product, versionOr(in.Version), in.Vendor, limit),
		"total_indexed": chosen.total, "results": summaries, "truncated": truncated,
		"candidates_tried": tried,
	}
	if strings.TrimSpace(in.Version) != "" {
		out["note"] = "version_match is best-effort against the advisory's declared ranges; 'unknown' is unverified, not safe"
	}
	if truncated {
		out["note"] = strings.TrimSpace(fmt.Sprint(out["note"], " results are truncated; narrow the product or raise limit"))
	}
	return cveJSON(out), nil
}

func versionOr(v string) string { return strings.TrimSpace(v) }

func cveQuery(product, version, vendor string, limit int) map[string]any {
	return map[string]any{"product": product, "version": version, "vendor": vendor, "limit": limit}
}

func cveJSON(v any) string {
	data, _ := json.MarshalIndent(v, "", "  ")
	return string(data)
}

type cveRecord struct {
	cveSummary
	record map[string]any
}

func flattenCVERecords(results map[string][]any) []cveRecord {
	var out []cveRecord
	seen := map[string]bool{}
	for _, items := range results {
		for _, item := range items {
			pair, ok := item.([]any)
			if !ok || len(pair) < 2 {
				continue
			}
			id, _ := pair[0].(string)
			rec, ok := pair[1].(map[string]any)
			if !ok || id == "" || seen[strings.ToLower(id)] {
				continue
			}
			if meta, ok := rec["cveMetadata"].(map[string]any); ok {
				if realID, ok := meta["cveId"].(string); ok && realID != "" {
					id = realID
				}
			}
			id = strings.ToUpper(id)
			if !strings.HasPrefix(id, "CVE-") {
				continue
			}
			seen[strings.ToLower(id)] = true
			out = append(out, cveRecord{
				cveSummary: cveSummary{
					CVE: id, Title: cnaString(rec, "title"), Description: cnaDescription(rec),
					Published: metadataString(rec, "datePublished"), Severity: cnaSeverity(rec),
					AffectedRange: cnaRanges(rec),
				},
				record: rec,
			})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Published > out[j].Published })
	return out
}

func cna(rec map[string]any) map[string]any {
	containers, _ := rec["containers"].(map[string]any)
	cna, _ := containers["cna"].(map[string]any)
	return cna
}

func cnaString(rec map[string]any, key string) string {
	v, _ := cna(rec)[key].(string)
	return strings.TrimSpace(v)
}

func cnaDescription(rec map[string]any) string {
	entries, _ := cna(rec)["descriptions"].([]any)
	for _, entry := range entries {
		m, _ := entry.(map[string]any)
		if text, _ := m["value"].(string); strings.TrimSpace(text) != "" {
			return strings.TrimSpace(text)
		}
	}
	return ""
}

func metadataString(rec map[string]any, key string) string {
	meta, _ := rec["cveMetadata"].(map[string]any)
	v, _ := meta[key].(string)
	if len(v) >= 10 {
		return v[:10]
	}
	return v
}

func cnaSeverity(rec map[string]any) map[string]any {
	best := map[string]any(nil)
	bestScore := -1.0
	containers, _ := rec["containers"].(map[string]any)
	blocks := []any{}
	if c, ok := containers["cna"].(map[string]any); ok {
		if metrics, ok := c["metrics"].([]any); ok {
			blocks = append(blocks, metrics...)
		}

	}
	if adps, ok := containers["adp"].([]any); ok {
		for _, adp := range adps {
			if m, ok := adp.(map[string]any); ok {
				if metrics, ok := m["metrics"].([]any); ok {
					blocks = append(blocks, metrics...)
				}
			}
		}
	}
	for _, block := range blocks {
		m, _ := block.(map[string]any)
		for _, key := range []string{"cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"} {
			metric, _ := m[key].(map[string]any)
			score, ok := metric["baseScore"].(float64)
			if !ok || score <= bestScore {
				continue
			}
			bestScore = score
			best = map[string]any{"score": score}
			if vector, ok := metric["vectorString"].(string); ok {
				best["vector"] = vector
			}
		}
	}
	return best
}

func cvssScore(sev map[string]any) float64 {
	if sev == nil {
		return -1
	}
	if v, ok := sev["score"].(float64); ok {
		return v
	}
	return -1
}

// cnaRanges renders the advisory's affected versions as readable ranges. The
// "<product>: >= LOWER < BOUND" shape matters: LOWER is the inclusive start of
// the range, not a single affected version, and a reader that mistakes one for
// the other reintroduces the false positive this rendering exists to prevent.
// Entries the advisory marks unaffected (per-entry status, or a product-wide
// defaultStatus=unaffected without an overriding status) are skipped.
func cnaRanges(rec map[string]any) []string {
	var out []string
	affected, _ := cna(rec)["affected"].([]any)
	for _, a := range affected {
		m, _ := a.(map[string]any)
		vendor, _ := m["vendor"].(string)
		product, _ := m["product"].(string)
		defaultStatus, _ := m["defaultStatus"].(string)
		versions, _ := m["versions"].([]any)
		for _, v := range versions {
			vm, _ := v.(map[string]any)
			if !cveEntryAffected(vm, defaultStatus) {
				continue
			}
			line := cveRangeLine(vm)
			if line == "" {
				continue
			}
			out = append(out, strings.TrimSpace(vendor+" / "+product+": "+line))
		}
	}
	if len(out) > 12 {
		out = out[:12]
	}
	return out
}

// cveRangeLine renders one versions[] entry, or "" when it carries no bound at
// all. Every field is prefixed so the lower bound is never read as an exact
// version.
func cveRangeLine(vm map[string]any) string {
	var parts []string
	if lower, _ := vm["version"].(string); lower != "" {
		parts = append(parts, ">= "+lower)
	}
	if less, _ := vm["lessThan"].(string); less != "" {
		parts = append(parts, "< "+less)
	}
	if lessEq, _ := vm["lessThanOrEqual"].(string); lessEq != "" {
		parts = append(parts, "<= "+lessEq)
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, " ")
}

// cveVersionMatch reports whether target provably falls inside a range the
// advisory marks affected. Only "affected" is ever returned for a match; every
// other outcome stays "unknown", because an unparsed range or an unsupported
// versionType is unverified, never safe.
func cveVersionMatch(rec map[string]any, target string) string {
	affected, _ := cna(rec)["affected"].([]any)
	for _, a := range affected {
		m, _ := a.(map[string]any)
		defaultStatus, _ := m["defaultStatus"].(string)
		versions, _ := m["versions"].([]any)
		for _, v := range versions {
			vm, _ := v.(map[string]any)
			if !cveEntryAffected(vm, defaultStatus) {
				continue
			}
			if cveVersionAffected(vm, target) {
				return "affected"
			}
		}
	}
	return "unknown"
}

// cveEntryAffected resolves a versions[] entry's affected status. CVE 5.1 puts
// "status" on the entry; a product may instead set "defaultStatus" and let
// entries override it. Absent both, the entry predates 5.1 and is affected.
func cveEntryAffected(vm map[string]any, defaultStatus string) bool {
	if status, _ := vm["status"].(string); status != "" {
		return strings.EqualFold(status, "affected")
	}
	if defaultStatus != "" {
		return strings.EqualFold(defaultStatus, "affected")
	}
	return true
}

// cveVersionAffected evaluates one CVE 5.x versions[] entry against target.
//
// "version" is NOT an equality-only field: paired with lessThan or
// lessThanOrEqual it is the inclusive LOWER bound of a half-open range, so
// {"version":"2.0","lessThan":"2.15.0"} means [2.0, 2.15.0) and excludes 1.x.
// Treating it as equality was a false-positive bug: any 1.2.x build of the
// product was reported affected by a 2.x-only advisory.
//
// The range is only ever confirmed from evidence: a comparison that cannot be
// made (git hashes, "unspecified", text prereleases) returns false instead of
// guessing in either direction.
func cveVersionAffected(vm map[string]any, target string) bool {
	if !cveEntryAffected(vm, "") {
		return false
	}
	lower, _ := vm["version"].(string)
	less, _ := vm["lessThan"].(string)
	lessEq, _ := vm["lessThanOrEqual"].(string)

	if less == "" && lessEq == "" {
		// Point form: the advisory names one exact affected version.
		if lower == "" {
			return false
		}
		cmp, ok := versionCompare(target, lower)
		return ok && cmp == 0
	}
	// Range form: check the lower bound when the record declares one.
	if lower != "" {
		if cmp, ok := versionCompare(target, lower); !ok || cmp < 0 {
			return false
		}
	}
	bound, inclusive := less, false
	if bound == "" {
		bound, inclusive = lessEq, true
	}
	cmp, ok := versionCompare(target, bound)
	if !ok {
		return false
	}
	if inclusive {
		return cmp <= 0
	}
	return cmp < 0
}

// versionCompare compares two version strings field by field, numerically.
// ok is false when either side is not a plain numeric version (a git hash,
// "unspecified", a text prerelease); callers must read that as "cannot
// decide", never as "inside the range".
func versionCompare(a, b string) (int, bool) {
	pa, okA := versionParts(a)
	pb, okB := versionParts(b)
	if !okA || !okB {
		return 0, false
	}
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		if x < y {
			return -1, true
		}
		if x > y {
			return 1, true
		}
	}
	return 0, true
}

func versionParts(v string) ([]int, bool) {
	v = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(v)), "v")
	fields := strings.FieldsFunc(v, func(r rune) bool { return r == '.' || r == '-' || r == '_' })
	if len(fields) == 0 {
		return nil, false
	}
	out := make([]int, 0, len(fields))
	for _, field := range fields {
		n, err := strconv.Atoi(field)
		if err != nil {
			return nil, false
		}
		out = append(out, n)
	}
	return out, true
}

func cveCandidates(product, vendor string) [][2]string {
	normalized := normalizeCPE(product)
	if normalized == "" {
		return nil
	}
	tokens := strings.Split(normalized, "_")
	if vendor != "" {
		v := normalizeCPE(vendor)
		return dedupePairs([][2]string{{v, normalized}, {v, strings.Join(tokens[1:], "_")}})
	}
	if len(tokens) == 1 {
		return [][2]string{{tokens[0], tokens[0]}}
	}
	core := strings.Join(tokens[1:], "_")
	return dedupePairs([][2]string{{tokens[0], core}, {normalized, normalized}, {tokens[0], normalized}})
}

func normalizeCPE(s string) string {
	var b strings.Builder
	lastUnderscore := false
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastUnderscore = false
		} else if !lastUnderscore {
			b.WriteByte('_')
			lastUnderscore = true
		}
	}
	return strings.Trim(b.String(), "_")
}

func dedupePairs(pairs [][2]string) [][2]string {
	seen := map[[2]string]bool{}
	var out [][2]string
	for _, p := range pairs {
		if p[0] == "" || p[1] == "" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	if len(out) > 3 {
		out = out[:3]
	}
	return out
}
