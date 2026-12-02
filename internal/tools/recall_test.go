package tools

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// foldName drops separators and case so "authentication-jwt" and
// "authentication_jwt" compare equal.
func foldName(s string) string {
	return strings.NewReplacer("-", "", "_", "").Replace(strings.ToLower(s))
}

// TestSkillSearchRecall fires realistic pentest queries at the real skill
// catalog and names every expected skill missing from the top matches. It is
// the audit oracle: a miss means that skill's triggers are too thin.
func TestSkillSearchRecall(t *testing.T) {
	catalog, err := LoadCatalog("../../skills")
	if err != nil || len(catalog.skills) == 0 {
		t.Skipf("real skills dir not loadable (%v)", err)
	}
	oracle := map[string]string{
		"jwt forge key confusion":        "authentication_jwt",
		"nginx ssrf internal metadata":   "ssrf",
		"s3 bucket public exposure":      "aws",
		"java deserialization gadget":    "insecure_deserialization",
		"kubernetes rbac privilege":      "kubernetes",
		"oauth redirect token theft":     "oauth",
		"php rce memory corruption":      "php2shell",
		"brotli compression rce node":    "brotli2shell",
		"react server components rce":    "nextjs",
		"idor object reference":          "idor",
		"sql injection union blind":      "sql_injection",
		"xss stored dom csp bypass":      "xss",
		"xxe external entity file read":  "xxe",
		"ssti template injection jinja":  "ssti",
		"command injection shell":        "rce",
		"race condition toctou":          "race_conditions",
		"graphql introspection batch":    "graphql",
		"saml signature wrapping":        "saml",
		"active directory kerberoast":    "active_directory",
		"prototype pollution node":       "prototype_pollution",
		"open redirect phishing":         "open_redirect",
		"csrf samesite bypass":           "csrf",
		"mass assignment field bind":     "mass_assignment",
		"path traversal lfi":             "path_traversal_lfi_rfi",
		"wordpress plugin cve":           "wordpress",
		"android apk decompile":          "android_app_testing",
		"frida hook android crackme":     "android_dynamic_frida",
		"nosql mongodb operator":         "nosql_injection",
		"request smuggling cl te":        "http_request_smuggling",
		"subdomain takeover dangling":    "subdomain_takeover",
		"business logic workflow bypass": "business_logic",
		"cve lookup version intel":       "vulnerability_intel",
		"opsec rate limit noise":         "opsec_noise_discipline",
		"file upload bypass extension":   "insecure_file_uploads",
		"firebase firestore rules":       "firebase",
		"grpc reflection auth":           "grpc",
	}
	allNames := catalog.Names()
	lookup := func(stem string) (string, bool) {
		for _, n := range allNames {
			if foldName(n) == foldName(stem) {
				return n, true
			}
		}
		return "", false
	}
	var gaps, unknownStems []string
	for q, stem := range oracle {
		name, ok := lookup(stem)
		if !ok {
			unknownStems = append(unknownStems, stem)
			continue
		}
		out := catalog.RankSkills(q, 5)
		found := false
		for _, line := range strings.Split(out, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "- ") && strings.Contains(line, name) {
				found = true
				break
			}
		}
		if !found {
			gaps = append(gaps, q+" -> want "+name+"\n"+out)
		}
	}
	if len(unknownStems) > 0 {
		t.Logf("oracle stems not in catalog (fix test): %v", unknownStems)
	}
	if len(gaps) > 0 {
		t.Errorf("RECALL MISSES (%d/%d) — these skills need triggers:\n%s",
			len(gaps), len(oracle), strings.Join(gaps, "\n---\n"))
	} else {
		t.Logf("recall clean: %d/%d queries hit top-5", len(oracle), len(oracle))
	}
}

// TestSkillSearchInlinesConfidentBody pins the mixed delivery: a query that
// clearly names one skill returns that skill's body inline (so the agent never
// has to follow up with load_skill), while a generic query returns names only
// and a miss returns the miss note.
func TestSkillSearchInlinesConfidentBody(t *testing.T) {
	catalog, err := LoadCatalog("../../skills")
	if err != nil || len(catalog.skills) == 0 {
		t.Skipf("real skills dir not loadable (%v)", err)
	}
	name := func(stem string) string {
		for _, n := range catalog.Names() {
			if foldName(n) == foldName(stem) {
				return n
			}
		}
		t.Fatalf("skill %q not in catalog", stem)
		return ""
	}

	for _, tc := range []struct{ query, stem string }{
		{"jwt key confusion", "authentication_jwt"},
		{"path traversal lfi", "path_traversal_lfi_rfi"},
		{"sql injection union blind", "sql_injection"},
	} {
		skill := name(tc.stem)
		body, err := catalog.Load(skill)
		if err != nil {
			t.Fatal(err)
		}
		body = strings.TrimSpace(body)
		marker := strings.TrimSpace(body[:200]) // real body text, not the description
		out := catalog.RankSkills(tc.query, 8)
		if !strings.HasPrefix(out, "--- Loaded skill: "+skill+" ---") {
			t.Errorf("%q did not inline the body first:\n%s", tc.query, clip(out))
		}
		if !strings.Contains(out, marker) {
			t.Errorf("%q inline block missing the skill body:\n%s", tc.query, clip(out))
		}
		if !strings.Contains(out, "- "+skill+" — ") {
			t.Errorf("%q dropped the ranked name list:\n%s", tc.query, clip(out))
		}
		if strings.Count(out, "--- Loaded skill: ") != 1 {
			t.Errorf("%q inlined more than the top body:\n%s", tc.query, clip(out))
		}
	}

	// Generic filler words match dozens of skills; they must not dump a body.
	for _, q := range []string{"security testing", "test"} {
		out := catalog.RankSkills(q, 8)
		if strings.Contains(out, "Loaded skill:") {
			t.Errorf("weak query %q inlined a body:\n%s", q, clip(out))
		}
		if !strings.Contains(out, "Best skill matches") {
			t.Errorf("weak query %q lost the name list:\n%s", q, clip(out))
		}
	}

	if miss := catalog.RankSkills("zzz nonexistent xyz", 8); !strings.Contains(miss, "nothing matched") {
		t.Errorf("expected miss note, got:\n%s", clip(miss))
	}
}

// TestSkillSearchBodyIsCapped keeps a huge skill from swallowing the turn.
func TestSkillSearchBodyIsCapped(t *testing.T) {
	root := t.TempDir()
	huge := strings.Repeat("padding line for the cap test\n", skillInlineMaxBytes/10)
	writeSkillTrig(t, root, "web", "huge_skill", "huge gadget corpus", "huge, gadget")
	path := filepath.Join(root, "web", "huge_skill.md")
	if err := os.WriteFile(path, []byte("---\nname: huge_skill\ndescription: huge gadget corpus\ntriggers: \"huge, gadget\"\n---\n\n"+huge), 0o644); err != nil {
		t.Fatal(err)
	}
	catalog, err := LoadCatalog(root)
	if err != nil {
		t.Fatal(err)
	}
	out := catalog.RankSkills("huge gadget", 4)
	if !strings.Contains(out, "Loaded skill: huge_skill") {
		t.Fatalf("confident match did not inline:\n%s", clip(out))
	}
	if !strings.Contains(out, "[truncated:") {
		t.Errorf("capped body did not note the truncation:\n%s", clip(out))
	}
	if len(out) > skillInlineMaxBytes+2048 {
		t.Errorf("inline output not capped: %d bytes", len(out))
	}
}

// clip keeps failure output readable.
func clip(s string) string {
	if len(s) > 1500 {
		return s[:1500] + "\n[...clipped]"
	}
	return s
}
