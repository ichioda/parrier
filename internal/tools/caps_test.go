package tools

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func TestReadFilePagesAtPreviewCaps(t *testing.T) {
	ws, err := NewWorkspace(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for i := 1; i <= 3000; i++ {
		lines = append(lines, fmt.Sprintf("line %04d %s", i, strings.Repeat("x", 40)))
	}
	if err := os.WriteFile(filepath.Join(ws.Root, "big.log"), []byte(strings.Join(lines, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := runRead(ws, &ReadInput{Path: "big.log"})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) > readMaxBytes+256 {
		t.Fatalf("default page is %d bytes, want <= ~%d", len(out), readMaxBytes)
	}
	// 50-byte lines: the 24KB cap bites before the 800-line default.
	i := strings.Index(out, "continue with offset=")
	if i < 0 {
		t.Fatalf("no continuation hint:\n%s", out[len(out)-200:])
	}
	var next int
	fmt.Sscanf(out[i+len("continue with offset="):], "%d", &next)
	if next < 2 || !strings.Contains(out, lines[next-2]) || strings.Contains(out, lines[next-1]) {
		t.Fatalf("next offset %d does not follow the last shown line", next)
	}
	page2, err := runRead(ws, &ReadInput{Path: "big.log", Offset: next})
	if err != nil || !strings.HasPrefix(page2, lines[next-1]) {
		t.Fatalf("page 2 should start at line %d: err=%v %q", next, err, page2[:60])
	}

	// One huge line still advances and is clipped.
	if err := os.WriteFile(filepath.Join(ws.Root, "one.txt"), []byte(strings.Repeat("a", 100000)+"\nnext"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err = runRead(ws, &ReadInput{Path: "one.txt"})
	if err != nil || len(out) > readMaxBytes+256 || !strings.Contains(out, "continue with offset=2") {
		t.Fatalf("oversized line: err=%v len=%d tail=%q", err, len(out), out[len(out)-120:])
	}
}

func TestLoadSkillPagesAndSuggests(t *testing.T) {
	root := t.TempDir()
	huge := strings.Repeat("padding line for the load cap test\n", 2*skillLoadMaxBytes/35)
	writeSkill(t, root, "web", "sql-injection", "SQLi", huge+"TAIL MARKER")
	writeSkill(t, root, "web", "nosql-injection", "NoSQLi", "x")
	writeSkill(t, root, "web", "xss", "XSS", "x")
	c, err := LoadCatalog(root)
	if err != nil {
		t.Fatal(err)
	}
	var all strings.Builder
	offset := 0
	for pages := 0; ; pages++ {
		if pages > 5 {
			t.Fatal("paging did not terminate")
		}
		out, err := c.LoadPage("sql-injection", offset)
		if err != nil {
			t.Fatal(err)
		}
		i := strings.Index(out, "\n[truncated: bytes ")
		if i < 0 {
			all.WriteString(out)
			break
		}
		if i > skillLoadMaxBytes {
			t.Fatalf("page body %d bytes > cap", i)
		}
		all.WriteString(out[:i])
		fmt.Sscanf(out[strings.LastIndex(out, "offset=")+len("offset="):], "%d", &offset)
	}
	full, _ := c.Load("sql-injection")
	if all.String() != full {
		t.Fatal("concatenated pages differ from the full body")
	}

	_, err = c.Load("sqli-injection")
	if err == nil || !strings.Contains(err.Error(), "closest: nosql-injection, sql-injection") ||
		strings.Contains(err.Error(), "xss") || !strings.Contains(err.Error(), "search_skills") {
		t.Fatalf("unknown-skill error = %v", err)
	}
}

func TestWriteHeadersBoundsButKeepsSecurityHeaders(t *testing.T) {
	h := http.Header{}
	cookie := "session=" + strings.Repeat("c", 3000)
	h.Set("Set-Cookie", cookie)
	h.Set("Content-Security-Policy", strings.Repeat("p", 3000))
	h.Set("Link", strings.Repeat("l", 3000))
	h.Set("Date", "Tue, 10 Nov 2026 00:00:00 GMT")
	for i := 0; i < 20; i++ {
		h.Set(fmt.Sprintf("X-Junk-%02d", i), strings.Repeat("j", 400))
	}
	h.Set("Zz-Www-Authenticate-Extra", "Bearer realm=x")
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	writeHeaders(&b, keys, h)
	out := b.String()
	if !strings.Contains(out, "Set-Cookie: "+cookie+"\n") || !strings.Contains(out, strings.Repeat("p", 3000)) {
		t.Fatal("cookie or CSP was clipped")
	}
	if !strings.Contains(out, "Zz-Www-Authenticate-Extra: Bearer realm=x") {
		t.Fatal("auth header omitted past the budget")
	}
	if strings.Contains(out, strings.Repeat("l", httpHeaderValueMax+1)) || !strings.Contains(out, "…[+2488 bytes]") {
		t.Fatal("long Link value not clipped")
	}
	if !strings.Contains(out, "[header block capped at") || !strings.Contains(out, "X-Junk-19") {
		t.Fatalf("missing omitted-header note:\n%s", out[len(out)-300:])
	}
}
