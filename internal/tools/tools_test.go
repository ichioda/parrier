package tools

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cloudwego/eino/components/tool"

	"parrier/internal/policy"
	"parrier/internal/sandbox"
	"parrier/internal/sandbox/sandboxtest"
)

func writeSkill(t *testing.T, root, dir, name, desc, body string) {
	t.Helper()
	path := filepath.Join(root, dir, name+".md")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	content := "---\nname: " + name + "\ndescription: " + desc + "\n---\n\n" + body
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCatalogListsButDoesNotInlineBodies(t *testing.T) {
	root := t.TempDir()
	writeSkill(t, root, "analysis", "evidence", "Keep concrete evidence", "SECRET BODY CONTENT")
	writeSkill(t, root, "web", "sqli", "SQL injection testing", "ANOTHER SECRET BODY")

	catalog, err := LoadCatalog(root)
	if err != nil {
		t.Fatal(err)
	}
	prompt := catalog.Prompt()
	for _, want := range []string{"evidence — Keep concrete evidence", "sqli — SQL injection testing"} {
		if !strings.Contains(prompt, want) {
			t.Errorf("prompt missing %q:\n%s", want, prompt)
		}
	}
	for _, secret := range []string{"SECRET BODY CONTENT", "ANOTHER SECRET BODY"} {
		if strings.Contains(prompt, secret) {
			t.Errorf("skill body was inlined: %q", secret)
		}
	}
	body, err := catalog.Load("evidence")
	if err != nil || !strings.Contains(body, "SECRET BODY CONTENT") || strings.Contains(body, "description:") {
		t.Fatalf("body=%q err=%v", body, err)
	}
	if _, err := catalog.Load("../etc/passwd"); err == nil {
		t.Fatal("unknown skill accepted")
	}
}

func TestWorkspaceJailAbsoluteAliasAndTraversal(t *testing.T) {
	ws, err := NewWorkspace(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"../escape", "..", "../../x", "/etc/passwd", `C:\Windows\win.ini`, ""} {
		if _, err := ws.resolve(bad); err == nil {
			t.Errorf("resolve(%q) should fail", bad)
		}
	}
	full, err := ws.resolve("sub/dir/file.txt")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(full, ws.Root) {
		t.Fatalf("resolved outside root: %s", full)
	}
	alias, err := ws.resolve("/workspace/sub/dir/file.txt")
	if err != nil || alias != full {
		t.Fatalf("alias resolve=%q err=%v want %q", alias, err, full)
	}
	inside := filepath.Join(ws.Root, "absolute.txt")
	if got, err := ws.resolve(inside); err != nil || got != inside {
		t.Fatalf("absolute inside resolve=%q err=%v", got, err)
	}
}

func TestWorkspaceRejectsSymlinkEscape(t *testing.T) {
	ws, _ := NewWorkspace(t.TempDir())
	outside := t.TempDir()
	link := filepath.Join(ws.Root, "link")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := ws.resolve("link/pwn.txt"); err == nil {
		t.Fatal("symlink escape accepted")
	}
}

func newToolSet(t *testing.T) (*Workspace, sandbox.Runner, map[string]tool.InvokableTool) {
	t.Helper()
	ws, err := NewWorkspace(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	executor := sandboxtest.LocalRunner{Dir: ws.Root}
	checker := policy.NewChecker(policy.Rules{BannedDomains: []string{"gov"}})
	built, err := Build(Config{
		Workspace: ws, Executor: executor, Checker: checker, AgentName: "lead",
		Shared: &SharedState{},
	})
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]tool.InvokableTool{}
	for _, tl := range built {
		info, err := tl.Info(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		byName[info.Name] = tl
	}
	return ws, executor, byName
}

func TestToolSetInvocation(t *testing.T) {
	ws, _, byName := newToolSet(t)
	for _, name := range []string{"exec_command", "read_file", "write_file", "apply_patch", "load_skill", "search_skills", "notes", "todo", "cve_search", "captcha_solve", "captcha_balance", "http_request", "browser", "web_search"} {
		if byName[name] == nil {
			t.Fatalf("missing tool %s (have %v)", name, keys(byName))
		}
	}
	out, err := byName["write_file"].InvokableRun(context.Background(), `{"path":"notes/a.txt","content":"hello"}`)
	if err != nil || !strings.Contains(out, "wrote") {
		t.Fatalf("write: %q %v", out, err)
	}
	out, err = byName["read_file"].InvokableRun(context.Background(), `{"path":"notes/a.txt"}`)
	if err != nil || out != "hello" {
		t.Fatalf("read: %q %v", out, err)
	}
	out, err = byName["read_file"].InvokableRun(context.Background(), `{"path":"/workspace/notes/a.txt"}`)
	if err != nil || out != "hello" {
		t.Fatalf("read alias: %q %v", out, err)
	}
	if _, err := byName["read_file"].InvokableRun(context.Background(), `{"path":"../../secret"}`); err == nil {
		t.Fatal("read escaped workspace")
	}
	out, err = byName["exec_command"].InvokableRun(context.Background(), `{"command":"echo parrier-smoke"}`)
	if err != nil || !strings.Contains(out, "parrier-smoke") {
		t.Fatalf("exec: %q %v", out, err)
	}
	out, err = byName["notes"].InvokableRun(context.Background(), `{"note":"found /admin"}`)
	if err != nil || out != "recorded" {
		t.Fatalf("notes: %q %v", out, err)
	}
	data, err := os.ReadFile(filepath.Join(ws.Root, "notes.md"))
	if err != nil || !strings.Contains(string(data), "[lead] found /admin") {
		t.Fatalf("notes.md=%q err=%v", data, err)
	}
}

func TestExecTargetBanAndNoTrivialFalsePositive(t *testing.T) {
	_, _, byName := newToolSet(t)
	if _, err := byName["exec_command"].InvokableRun(context.Background(), `{"command":"curl https://sub.agency.gov/x"}`); err == nil || !strings.Contains(err.Error(), "restricted") {
		t.Fatalf("banned URL not refused: %v", err)
	}
	if _, err := byName["exec_command"].InvokableRun(context.Background(), `{"command":"nmap agency.gov"}`); err == nil {
		t.Fatal("banned bare host not refused for nmap")
	}
	out, err := byName["exec_command"].InvokableRun(context.Background(), `{"command":"echo agency.gov"}`)
	if err != nil || !strings.Contains(out, "agency.gov") {
		t.Fatalf("echo produced a false positive: %q %v", out, err)
	}
}

func TestApplyPatchAddUpdateDelete(t *testing.T) {
	ws, _, byName := newToolSet(t)
	add := "*** Begin Patch\n*** Add File: pocs/a.txt\n+hello\n*** End Patch"
	out, err := byName["apply_patch"].InvokableRun(context.Background(), mustJSON(t, map[string]string{"patch": add}))
	if err != nil || !strings.Contains(out, "1 added") {
		t.Fatalf("add: %q %v", out, err)
	}
	update := "*** Begin Patch\n*** Update File: pocs/a.txt\n@@\n-hello\n+world\n*** End Patch"
	if out, err := byName["apply_patch"].InvokableRun(context.Background(), mustJSON(t, map[string]string{"patch": update})); err != nil {
		t.Fatalf("update: %q %v", out, err)
	}
	if data, _ := os.ReadFile(filepath.Join(ws.Root, "pocs", "a.txt")); string(data) != "world\n" {
		t.Fatalf("updated file=%q", data)
	}
	deletePatch := "*** Begin Patch\n*** Delete File: pocs/a.txt\n*** End Patch"
	if out, err := byName["apply_patch"].InvokableRun(context.Background(), mustJSON(t, map[string]string{"patch": deletePatch})); err != nil {
		t.Fatalf("delete: %q %v", out, err)
	}
	if _, err := os.Stat(filepath.Join(ws.Root, "pocs", "a.txt")); !os.IsNotExist(err) {
		t.Fatal("file not deleted")
	}
}

func TestApplyPatchRejectsAmbiguousAndEscape(t *testing.T) {
	_, _, byName := newToolSet(t)
	if _, err := byName["write_file"].InvokableRun(context.Background(), `{"path":"dup.txt","content":"same\nsame\n"}`); err != nil {
		t.Fatal(err)
	}
	ambiguous := "*** Begin Patch\n*** Update File: dup.txt\n@@\n-same\n+new\n*** End Patch"
	if _, err := byName["apply_patch"].InvokableRun(context.Background(), mustJSON(t, map[string]string{"patch": ambiguous})); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("ambiguous patch: %v", err)
	}
	escape := "*** Begin Patch\n*** Add File: ../escape.txt\n+x\n*** End Patch"
	if _, err := byName["apply_patch"].InvokableRun(context.Background(), mustJSON(t, map[string]string{"patch": escape})); err == nil {
		t.Fatal("patch escaped workspace")
	}
}

func TestTodoAddListUpdate(t *testing.T) {
	_, _, byName := newToolSet(t)
	out, err := byName["todo"].InvokableRun(context.Background(), `{"action":"add","content":"probe login","priority":"high"}`)
	if err != nil || !strings.Contains(out, "todo-1") {
		t.Fatalf("add: %q %v", out, err)
	}
	out, err = byName["todo"].InvokableRun(context.Background(), `{"action":"list"}`)
	if err != nil || !strings.Contains(out, "probe login") {
		t.Fatalf("list: %q %v", out, err)
	}
	if _, err := byName["todo"].InvokableRun(context.Background(), `{"action":"update","id":"todo-1","status":"done"}`); err != nil {
		t.Fatal(err)
	}
	out, _ = byName["todo"].InvokableRun(context.Background(), `{"action":"list"}`)
	if !strings.Contains(out, `"status": "done"`) {
		t.Fatalf("update not persisted: %s", out)
	}
}

type fakeArgvRunner struct {
	program string
	args    []string
	result  sandbox.Result
	err     error
}

func (f *fakeArgvRunner) Backend() string { return "fake" }
func (f *fakeArgvRunner) ExecArgv(_ context.Context, program string, args []string, _ time.Duration) (sandbox.Result, error) {
	f.program, f.args = program, append([]string(nil), args...)
	return f.result, f.err
}

func TestBrowserSidecarAndUnavailable(t *testing.T) {
	fake := &fakeArgvRunner{result: sandbox.Result{Output: "snapshot ok"}}
	tl, err := newBrowserTool(fake, policy.NewChecker(policy.Rules{BannedDomains: []string{"gov"}}), "agent-browser", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	out, err := tl.InvokableRun(context.Background(), `{"args":["open","https://example.com/"]}`)
	if err != nil || !strings.Contains(out, "snapshot ok") {
		t.Fatalf("browser: %q %v", out, err)
	}
	if fake.program != "agent-browser" || len(fake.args) != 2 || fake.args[0] != "open" {
		t.Fatalf("argv=%q %q", fake.program, fake.args)
	}
	if _, err := tl.InvokableRun(context.Background(), `{"args":["open","https://agency.gov/"]}`); err == nil {
		t.Fatal("banned browser URL accepted")
	}
	missing := &fakeArgvRunner{err: exec.ErrNotFound}
	missingTool, _ := newBrowserTool(missing, nil, "agent-browser", nil, "")
	if _, err := missingTool.InvokableRun(context.Background(), `{"args":["snapshot"]}`); err == nil || !strings.Contains(err.Error(), "not installed") {
		t.Fatalf("unavailable: %v", err)
	}
}

func TestBrowserToolAutoSessionIsolation(t *testing.T) {
	ws, err := NewWorkspace(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeArgvRunner{result: sandbox.Result{Output: "ok"}}
	checker := policy.NewChecker(policy.Rules{BannedDomains: []string{"gov"}})
	built, err := Build(Config{
		Workspace:  ws,
		Executor:   sandboxtest.LocalRunner{Dir: ws.Root},
		ArgvRunner: fake,
		Checker:    checker,
		AgentName:  "worker/1",
		Shared:     &SharedState{},
	})
	if err != nil {
		t.Fatal(err)
	}
	var browserTool tool.InvokableTool
	for _, tl := range built {
		info, err := tl.Info(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if info.Name == "browser" {
			browserTool = tl
			break
		}
	}
	if browserTool == nil {
		t.Fatal("browser tool missing from Build output")
	}
	if _, err := browserTool.InvokableRun(context.Background(), `{"args":["open","https://example.com/"]}`); err != nil {
		t.Fatal(err)
	}
	want := []string{"--session", "worker-1", "open", "https://example.com/"}
	if strings.Join(fake.args, "|") != strings.Join(want, "|") {
		t.Fatalf("argv = %v, want %v", fake.args, want)
	}
	if _, err := browserTool.InvokableRun(context.Background(), `{"args":["open","https://agency.gov/"]}`); err == nil {
		t.Fatal("banned browser URL accepted with auto session")
	}
	if _, err := browserTool.InvokableRun(context.Background(), `{"args":["close","--all"]}`); err != nil {
		t.Fatal(err)
	}
	if len(fake.args) != 2 || fake.args[0] != "close" || fake.args[1] != "--all" {
		t.Fatalf("close --all argv = %v, want [close --all]", fake.args)
	}
}

func keys(m map[string]tool.InvokableTool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestCatalogForcedInlinesBodiesAndSkipsUnknown(t *testing.T) {
	root := t.TempDir()
	writeSkill(t, root, "tooling", "opsec_noise_discipline", "opsec", "OPSEC BODY")
	writeSkill(t, root, "analysis", "vulnerability_intel", "cve", "CVE BODY")
	writeSkill(t, root, "web", "sqli", "sqli", "SQLI BODY")
	catalog, err := LoadCatalog(root)
	if err != nil {
		t.Fatal(err)
	}
	// default pinned set: opsec + cve bodies inlined, sqli not.
	standing := catalog.Essential()
	for _, want := range []string{"OPSEC BODY", "CVE BODY", "Standing rules"} {
		if !strings.Contains(standing, want) {
			t.Errorf("standing rules missing %q:\n%s", want, standing)
		}
	}
	if strings.Contains(standing, "SQLI BODY") {
		t.Error("a skill body outside the standing set was inlined")
	}
	// env override selects only sqli; a typo name is skipped, no crash.
	t.Setenv("PARRIER_FORCE_SKILLS", "sqli, nonexistent_skill")
	standing = catalog.Essential()
	if !strings.Contains(standing, "SQLI BODY") || strings.Contains(standing, "OPSEC BODY") {
		t.Errorf("env override not honoured:\n%s", standing)
	}
}

func TestCatalogForceLoadInlinesRunShapeSkill(t *testing.T) {
	root := t.TempDir()
	writeSkill(t, root, "tooling", "opsec_noise_discipline", "opsec", "OPSEC BODY")
	writeSkill(t, root, "technologies", "android_dynamic_frida", "android frida", "ANDROID BODY")
	catalog, err := LoadCatalog(root)
	if err != nil {
		t.Fatal(err)
	}
	catalog.ForceLoad("android_dynamic_frida", " nonexistent_skill ")
	standing := catalog.Essential()
	if !strings.Contains(standing, "ANDROID BODY") || !strings.Contains(standing, "OPSEC BODY") {
		t.Fatalf("forced skill not inlined alongside the standing set:\n%s", standing)
	}
	// A forced skill survives the env override: it is a run-shape guarantee.
	t.Setenv("PARRIER_FORCE_SKILLS", "opsec_noise_discipline")
	if !strings.Contains(catalog.Essential(), "ANDROID BODY") {
		t.Fatal("forced skill dropped by PARRIER_FORCE_SKILLS")
	}
	if strings.Count(standing, "OPSEC BODY") != 1 {
		t.Fatalf("duplicate standing skill body:\n%s", standing)
	}
}

func TestCatalogSearchRanksByKeyword(t *testing.T) {
	root := t.TempDir()
	writeSkillTrig(t, root, "vulnerabilities", "authentication_jwt",
		"JWT and OIDC token forgery and algorithm confusion", "jwt, jwks, jku")
	writeSkill(t, root, "web", "sqli", "SQL injection testing", "ANOTHER BODY")
	writeSkill(t, root, "recon", "asset_discovery", "passive asset discovery via certificate transparency", "BODY")
	catalog, err := LoadCatalog(root)
	if err != nil {
		t.Fatal(err)
	}
	out := catalog.RankSkills("jku key confusion", 8)
	if !strings.Contains(out, "authentication_jwt") {
		t.Errorf("jwt skill not surfaced:\n%s", out)
	}
	// name+trigger hit must outrank an unrelated skill: jwt listed before sqli.
	if i, j := strings.Index(out, "authentication_jwt"), strings.Index(out, "sqli"); j != -1 && i > j {
		t.Errorf("ranking wrong, sqli before jwt:\n%s", out)
	}
	if miss := catalog.RankSkills("zzz nonexistent xyz", 8); !strings.Contains(miss, "nothing matched") {
		t.Errorf("expected miss note, got:\n%s", miss)
	}
}

func writeSkillTrig(t *testing.T, root, dir, name, desc, triggers string) {
	t.Helper()
	path := filepath.Join(root, dir, name+".md")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	content := "---\nname: " + name + "\ndescription: " + desc + "\ntriggers: \"" + triggers + "\"\n---\n\nBODY"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}
