package tools

import (
	"context"
	"os/exec"
	"strings"
	"testing"

	"github.com/cloudwego/eino/components/tool"

	"parrier/internal/policy"
	"parrier/internal/sandbox"
)

// sampleJWT is a structurally valid HS256 token (header {"alg":"HS256"},
// payload {"sub":"1234"}); the signature segment is illustrative.
const sampleJWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.abc"

func newJWT(t *testing.T, runner ArgvRunner) tool.InvokableTool {
	t.Helper()
	tl, err := newJWTTool(runner, policy.NewChecker(policy.Rules{BannedDomains: []string{"gov"}}))
	if err != nil {
		t.Fatal(err)
	}
	return tl
}

func TestJWTToolDecodeArgv(t *testing.T) {
	fake := &fakeArgvRunner{result: sandbox.Result{Output: "Token header: alg=HS256"}}
	tl := newJWT(t, fake)
	out, err := tl.InvokableRun(context.Background(), `{"token":"`+sampleJWT+`"}`)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if fake.program != "jwt_tool" || len(fake.args) != 1 || fake.args[0] != sampleJWT {
		t.Fatalf("decode argv=%q %q", fake.program, fake.args)
	}
	if !strings.Contains(out, "jwt_tool decode") || !strings.Contains(out, "alg=HS256") {
		t.Fatalf("decode output: %q", out)
	}
}

func TestJWTToolRejectsMalformed(t *testing.T) {
	fake := &fakeArgvRunner{}
	tl := newJWT(t, fake)
	if _, err := tl.InvokableRun(context.Background(), `{"token":"not-a-jwt"}`); err == nil {
		t.Fatal("malformed token accepted")
	}
	if fake.program != "" {
		t.Fatal("runner invoked on a malformed token")
	}
}

func TestJWTToolExploit(t *testing.T) {
	fake := &fakeArgvRunner{result: sandbox.Result{Output: "forged"}}
	tl := newJWT(t, fake)
	if _, err := tl.InvokableRun(context.Background(), `{"token":"`+sampleJWT+`","mode":"exploit","exploit":"an"}`); err != nil {
		t.Fatalf("exploit: %v", err)
	}
	if !containsArg(fake.args, "-X") || !containsArg(fake.args, "an") {
		t.Fatalf("exploit argv=%q", fake.args)
	}
	bad := &fakeArgvRunner{}
	tlBad := newJWT(t, bad)
	if _, err := tlBad.InvokableRun(context.Background(), `{"token":"`+sampleJWT+`","mode":"exploit","exploit":"z"}`); err == nil {
		t.Fatal("bad exploit char accepted")
	}
	if bad.program != "" {
		t.Fatal("runner invoked on a bad exploit char")
	}
}

func TestJWTToolCrackDictBounds(t *testing.T) {
	fake := &fakeArgvRunner{result: sandbox.Result{Output: "cracked"}}
	tl := newJWT(t, fake)
	if _, err := tl.InvokableRun(context.Background(), `{"token":"`+sampleJWT+`","mode":"crack"}`); err != nil {
		t.Fatalf("crack: %v", err)
	}
	if !containsArg(fake.args, "-C") || !containsArg(fake.args, "-d") || !containsArg(fake.args, jwtDefaultDict) {
		t.Fatalf("crack argv=%q", fake.args)
	}
	for _, bad := range []string{"https://evil/x", "/etc/passwd"} {
		r := &fakeArgvRunner{}
		tr := newJWT(t, r)
		if _, err := tr.InvokableRun(context.Background(), `{"token":"`+sampleJWT+`","mode":"crack","dict":"`+bad+`"}`); err == nil {
			t.Fatalf("out-of-root dict accepted: %s", bad)
		}
		if r.program != "" {
			t.Fatalf("runner invoked on a bad dict: %s", bad)
		}
	}
}

func TestJWTToolNonzeroExitIsText(t *testing.T) {
	fake := &fakeArgvRunner{result: sandbox.Result{Output: "no secret found", ExitCode: 1}}
	tl := newJWT(t, fake)
	out, err := tl.InvokableRun(context.Background(), `{"token":"`+sampleJWT+`","mode":"crack"}`)
	if err != nil {
		t.Fatalf("nonzero exit should be text: %v", err)
	}
	if !strings.Contains(out, "exit 1") || !strings.Contains(out, "no secret found") {
		t.Fatalf("nonzero output: %q", out)
	}
}

func TestJWTToolNotInstalled(t *testing.T) {
	missing := &fakeArgvRunner{err: exec.ErrNotFound}
	tl := newJWT(t, missing)
	if _, err := tl.InvokableRun(context.Background(), `{"token":"`+sampleJWT+`"}`); err == nil || !strings.Contains(err.Error(), "not installed") {
		t.Fatalf("errnotfound: %v", err)
	}
	exit127 := &fakeArgvRunner{result: sandbox.Result{Output: "jwt_tool: executable file not found", ExitCode: 127}}
	tl2 := newJWT(t, exit127)
	if _, err := tl2.InvokableRun(context.Background(), `{"token":"`+sampleJWT+`"}`); err == nil || !strings.Contains(err.Error(), "not installed") {
		t.Fatalf("exit127: %v", err)
	}
}

func containsArg(args []string, want string) bool {
	for _, a := range args {
		if a == want {
			return true
		}
	}
	return false
}
