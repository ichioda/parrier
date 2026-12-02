package tools

import (
	"context"
	"os/exec"
	"strings"
	"testing"

	"parrier/internal/policy"
	"parrier/internal/sandbox"
)

const sqlmapHit = `Parameter: id (GET)
    Type: boolean-based blind
    Type: time-based blind
[INFO] the back-end DBMS is MySQL
back-end DBMS: MySQL >= 5.0`

func TestSQLMapTool(t *testing.T) {
	chk := policy.NewChecker(policy.Rules{BannedDomains: []string{"gov"}})
	fake := &fakeArgvRunner{result: sandbox.Result{Output: sqlmapHit}}
	tl, err := newSQLMapTool(fake, chk)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	out, err := tl.InvokableRun(ctx, `{"url":"https://t/item?id=1","extra_args":["--threads=9"]}`)
	if err == nil {
		t.Fatalf("threads>5 accepted: %q", out)
	}
	out, err = tl.InvokableRun(ctx, `{"url":"https://t/item?id=1"}`)
	if err != nil {
		t.Fatal(err)
	}
	joined := " " + strings.Join(fake.args, " ") + " "
	for _, want := range []string{" --batch ", " -u ", " --level=1 ", " --risk=1 "} {
		if !strings.Contains(joined, want) {
			t.Fatalf("argv missing %q: %v", want, fake.args)
		}
	}
	if fake.program != "sqlmap" {
		t.Fatalf("program=%q", fake.program)
	}
	if !strings.Contains(out, "INJECTABLE parameter(s): id (GET); back-end DBMS: MySQL >= 5.0; techniques: BT") {
		t.Fatalf("summary: %q", out)
	}

	fake.program = ""
	if _, err := tl.InvokableRun(ctx, `{"url":"https://agency.gov/x?id=1"}`); err == nil || fake.program != "" {
		t.Fatalf("banned target scanned: %v", err)
	}
	for _, bad := range []string{`["--os-shell"]`, `["--LEVEL=5"]`, `["--risk","3"]`} {
		if _, err := tl.InvokableRun(ctx, `{"url":"https://t/?id=1","extra_args":`+bad+`}`); err == nil {
			t.Fatalf("%s accepted", bad)
		}
	}
	if _, err := tl.InvokableRun(ctx, `{"url":"https://t/?id=1","extra_args":["--level=3","--risk=2"]}`); err != nil {
		t.Fatalf("in-bounds override refused: %v", err)
	}

	fail := &fakeArgvRunner{result: sandbox.Result{Output: "boom", ExitCode: 1}}
	failTool, _ := newSQLMapTool(fail, nil)
	if out, err := failTool.InvokableRun(ctx, `{"url":"https://t/?id=1"}`); err != nil || !strings.Contains(out, "no injectable") {
		t.Fatalf("nonzero exit: %q %v", out, err)
	}

	for _, r := range []*fakeArgvRunner{
		{err: exec.ErrNotFound},
		{result: sandbox.Result{Output: "sh: sqlmap: not found", ExitCode: 127}},
	} {
		missing, _ := newSQLMapTool(r, nil)
		if _, err := missing.InvokableRun(ctx, `{"url":"https://t/?id=1"}`); err == nil || !strings.Contains(err.Error(), "not installed") {
			t.Fatalf("unavailable: %v", err)
		}
	}
}
