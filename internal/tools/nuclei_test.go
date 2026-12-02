package tools

import (
	"context"
	"os/exec"
	"strings"
	"testing"

	"parrier/internal/policy"
	"parrier/internal/sandbox"
)

func TestNuclei(t *testing.T) {
	jl := `{"template-id":"info-x","info":{"severity":"info"},"matched-at":"https://t/a"}` + "\n" +
		`{"template-id":"cve-high","info":{"severity":"high"},"matched-at":"https://t/b"}` + "\n"
	chk := policy.NewChecker(policy.Rules{BannedDomains: []string{"gov"}})
	run := func(f *fakeArgvRunner, c *policy.Checker, in string) (string, error) {
		tl, err := newNucleiTool(f, c)
		if err != nil {
			t.Fatal(err)
		}
		return tl.InvokableRun(context.Background(), in)
	}

	f := &fakeArgvRunner{result: sandbox.Result{Output: jl}}
	out, err := run(f, chk, `{"url":"https://t/","severity":"high,info","tags":["cve"]}`)
	if err != nil {
		t.Fatal(err)
	}
	argv := " " + strings.Join(f.args, " ") + " "
	for _, w := range []string{" -jsonl ", " -u https://t/ ", " -rate-limit=50 ", " -c=25 ", " -severity high,info ", " -tags cve "} {
		if f.program != "nuclei" || !strings.Contains(argv, w) {
			t.Fatalf("argv missing %q: %s %s", w, f.program, argv)
		}
	}
	hi, inf := strings.Index(out, "cve-high"), strings.Index(out, "info-x")
	if !strings.Contains(out, "2 hits: 1 high, 1 info") || hi < 0 || inf < 0 || hi > inf {
		t.Fatalf("summary: %q", out)
	}

	f = &fakeArgvRunner{}
	if _, err := run(f, chk, `{"url":"https://agency.gov/"}`); err == nil || f.program != "" {
		t.Fatalf("banned not refused: %v", err)
	}
	for _, in := range []string{`{"url":"https://t/","tags":["foo;rm"]}`, `{"url":"https://t/","severity":"bogus"}`} {
		if _, err := run(f, chk, in); err == nil || f.program != "" {
			t.Fatalf("invalid input accepted: %s", in)
		}
	}

	f = &fakeArgvRunner{result: sandbox.Result{Output: jl, ExitCode: 1}}
	if out, err := run(f, nil, `{"url":"https://t/"}`); err != nil || !strings.Contains(out, "2 hits") {
		t.Fatalf("nonzero exit: %q %v", out, err)
	}

	f = &fakeArgvRunner{err: exec.ErrNotFound}
	if _, err := run(f, nil, `{"url":"https://t/"}`); err == nil || !strings.Contains(err.Error(), "not installed") {
		t.Fatalf("missing: %v", err)
	}
	f = &fakeArgvRunner{result: sandbox.Result{ExitCode: 127}}
	if _, err := run(f, nil, `{"url":"https://t/"}`); err == nil || !strings.Contains(err.Error(), "not installed") {
		t.Fatalf("127: %v", err)
	}
}
