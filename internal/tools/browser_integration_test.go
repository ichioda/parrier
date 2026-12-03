package tools

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"parrier/internal/sandbox/sandboxtest"
)

func TestBrowserRealHostArgvPathWithFakeSidecar(t *testing.T) {
	if os.Getenv("PARRIER_BROWSER_HELPER") == "1" {
		t.Skip("helper process")
	}
	t.Setenv("PARRIER_BROWSER_HELPER", "1")
	executor := sandboxtest.LocalRunner{Dir: t.TempDir()}
	tool, err := newBrowserTool(executor, nil, os.Args[0], nil, "")
	if err != nil {
		t.Fatal(err)
	}
	out, err := tool.InvokableRun(context.Background(), `{"args":["-test.run=TestBrowserFakeSidecarProcess"]}`)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "fake-sidecar-ok") {
		t.Fatalf("real argv path output=%q", out)
	}
}

func TestBrowserFakeSidecarProcess(t *testing.T) {
	if os.Getenv("PARRIER_BROWSER_HELPER") != "1" {
		t.Skip("helper process")
	}
	fmt.Print("fake-sidecar-ok")
}
