package agent

import (
	"context"
	"testing"

	"github.com/cloudwego/eino/components/tool/utils"
)

// Models send "" (or whitespace) for no-parameter tools such as review_scan;
// the wrapper must turn that into "{}" instead of failing the decode.
func TestArgNormalizingToolAcceptsEmptyArgs(t *testing.T) {
	raw, err := utils.InferTool("review_scan", "d", func(ctx context.Context, _ *struct{}) (string, error) {
		return "ok", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.InvokableRun(context.Background(), ""); err == nil {
		t.Fatal("precondition: eino should reject empty args")
	}
	wrapped := argNormalizingTool{raw}
	for _, args := range []string{"", "  \n\t"} {
		out, err := wrapped.InvokableRun(context.Background(), args)
		if err != nil || out != "ok" {
			t.Fatalf("args %q: out=%q err=%v", args, out, err)
		}
	}
}
