package agent

import (
	"context"
	"strings"
	"testing"
)

func TestReportFormatGuidanceInToolSchemas(t *testing.T) {
	tools, err := LifecycleTools(&lifecycle{})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		"finish_scan":    {"###", "fenced code blocks with a language tag", "None identified.", "GitHub Markdown", "findings table"},
		"record_finding": {"fenced code blocks with a language tag", "Evidence", "Remediation", "Impact", "poc_script_code"},
	}
	for _, tl := range tools {
		info, err := tl.Info(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		js, err := info.ParamsOneOf.ToJSONSchema()
		if err != nil {
			t.Fatal(err)
		}
		b, _ := js.MarshalJSON()
		text := info.Desc + string(b)
		for _, w := range want[info.Name] {
			if !strings.Contains(strings.ToLower(text), strings.ToLower(w)) {
				t.Errorf("%s schema missing %q", info.Name, w)
			}
		}
	}
}
