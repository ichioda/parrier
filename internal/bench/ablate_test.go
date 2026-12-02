package bench

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"parrier/internal/config"
)

func TestParseVariants(t *testing.T) {
	vs, err := ParseVariants("baseline,full,-state,+sessions,-loop,-review,+toolmask,+lessons")
	if err != nil || len(vs) != 8 {
		t.Fatalf("vs=%v err=%v", vs, err)
	}
	var s config.Settings
	vs[0].Apply(&s)
	if s.StateBlock || s.LoopDetect || s.RequireReview || s.Sessions {
		t.Fatalf("baseline not all-off: %+v", s)
	}
	vs[2].Apply(&s) // -state
	if s.StateBlock || !s.LoopDetect || !s.RequireReview {
		t.Fatalf("-state: %+v", s)
	}
	vs[3].Apply(&s) // +sessions
	if !s.Sessions || !s.StateBlock {
		t.Fatalf("+sessions: %+v", s)
	}
	if _, err := ParseVariants("nope"); err == nil {
		t.Fatal("unknown variant accepted")
	}
	if variantKey("") != "" || variantKey("full") != "" || variantKey("-state") != "/-state" {
		t.Fatal("baseline key compatibility broken")
	}
}

func TestInspectDepthAndMilestones(t *testing.T) {
	dir := t.TempDir()
	ev := `{"event":{"type":"coverage_recorded","surface":"a","risk_area":"x","outcome":"needs_follow_up","evidence":"parked"}}
{"event":{"type":"coverage_recorded","surface":"b","risk_area":"x","outcome":"needs_follow_up","evidence":"parked"}}
{"event":{"type":"coverage_recorded","surface":"a","risk_area":"x","outcome":"reported","evidence":"proved it"}}
{"event":{"type":"coverage_recorded","surface":"b","risk_area":"x","outcome":"ruled_out","evidence":"parked"}}
{"event":{"type":"coverage_recorded","surface":"a","risk_area":"x","outcome":"no_issue_found","evidence":"again"}}
{"event":{"type":"tool_call","tool":"review_scan"}}
{"event":{"type":"run_finished","status":"max_turns"}}
`
	files := map[string]string{
		"events.ndjson":        ev,
		"coverage.json":        `{"entries":[{"outcome":"needs_follow_up"},{"outcome":"reported"}]}`,
		"vulnerabilities.json": `[{"title":"Deep chain","reviewed":true},{"title":"x","reviewed":false},{"title":"legacy"}]`,
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var d Depth
	d.inspectDepth(dir, []Milestone{{Name: "deep", Match: "Deep chain"}, {Name: "none", Match: "zzz-absent"}})
	want := Depth{
		MilestonesHit: 1, MilestonesTotal: 2, MilestoneScore: 0.5, MilestoneNames: []string{"deep"},
		FollowUpsCreated: 2, FollowUpsResolved: 1, FollowUpsOpen: 1, Recloses: 1,
		FinishReason: "max_turns", ReviewScans: 1, FindingsReviewed: 1, FindingsUnreviewed: 1,
	}
	if d.MilestonesHit != want.MilestonesHit || d.MilestoneScore != want.MilestoneScore ||
		d.FollowUpsCreated != want.FollowUpsCreated || d.FollowUpsResolved != want.FollowUpsResolved ||
		d.FollowUpsOpen != want.FollowUpsOpen || d.Recloses != want.Recloses || d.FinishReason != want.FinishReason ||
		d.ReviewScans != want.ReviewScans || d.FindingsReviewed != 1 || d.FindingsUnreviewed != 1 {
		t.Fatalf("depth=%+v", d)
	}
}

func TestTrialsAndVariantTable(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	vs, _ := ParseVariants("full,baseline")
	f := fixture()
	f.Milestones = []Milestone{{Name: "sqli", Match: "SQL injection in login"}}
	board, err := Run(ctx, []Fixture{f}, Options{Variants: vs, Trials: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(board.Entries) != 4 || len(board.Cells) != 2 {
		t.Fatalf("entries=%d cells=%d", len(board.Entries), len(board.Cells))
	}
	for _, e := range board.Entries {
		if e.Error != "" || e.MilestoneScore != 1 {
			t.Fatalf("entry=%+v", e)
		}
	}
	md := VariantMarkdown(board)
	for _, want := range []string{"| full |", "| baseline |", "pass@k", "pass^k"} {
		if !strings.Contains(md, want) {
			t.Fatalf("missing %q in\n%s", want, md)
		}
	}
}
