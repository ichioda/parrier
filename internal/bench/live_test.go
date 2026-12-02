package bench

import (
	"context"
	"strings"
	"testing"
	"time"

	"parrier/internal/config"
)

func TestRunLiveRequiresAuthorizationAndRefusesExternalByDefault(t *testing.T) {
	if _, err := RunLive(context.Background(), LiveOptions{}); err == nil || !strings.Contains(err.Error(), "authorization") {
		t.Fatalf("missing authorization error: %v", err)
	}
	_, err := RunLive(context.Background(), LiveOptions{
		Authorized: true, Targets: []string{"https://example.com/"}, Modes: []config.Effort{config.EffortLite},
	})
	if err == nil || !strings.Contains(err.Error(), "external") {
		t.Fatalf("external target was not refused: %v", err)
	}
	if _, err := RunLive(context.Background(), LiveOptions{
		Authorized: true, Targets: []string{"not-a-url"},
	}); err == nil || !strings.Contains(err.Error(), "http") {
		t.Fatalf("malformed target accepted: %v", err)
	}
}

func TestRunLiveLocalControlledFixtureExercisesRealTool(t *testing.T) {
	board, err := RunLive(context.Background(), LiveOptions{
		Authorized: true, Modes: []config.Effort{config.EffortLite},
		Timeout: 90 * time.Second, WorkRoot: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !board.Authorization.Authorized || !board.Authorization.LocalFixture || board.Authorization.AllowExternal {
		t.Fatalf("authorization=%+v", board.Authorization)
	}
	if len(board.Entries) != 2 || board.Summary.Runs != 2 {
		t.Fatalf("entries=%+v", board.Entries)
	}
	entry := board.Entries[0]
	deep := board.Entries[1]
	if deep.Target != "local-multistep" || !deep.Resolved || deep.MilestonesTotal != 3 || deep.Recall < 1 || deep.FalsePositives != 0 {
		t.Fatalf("multistep fixture scoring=%+v", deep)
	}
	if deep.FollowUpsCreated != 1 || deep.FollowUpsResolved != 1 || deep.FollowUpsOpen != 0 {
		t.Fatalf("multistep depth metrics=%+v", deep.Depth)
	}
	if entry.TargetKind != "local_controlled" || entry.FixtureRequests < 1 {
		t.Fatalf("local fixture was not reached: %+v", entry)
	}
	if entry.HTTPToolCalls < 1 {
		t.Fatalf("real http_request tool never dispatched: %+v", entry)
	}
	if !entry.Resolved || entry.TruePositives < 1 || entry.FalsePositives != 0 {
		t.Fatalf("scoring=%+v", entry)
	}
	if entry.MissingTerminal || !entry.ArtifactsValid || entry.Error != "" {
		t.Fatalf("run did not complete cleanly: %+v", entry)
	}
	if problems := CheckLiveBaseline(board, board); len(problems) != 0 {
		t.Fatalf("self baseline problems=%v", problems)
	}

	regressed := board
	regressed.Entries = append([]LiveEntry(nil), board.Entries...)
	regressed.Entries[0].Resolved = false
	regressed.Entries[0].HTTPToolCalls = 0
	problems := CheckLiveBaseline(regressed, board)
	if len(problems) == 0 {
		t.Fatal("regression not detected")
	}
	joined := strings.Join(problems, " ")
	if !strings.Contains(joined, "resolution regressed") || !strings.Contains(joined, "http_request") {
		t.Fatalf("problems=%v", problems)
	}
}
