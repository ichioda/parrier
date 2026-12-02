package bench

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"parrier/internal/config"
)

func fixture() Fixture {
	raw := func(v any) json.RawMessage {
		data, _ := json.Marshal(v)
		return data
	}
	return Fixture{
		Name: "scripted-sqli", Target: "https://bench.test", Objective: `flag\{[^}]+\}`,
		Replies: []Reply{
			{Tools: []ToolCall{{Name: "record_coverage", Arguments: raw(map[string]any{"surface": "POST /login", "risk_area": "SQL injection", "outcome": "reported", "evidence": "request returned rows"})}}},
			{Tools: []ToolCall{{Name: "record_finding", Arguments: raw(map[string]any{
				"title": "SQL injection in login", "severity": "critical", "endpoint": "https://bench.test/login",
				"cwe": "CWE-89", "evidence": "payload returned flag{bench_marker}", "confidence": "high",
			})}}},
			{Tools: []ToolCall{{Name: "review_scan", Arguments: raw(map[string]any{})}}},
			{Tools: []ToolCall{{Name: "submit_review", Arguments: raw(map[string]any{"verdict": "pass", "summary": "evidenced", "confidence": "high"})}}},
			{Content: "review submitted"},
			{Tools: []ToolCall{{Name: "finish_scan", Arguments: raw(map[string]any{
				"executive_summary": "SQL injection found.", "methodology": "Scripted fixture.", "technical_analysis": "Marker flag{bench_marker} returned.",
			})}}},
			{Content: "report persisted"},
		},
		Truth: []Truth{{Title: "SQL injection", Endpoint: "https://bench.test/login", CWE: "89"}},
	}
}

func TestRunOfflineAblationsAndBaseline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	board, err := Run(ctx, []Fixture{fixture()}, Options{
		Modes:       []config.Effort{config.EffortLite, config.EffortHigh},
		Compactions: []bool{true, false},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(board.Entries) != 4 || board.Summary.Runs != 4 {
		t.Fatalf("entries=%d summary=%+v", len(board.Entries), board.Summary)
	}
	for _, entry := range board.Entries {
		if entry.Error != "" {
			t.Fatalf("%s error=%s", entry.Fixture, entry.Error)
		}
		if !entry.Resolved || !entry.ArtifactsValid || entry.MissingTerminal {
			t.Fatalf("entry=%+v", entry)
		}
		if entry.InputTokens == 0 || entry.OutputTokens == 0 || entry.CostUSD <= 0 {
			t.Fatalf("usage not recorded: %+v", entry)
		}
		if entry.TruePositives != 1 || entry.FalsePositives != 0 || entry.Precision != 1 || entry.Recall != 1 {
			t.Fatalf("precision/recall: %+v", entry)
		}
	}
	if problems := CheckBaseline(board, board); len(problems) != 0 {
		t.Fatalf("self baseline problems=%v", problems)
	}
	regressed := board
	regressed.Entries = append([]Entry(nil), board.Entries...)
	regressed.Entries[0].Resolved = false
	if problems := CheckBaseline(regressed, board); len(problems) == 0 {
		t.Fatal("regression not detected")
	}
	md := Markdown(board)
	if !strings.Contains(md, "scripted-sqli") || !strings.Contains(md, "Summary") {
		t.Fatalf("markdown=%s", md)
	}
}

func TestTerminalDetectionAndArtifactTruth(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "events.ndjson")
	if err := os.WriteFile(path, []byte("{\"schema_version\":2,\"run_id\":\"r\",\"seq\":1,\"event\":{\"type\":\"run_started\"}}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if missing, _ := terminalFromEvents(path); !missing {
		t.Fatal("missing run_finished not detected")
	}
	if err := os.WriteFile(path, []byte("{\"schema_version\":2,\"run_id\":\"r\",\"seq\":1,\"event\":{\"type\":\"run_finished\",\"elapsed_ms\":7}}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if missing, elapsed := terminalFromEvents(path); missing || elapsed != 7 {
		t.Fatalf("terminal missing=%v elapsed=%d", missing, elapsed)
	}
}
