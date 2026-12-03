GO ?= go
# The operator's binary lives at the project root, not bin/.
BIN := parrier.exe

VERSION ?= 0.1.0-dev

# Privacy flags: no absolute paths (trimpath), no VCS metadata, no symbol
# table or DWARF (-s -w), no Go build id (-buildid=), and an injected version.
# Every release build uses them.
PRIVACY := -trimpath -buildvcs=false -ldflags="-s -w -buildid= -X parrier/internal/agent.Version=$(VERSION)"

.PHONY: build test vet fmt fmt-check tidy-check vuln quick check bench bench-live clean

build:
	CGO_ENABLED=0 $(GO) build $(PRIVACY) -o $(BIN) ./cmd/parrier

test:
	$(GO) test -race -count=1 ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -w .

# Gates fail instead of rewriting: CI and the agent hook must not edit the tree.
fmt-check:
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "gofmt needed (run make fmt):"; echo "$$out"; exit 1; fi

tidy-check:
	$(GO) mod tidy -diff

vuln:
	$(GO) run golang.org/x/vuln/cmd/govulncheck@latest ./...

bench:
	$(GO) run ./cmd/parrier-bench --fixtures benchmarks/fixtures/scripted.json --modes lite,standard,high --compaction on,off --baseline benchmarks/scoreboard.json

# Separate live scoreboard. The local controlled fixture only; no external target.
bench-live:
	$(GO) run ./cmd/parrier-bench --authorize-live-targets --modes lite --live-scoreboard benchmarks/live_scoreboard.json --live-baseline benchmarks/live_scoreboard.json

# quick: seconds, run by the Claude Code Stop hook. check: the full gate CI runs.
quick: fmt-check vet build

check: fmt-check tidy-check vet test build bench

clean:
	rm -f parrier.exe
	rm -rf parrier_runs
