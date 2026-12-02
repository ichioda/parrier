// Command parrier-dockerproxy is the allowlisting Docker API proxy in front of the
// host daemon. The launcher configures it entirely through PARRIER_PROXY_*
// environment variables; internal/dockerproxy holds the policy it enforces.
package main

import (
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"parrier/internal/dockerproxy"
)

func main() { os.Exit(run(os.Getenv)) }

func run(getenv func(string) string) int {
	cfg := dockerproxy.Config{
		Upstream:       orDefault(getenv("PARRIER_PROXY_UPSTREAM"), "unix:///var/run/docker.sock"),
		SandboxImages:  splitList(getenv("PARRIER_PROXY_SANDBOX_IMAGES")),
		SandboxNetwork: strings.TrimSpace(getenv("PARRIER_PROXY_SANDBOX_NETWORK")),
		CapAdd:         splitList(getenv("PARRIER_PROXY_CAP_ADD")),
		RunsRoot:       strings.TrimSpace(getenv("PARRIER_PROXY_RUNS_ROOT")),
		TargetsRoot:    strings.TrimSpace(getenv("PARRIER_PROXY_TARGETS_ROOT")),
		TargetsMount:   strings.TrimSpace(getenv("PARRIER_PROXY_TARGETS_MOUNT")),
		RunsMount:      strings.TrimSpace(getenv("PARRIER_PROXY_RUNS_MOUNT")),
	}
	h, err := dockerproxy.NewHandler(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "parrier-dockerproxy: config: %v\n", err)
		return 2
	}
	listen := orDefault(getenv("PARRIER_PROXY_LISTEN"), ":2375")
	fmt.Fprintf(os.Stderr, "parrier-dockerproxy: listening on %s, upstream %s\n", listen, cfg.Upstream)
	// Only the header read is bounded: attach and log streams are long-lived.
	srv := &http.Server{Addr: listen, Handler: h, ReadHeaderTimeout: 10 * time.Second}
	if err := srv.ListenAndServe(); err != nil {
		fmt.Fprintf(os.Stderr, "parrier-dockerproxy: %v\n", err)
		return 1
	}
	return 0
}

func orDefault(v, def string) string {
	if v = strings.TrimSpace(v); v == "" {
		return def
	}
	return v
}

func splitList(s string) []string {
	var out []string
	for _, item := range strings.Split(s, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}
