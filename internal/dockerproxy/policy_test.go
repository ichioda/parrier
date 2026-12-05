package dockerproxy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	testImage   = "ichioda/parrier-sandbox:0.1.5"
	testNetwork = "parrier-sandbox-egress"
	testRuns    = "C:/parrier/runs"
	testTargets = "C:/parrier/targets"
	testName    = "parrier-run-1-1"
)

func testPolicy(t *testing.T, edit func(*Config)) *policy {
	t.Helper()
	cfg := Config{
		SandboxImages:  []string{testImage},
		SandboxNetwork: testNetwork,
		CapAdd:         []string{"NET_RAW"},
		RunsRoot:       testRuns,
		TargetsRoot:    testTargets,
	}
	if edit != nil {
		edit(&cfg)
	}
	p, err := newPolicy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// sandboxTop is the create document internal/sandbox sends for a hardened
// `docker run`. Every legitimate create must pass with exactly this shape.
func sandboxTop() map[string]any {
	return map[string]any{
		"Image":        testImage,
		"Cmd":          []string{"bash", "-c", "echo hi"},
		"Entrypoint":   []string{""},
		"WorkingDir":   "/workspace",
		"OpenStdin":    true,
		"StdinOnce":    true,
		"AttachStdin":  true,
		"AttachStdout": true,
		"AttachStderr": true,
		"Labels":       map[string]string{"parrier.sandbox": "1", "parrier.run-id": "run-1"},
		"HostConfig": map[string]any{
			"Binds":       []string{"C:/parrier/runs/run-1/workspace:/workspace", "C:/parrier/targets/acme:/targets/acme:ro"},
			"CapAdd":      []string{"NET_RAW"},
			"CapDrop":     []string{"ALL"},
			"SecurityOpt": []string{"no-new-privileges"},
			"NetworkMode": testNetwork,
			"Memory":      2 << 30,
			"NanoCpus":    2_000_000_000,
			"PidsLimit":   512,
			"Tmpfs":       map[string]string{"/tmp": "rw,nosuid,size=64m"},
			"Init":        true,
			"AutoRemove":  true,
		},
		"NetworkingConfig": map[string]any{
			"EndpointsConfig": map[string]any{testNetwork: map[string]any{}},
		},
	}
}

func hostConfig(top map[string]any) map[string]any {
	return top["HostConfig"].(map[string]any)
}

func marshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCreatePolicy(t *testing.T) {
	cases := []struct {
		name  string
		cfg   func(*Config) // policy override; nil keeps testPolicy's defaults
		names []string      // ?name= values; nil means testName
		edit  func(top map[string]any)
		raw   []byte // replaces the document when set
		want  string // the refusal must mention this; empty means accepted
	}{
		{name: "sandbox shape accepted"},
		{name: "CLI empty console size accepted", edit: func(top map[string]any) { hostConfig(top)["ConsoleSize"] = []int{0, 0} }},
		{name: "console size set refused", edit: func(top map[string]any) { hostConfig(top)["ConsoleSize"] = []int{80, 24} }, want: "ConsoleSize"},
		{name: "CLI unset swappiness (-1) accepted", edit: func(top map[string]any) { hostConfig(top)["MemorySwappiness"] = -1 }},
		{name: "swappiness override refused", edit: func(top map[string]any) { hostConfig(top)["MemorySwappiness"] = 60 }, want: "MemorySwappiness"},
		{name: "empty LogConfig from the CLI accepted", edit: func(top map[string]any) {
			hostConfig(top)["LogConfig"] = map[string]any{"Type": "", "Config": map[string]any{}}
		}},
		{name: "LogConfig with a driver refused", edit: func(top map[string]any) {
			hostConfig(top)["LogConfig"] = map[string]any{"Type": "syslog", "Config": map[string]any{}}
		}, want: "LogConfig"},
		{name: "LogConfig with an option refused", edit: func(top map[string]any) {
			hostConfig(top)["LogConfig"] = map[string]any{"Type": "", "Config": map[string]any{"syslog-address": "tcp://10.0.0.1:514"}}
		}, want: "LogConfig"},
		{name: "missing PID limit refused", edit: func(top map[string]any) { delete(hostConfig(top), "PidsLimit") }, want: "PidsLimit"},
		{name: "PID limit above the cap refused", edit: func(top map[string]any) { hostConfig(top)["PidsLimit"] = 100000 }, want: "PidsLimit"},
		{name: "missing memory limit refused", edit: func(top map[string]any) { delete(hostConfig(top), "Memory") }, want: "Memory"},
		{name: "CAP_ prefixed capability accepted",
			edit: func(top map[string]any) { hostConfig(top)["CapAdd"] = []string{"CAP_NET_RAW"} }},
		{name: "zero-valued forbidden fields accepted",
			edit: func(top map[string]any) {
				hostConfig(top)["Privileged"] = false
				hostConfig(top)["Devices"] = []any{}
				top["Volumes"] = map[string]any{}
				top["ExposedPorts"] = nil
			}},
		{name: "read-write workspace accepted",
			edit: func(top map[string]any) {
				hostConfig(top)["Binds"] = []string{"C:/parrier/runs/run-1/workspace:/workspace:rw"}
			}},
		{name: "restart policy no accepted",
			edit: func(top map[string]any) {
				hostConfig(top)["RestartPolicy"] = map[string]any{"Name": "no"}
			}},
		{name: "tty and healthcheck accepted",
			edit: func(top map[string]any) {
				top["Tty"] = true
				top["Healthcheck"] = map[string]any{"Test": []string{"NONE"}}
			}},
		{name: "privileged", want: "Privileged",
			edit: func(top map[string]any) { hostConfig(top)["Privileged"] = true }},
		{name: "lowercase privileged key", want: "privileged",
			edit: func(top map[string]any) { hostConfig(top)["privileged"] = true }},
		{name: "host network", want: "network",
			edit: func(top map[string]any) { hostConfig(top)["NetworkMode"] = "host" }},
		{name: "bridge network", want: "network",
			edit: func(top map[string]any) { hostConfig(top)["NetworkMode"] = "bridge" }},
		{name: "no network", want: "network",
			edit: func(top map[string]any) { delete(hostConfig(top), "NetworkMode") }},
		{name: "container network", want: "network",
			edit: func(top map[string]any) { hostConfig(top)["NetworkMode"] = "container:abc" }},
		{name: "other user network", want: "network",
			edit: func(top map[string]any) { hostConfig(top)["NetworkMode"] = "other-net" }},
		{name: "filesystem root bind", want: "outside",
			edit: func(top map[string]any) { hostConfig(top)["Binds"] = []string{"C:/:/workspace"} }},
		{name: "docker socket bind", want: "destination",
			edit: func(top map[string]any) {
				hostConfig(top)["Binds"] = []string{"/var/run/docker.sock:/var/run/docker.sock"}
			}},
		{name: "runs root itself as workspace", want: "workspace source",
			edit: func(top map[string]any) { hostConfig(top)["Binds"] = []string{"C:/parrier/runs:/workspace"} }},
		{name: "workspace in another directory", want: "outside",
			edit: func(top map[string]any) {
				hostConfig(top)["Binds"] = []string{"C:/other/run-1/workspace:/workspace"}
			}},
		{name: "workspace nested deeper", want: "workspace source",
			edit: func(top map[string]any) {
				hostConfig(top)["Binds"] = []string{"C:/parrier/runs/run-1/extra/workspace:/workspace"}
			}},
		{name: "dot-dot escape", want: "..",
			edit: func(top map[string]any) {
				hostConfig(top)["Binds"] = []string{"C:/parrier/runs/../secret/workspace:/workspace"}
			}},
		{name: "bind that is not a workspace dir", want: "workspace source",
			edit: func(top map[string]any) {
				hostConfig(top)["Binds"] = []string{"C:/parrier/runs/run-1/notes:/workspace"}
			}},
		{name: "workspace read-only", want: "read-write",
			edit: func(top map[string]any) {
				hostConfig(top)["Binds"] = []string{"C:/parrier/runs/run-1/workspace:/workspace:ro"}
			}},
		{name: "targets read-write", want: "read-only",
			edit: func(top map[string]any) { hostConfig(top)["Binds"] = []string{"C:/parrier/targets/acme:/targets/acme"} }},
		{name: "targets from elsewhere", want: "target",
			edit: func(top map[string]any) { hostConfig(top)["Binds"] = []string{"C:/elsewhere:/targets/acme:ro"} }},
		// The whole targets directory would show a sandbox every engagement.
		{name: "whole targets directory", want: "destination",
			edit: func(top map[string]any) { hostConfig(top)["Binds"] = []string{"C:/parrier/targets:/targets:ro"} }},
		{name: "another engagement at this path", want: "does not match",
			edit: func(top map[string]any) {
				hostConfig(top)["Binds"] = []string{"C:/parrier/targets/other:/targets/acme:ro"}
			}},
		{name: "target path climbs out", want: "clean path",
			edit: func(top map[string]any) {
				hostConfig(top)["Binds"] = []string{"C:/parrier/targets/acme:/targets/acme/..:ro"}
			}},
		{name: "targets not configured", want: "targets",
			cfg: func(c *Config) { c.TargetsRoot = "" }},
		{name: "bind to another destination", want: "destination",
			edit: func(top map[string]any) {
				hostConfig(top)["Binds"] = []string{"C:/parrier/runs/run-1/workspace:/etc"}
			}},
		{name: "Mounts", want: "Mounts",
			edit: func(top map[string]any) {
				hostConfig(top)["Mounts"] = []any{map[string]any{"Type": "bind", "Source": "C:/", "Target": "/h"}}
			}},
		{name: "capability not allowed", want: "SYS_ADMIN",
			edit: func(top map[string]any) { hostConfig(top)["CapAdd"] = []string{"SYS_ADMIN"} }},
		{name: "missing parrier label", want: "parrier.sandbox",
			edit: func(top map[string]any) { top["Labels"] = map[string]string{"parrier.run-id": "x"} }},
		{name: "no labels", want: "parrier.sandbox",
			edit: func(top map[string]any) { delete(top, "Labels") }},
		{name: "wrong image", want: "image",
			edit: func(top map[string]any) { top["Image"] = "ubuntu:latest" }},
		{name: "no image", want: "image",
			edit: func(top map[string]any) { delete(top, "Image") }},
		{name: "seccomp unconfined", want: "security option",
			edit: func(top map[string]any) { hostConfig(top)["SecurityOpt"] = []string{"seccomp=unconfined"} }},
		{name: "no-new-privileges absent", want: "no-new-privileges",
			edit: func(top map[string]any) { hostConfig(top)["SecurityOpt"] = []string{} }},
		{name: "cap drop absent", want: "CapDrop",
			edit: func(top map[string]any) { delete(hostConfig(top), "CapDrop") }},
		{name: "cap drop without ALL", want: "CapDrop",
			edit: func(top map[string]any) { hostConfig(top)["CapDrop"] = []string{"NET_ADMIN"} }},
		{name: "pid namespace host", want: "PidMode",
			edit: func(top map[string]any) { hostConfig(top)["PidMode"] = "host" }},
		{name: "unknown HostConfig key", want: "FooBar",
			edit: func(top map[string]any) { hostConfig(top)["FooBar"] = true }},
		{name: "loopback publish accepted (caido sidecar)",
			edit: func(top map[string]any) {
				top["ExposedPorts"] = map[string]any{"48080/tcp": map[string]any{}}
				hostConfig(top)["PortBindings"] = map[string]any{"48080/tcp": []any{map[string]string{"HostIp": "127.0.0.1", "HostPort": "48081"}}}
			}},
		{name: "publish on all interfaces refused", want: "not 127.0.0.1",
			edit: func(top map[string]any) {
				hostConfig(top)["PortBindings"] = map[string]any{"80/tcp": []any{map[string]string{"HostPort": "8080"}}}
			}},
		{name: "publish on 0.0.0.0 refused", want: "not 127.0.0.1",
			edit: func(top map[string]any) {
				hostConfig(top)["PortBindings"] = map[string]any{"80/tcp": []any{map[string]string{"HostIp": "0.0.0.0", "HostPort": "8080"}}}
			}},
		{name: "privileged host port refused", want: "1024-65535",
			edit: func(top map[string]any) {
				hostConfig(top)["PortBindings"] = map[string]any{"80/tcp": []any{map[string]string{"HostIp": "127.0.0.1", "HostPort": "80"}}}
			}},
		{name: "random host port refused", want: "1024-65535",
			edit: func(top map[string]any) {
				hostConfig(top)["PortBindings"] = map[string]any{"80/tcp": []any{map[string]string{"HostIp": "127.0.0.1"}}}
			}},
		{name: "publish all ports refused", want: "PublishAllPorts",
			edit: func(top map[string]any) { hostConfig(top)["PublishAllPorts"] = true }},
		{name: "devices", want: "Devices",
			edit: func(top map[string]any) {
				hostConfig(top)["Devices"] = []any{map[string]string{"PathOnHost": "/dev/sda", "PathInContainer": "/dev/sda"}}
			}},
		{name: "host-gateway extra host", want: "ExtraHosts",
			edit: func(top map[string]any) {
				hostConfig(top)["ExtraHosts"] = []string{"host.docker.internal:host-gateway"}
			}},
		{name: "anonymous volumes", want: "Volumes",
			edit: func(top map[string]any) { top["Volumes"] = map[string]any{"/data": map[string]any{}} }},
		{name: "network disabled", want: "NetworkDisabled",
			edit: func(top map[string]any) { top["NetworkDisabled"] = true }},
		{name: "endpoint on another network", want: "bridge",
			edit: func(top map[string]any) {
				top["NetworkingConfig"] = map[string]any{"EndpointsConfig": map[string]any{"bridge": map[string]any{}}}
			}},
		{name: "endpoint driver options", want: "DriverOpts",
			edit: func(top map[string]any) {
				top["NetworkingConfig"] = map[string]any{"EndpointsConfig": map[string]any{
					testNetwork: map[string]any{"DriverOpts": map[string]string{"x": "y"}},
				}}
			}},
		{name: "restart always", want: "RestartPolicy",
			edit: func(top map[string]any) {
				hostConfig(top)["RestartPolicy"] = map[string]any{"Name": "always"}
			}},
		{name: "negative OOM score", want: "OomScoreAdj",
			edit: func(top map[string]any) { hostConfig(top)["OomScoreAdj"] = -1000 }},
		{name: "unknown top-level field", want: "Foo",
			edit: func(top map[string]any) { top["Foo"] = "bar" }},
		{name: "malformed body", want: "malformed", raw: []byte("{")},
		{name: "no name", want: "name", names: []string{}},
		{name: "name without parrier prefix", want: "name", names: []string{"docker-1"}},
		{name: "name with space", want: "name", names: []string{"parrier-a b"}},
		{name: "duplicate name query", want: "name", names: []string{"parrier-a", "parrier-b"}},
		{name: "name too long", want: "name", names: []string{"parrier-" + strings.Repeat("a", 130)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := testPolicy(t, tc.cfg)
			top := sandboxTop()
			if tc.edit != nil {
				tc.edit(top)
			}
			body := tc.raw
			if body == nil {
				body = marshal(t, top)
			}
			names := tc.names
			if names == nil {
				names = []string{testName}
			}
			err := p.checkCreate(names, body)
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("refused: %v", err)
			case tc.want != "" && err == nil:
				t.Fatalf("accepted; want a refusal mentioning %q", tc.want)
			case tc.want != "" && !strings.Contains(err.Error(), tc.want):
				t.Fatalf("refusal %q does not mention %q", err, tc.want)
			}
		})
	}
}

func TestCreateRefusesSymlinkedRunDir(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "real", "workspace"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "real"), filepath.Join(root, "link")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	host := filepath.ToSlash(root)
	p := testPolicy(t, func(c *Config) {
		c.RunsRoot = host
		c.RunsMount = root
		c.TargetsRoot = ""
	})
	bind := func(run string) []byte {
		top := sandboxTop()
		hostConfig(top)["Binds"] = []string{host + "/" + run + "/workspace:/workspace"}
		return marshal(t, top)
	}
	if err := p.checkCreate([]string{testName}, bind("link")); err == nil || !strings.Contains(err.Error(), "plain directory") {
		t.Fatalf("symlinked run dir accepted: %v", err)
	}
	if err := p.checkCreate([]string{testName}, bind("real")); err != nil {
		t.Fatalf("real run dir refused: %v", err)
	}
}
