package dockerproxy

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// policy is the compiled Config. It is read-only after newPolicy, so every
// request handler shares it safely.
type policy struct {
	images       map[string]bool
	network      string
	capAdd       map[string]bool // normalized: upper case, no CAP_ prefix
	runsRoot     string          // slash-separated host path, no trailing slash
	targetsRoot  string          // same form; empty when no targets directory is set
	runsMount    string          // this process's native view of runsRoot; empty skips the symlink check
	targetsMount string          // same for targetsRoot
}

var (
	createName = regexp.MustCompile(`^parrier-[A-Za-z0-9][A-Za-z0-9_.-]{0,126}$`)
	// bindSpec splits src:dst[:opts]. The Windows drive colon stays in src
	// because dst must start with "/".
	bindSpec  = regexp.MustCompile(`^(.+):(/[^:]*)(?::([A-Za-z,]+))?$`)
	winDrive  = regexp.MustCompile(`^[A-Za-z]:/`)
	driveOnly = regexp.MustCompile(`^[A-Za-z]:$`)
)

// Fields Parrier may set to a non-zero value. Anything else that is non-zero is
// refused, so a field a future Docker API adds cannot slip through unreviewed.
var (
	topFields = fieldSet("Hostname", "Domainname", "User", "Env", "Cmd", "Entrypoint", "WorkingDir",
		"Tty", "OpenStdin", "StdinOnce", "AttachStdin", "AttachStdout", "AttachStderr",
		"Healthcheck", "ArgsEscaped", "MacAddress", "StopSignal", "StopTimeout", "Shell",
		"Image", "Labels", "HostConfig", "NetworkingConfig", "ExposedPorts")
	hostFields = fieldSet("Binds", "CapAdd", "CapDrop", "SecurityOpt", "NetworkMode", "Memory", "PortBindings",
		"MemorySwap", "NanoCpus", "CpuShares", "CpuQuota", "CpuPeriod", "PidsLimit", "AutoRemove",
		"Init", "ReadonlyRootfs", "Tmpfs", "Ulimits", "LogConfig", "ConsoleSize", "MemorySwappiness", "OomKillDisable", "OomScoreAdj", "ShmSize",
		"PidMode", "IpcMode", "UTSMode", "UsernsMode", "CgroupnsMode", "RestartPolicy")
	endpointFields = fieldSet("Aliases", "IPAMConfig", "MacAddress")
)

// restartPolicy is the one HostConfig object whose values, not just its
// presence, need checking.
type restartPolicy struct {
	Name              string
	MaximumRetryCount int
}

func fieldSet(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

func newPolicy(cfg Config) (*policy, error) {
	p := &policy{images: map[string]bool{}, capAdd: map[string]bool{}}
	for _, img := range cfg.SandboxImages {
		if img = strings.TrimSpace(img); img != "" {
			p.images[img] = true
		}
	}
	if len(p.images) == 0 {
		return nil, errors.New("SandboxImages must name at least one image")
	}
	p.network = strings.TrimSpace(cfg.SandboxNetwork)
	switch {
	case p.network == "":
		return nil, errors.New("SandboxNetwork is required")
	case slices.Contains([]string{"bridge", "default", "host", "none"}, p.network), strings.HasPrefix(p.network, "container:"):
		return nil, fmt.Errorf("SandboxNetwork %q must be a dedicated user network", p.network)
	}
	for _, c := range cfg.CapAdd {
		if c = normalizeCap(c); c != "" {
			p.capAdd[c] = true
		}
	}
	if strings.TrimSpace(cfg.RunsRoot) == "" {
		return nil, errors.New("RunsRoot is required")
	}
	var err error
	if p.runsRoot, err = hostRoot(cfg.RunsRoot); err != nil {
		return nil, fmt.Errorf("RunsRoot: %w", err)
	}
	if strings.TrimSpace(cfg.TargetsRoot) != "" {
		if p.targetsRoot, err = hostRoot(cfg.TargetsRoot); err != nil {
			return nil, fmt.Errorf("TargetsRoot: %w", err)
		}
	}
	p.runsMount = strings.TrimSpace(cfg.RunsMount)
	p.targetsMount = strings.TrimSpace(cfg.TargetsMount)
	return p, nil
}

// hostRoot normalizes a host directory to slash form. Relative paths are
// refused, and so are roots broad enough to expose the whole machine.
func hostRoot(s string) (string, error) {
	s = path.Clean(strings.ReplaceAll(strings.TrimSpace(s), `\`, "/"))
	if s == "." || s == "/" || driveOnly.MatchString(s) {
		return "", fmt.Errorf("%q is too broad to be a runs or targets directory", s)
	}
	if !strings.HasPrefix(s, "/") && !winDrive.MatchString(s) {
		return "", fmt.Errorf("%q must be an absolute host path", s)
	}
	return s, nil
}

// checkCreate accepts a container create only in the sandbox shape. names are
// the request's ?name= values and body is the JSON document.
func (p *policy) checkCreate(names []string, body []byte) error {
	if len(names) != 1 || !createName.MatchString(names[0]) {
		return errors.New("container name must be one parrier-* name")
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(body, &top); err != nil {
		return fmt.Errorf("malformed create body: %v", err)
	}
	for k, v := range top {
		if !topFields[k] && !isZero(v) {
			return fmt.Errorf("field %s is not allowed", k)
		}
	}
	image, err := field[string](top, "Image")
	if err != nil || !p.images[image] {
		return fmt.Errorf("image %q is not allowed", image)
	}
	labels, err := field[map[string]string](top, "Labels")
	if err != nil || labels["parrier.sandbox"] != "1" {
		return errors.New("label parrier.sandbox=1 is required")
	}
	if err := p.checkNetworking(top["NetworkingConfig"]); err != nil {
		return err
	}
	hc, err := field[map[string]json.RawMessage](top, "HostConfig")
	if err != nil {
		return fmt.Errorf("malformed HostConfig: %v", err)
	}
	return p.checkHostConfig(hc)
}

// checkNetworking allows the sandbox network and nothing else: no other
// endpoint, and no driver options on the endpoint.
func (p *policy) checkNetworking(raw json.RawMessage) error {
	if isZero(raw) {
		return nil
	}
	var nc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &nc); err != nil {
		return fmt.Errorf("malformed NetworkingConfig: %v", err)
	}
	for k, v := range nc {
		if k != "EndpointsConfig" && !isZero(v) {
			return fmt.Errorf("NetworkingConfig.%s is not allowed", k)
		}
	}
	eps, err := field[map[string]map[string]json.RawMessage](nc, "EndpointsConfig")
	if err != nil {
		return fmt.Errorf("malformed EndpointsConfig: %v", err)
	}
	for name, ep := range eps {
		if name != p.network {
			return fmt.Errorf("endpoint network %q is not the sandbox network", name)
		}
		for k, v := range ep {
			if !endpointFields[k] && !isZero(v) {
				return fmt.Errorf("endpoint field %s is not allowed", k)
			}
		}
	}
	return nil
}

func (p *policy) checkHostConfig(hc map[string]json.RawMessage) error {
	for k, v := range hc {
		if !hostFields[k] && !isZero(v) {
			return fmt.Errorf("HostConfig.%s is not allowed", k)
		}
	}
	if raw, ok := hc["ConsoleSize"]; ok && !isZero(raw) {
		// The CLI sends [0, 0] when there is no terminal to size.
		var size []int
		if json.Unmarshal(raw, &size) != nil || slices.ContainsFunc(size, func(n int) bool { return n != 0 }) {
			return errors.New("HostConfig.ConsoleSize is not allowed")
		}
	}
	if raw, ok := hc["MemorySwappiness"]; ok && !isZero(raw) {
		// -1 is the CLI's unset value. Any other swappiness is a host tuning knob.
		if v, err := field[int64](hc, "MemorySwappiness"); err != nil || v != -1 {
			return errors.New("HostConfig.MemorySwappiness is not allowed")
		}
	}
	if raw, ok := hc["LogConfig"]; ok && !isZero(raw) && !logConfigUnset(raw) {
		return errors.New("HostConfig.LogConfig is not allowed")
	}
	binds, err := field[[]string](hc, "Binds")
	if err != nil {
		return fmt.Errorf("malformed HostConfig.Binds: %v", err)
	}
	for _, b := range binds {
		if err := p.checkBind(b); err != nil {
			return err
		}
	}
	if err := checkPortBindings(hc); err != nil {
		return err
	}
	capAdd, err := field[[]string](hc, "CapAdd")
	if err != nil {
		return fmt.Errorf("malformed HostConfig.CapAdd: %v", err)
	}
	for _, c := range capAdd {
		if !p.capAdd[normalizeCap(c)] {
			return fmt.Errorf("capability %s is not allowed", c)
		}
	}
	capDrop, err := field[[]string](hc, "CapDrop")
	if err != nil {
		return fmt.Errorf("malformed HostConfig.CapDrop: %v", err)
	}
	if !slices.ContainsFunc(capDrop, func(s string) bool { return strings.EqualFold(strings.TrimSpace(s), "ALL") }) {
		return errors.New("HostConfig.CapDrop must include ALL")
	}
	secOpt, err := field[[]string](hc, "SecurityOpt")
	if err != nil {
		return fmt.Errorf("malformed HostConfig.SecurityOpt: %v", err)
	}
	if len(secOpt) == 0 {
		return errors.New("HostConfig.SecurityOpt must include no-new-privileges")
	}
	for _, s := range secOpt {
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "no-new-privileges", "no-new-privileges:true":
		default:
			return fmt.Errorf("security option %q is not allowed", s)
		}
	}
	netMode, err := field[string](hc, "NetworkMode")
	if err != nil || (netMode != p.network && netMode != "none") {
		return fmt.Errorf("network %q is not allowed", netMode)
	}
	for _, k := range []string{"PidMode", "IpcMode", "UTSMode", "UsernsMode", "CgroupnsMode"} {
		mode, err := field[string](hc, k)
		if err != nil || (mode != "" && mode != "private") {
			return fmt.Errorf("HostConfig.%s %q is not allowed", k, mode)
		}
	}
	restart, err := field[restartPolicy](hc, "RestartPolicy")
	if err != nil || (restart.Name != "" && restart.Name != "no") || restart.MaximumRetryCount != 0 {
		return errors.New("HostConfig.RestartPolicy must be no")
	}
	// Without a PID and memory bound, one runaway sandbox can exhaust the host
	// process table or RAM even though it cannot escape the container.
	if pids, err := field[int64](hc, "PidsLimit"); err != nil || pids <= 0 || pids > 4096 {
		return errors.New("HostConfig.PidsLimit must be between 1 and 4096")
	}
	if mem, err := field[int64](hc, "Memory"); err != nil || mem <= 0 {
		return errors.New("HostConfig.Memory must be set")
	}
	// A negative OOM score lets a sandbox dodge the kernel OOM killer and
	// starve the host, so it is refused even though Docker accepts it.
	oom, err := field[int64](hc, "OomScoreAdj")
	if err != nil || oom < 0 {
		return errors.New("HostConfig.OomScoreAdj must not be negative")
	}
	return nil
}

// checkPortBindings allows publishing only on the host loopback at an explicit
// unprivileged port: the per-run Caido sidecar, which `adb reverse` reaches
// there. Nothing is ever published on a LAN-facing address.
func checkPortBindings(hc map[string]json.RawMessage) error {
	bindings, err := field[map[string][]struct{ HostIp, HostPort string }](hc, "PortBindings")
	if err != nil {
		return fmt.Errorf("malformed HostConfig.PortBindings: %v", err)
	}
	for port, list := range bindings {
		for _, b := range list {
			if b.HostIp != "127.0.0.1" {
				return fmt.Errorf("PortBindings %s: host address %q is not 127.0.0.1", port, b.HostIp)
			}
			if n, err := strconv.Atoi(b.HostPort); err != nil || n < 1024 || n > 65535 {
				return fmt.Errorf("PortBindings %s: host port %q is not 1024-65535", port, b.HostPort)
			}
		}
	}
	return nil
}

// checkBind allows two binds and nothing else: one run's workspace at
// /workspace (read-write), and one entry of the targets directory at the same
// path under /targets (read-only). The whole targets directory is never
// mounted: a sandbox sees its own engagement, not the others.
func (p *policy) checkBind(spec string) error {
	m := bindSpec.FindStringSubmatch(spec)
	if m == nil {
		return fmt.Errorf("bind %q is not src:dst[:opts]", spec)
	}
	src, err := cleanBindSource(m[1])
	if err != nil {
		return err
	}
	switch dst, opts := m[2], m[3]; dst {
	case "/workspace":
		if opts != "" && opts != "rw" {
			return fmt.Errorf("workspace bind %q must be read-write", spec)
		}
		return p.checkWorkspace(src)
	default:
		if rel, ok := strings.CutPrefix(dst, "/targets/"); ok {
			if opts != "ro" {
				return fmt.Errorf("target bind %q must be read-only", spec)
			}
			return p.checkTarget(src, rel)
		}
		return fmt.Errorf("bind destination %s is not allowed", dst)
	}
}

// checkTarget accepts <targets>/<rel> mounted at /targets/<rel>: one target,
// at the path Parrier itself sees it, and no symlink on the way.
func (p *policy) checkTarget(src, rel string) error {
	if p.targetsRoot == "" {
		return errors.New("no targets directory is configured")
	}
	parts := strings.Split(rel, "/")
	if rel == "" || slices.Contains(parts, "..") || slices.Contains(parts, ".") || slices.Contains(parts, "") {
		return fmt.Errorf("target path %q is not a clean path inside the targets directory", rel)
	}
	if hostFold(src) != hostFold(p.targetsRoot+"/"+rel) {
		return fmt.Errorf("target bind source %q does not match /targets/%s", src, rel)
	}
	if p.targetsMount != "" {
		// A symlink in the targets directory would pass the string check and
		// then bind whatever it points at on the host.
		at := p.targetsMount
		for _, part := range parts {
			at = filepath.Join(at, part)
			fi, err := os.Lstat(at)
			if err != nil || fi.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("target %q is missing or reached through a symlink", rel)
			}
		}
	}
	return nil
}

// checkWorkspace accepts <runs>/<run>/workspace for one run name, and nothing
// shallower, deeper, or outside the runs directory.
func (p *policy) checkWorkspace(src string) error {
	rest, ok := cutHostPrefix(src, p.runsRoot+"/")
	if !ok {
		return fmt.Errorf("workspace source %q is outside the runs directory", src)
	}
	parts := strings.Split(rest, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] != "workspace" {
		return fmt.Errorf("workspace source %q must be <runs>/<run>/workspace", src)
	}
	if p.runsMount != "" {
		// A symlinked run dir would pass the string check above and then bind
		// whatever the link points at on the host.
		run := filepath.Join(p.runsMount, parts[0])
		if !plainDir(run) || !plainDir(filepath.Join(run, "workspace")) {
			return fmt.Errorf("workspace source %q is not a plain directory (symlink or missing)", src)
		}
	}
	return nil
}

func cleanBindSource(src string) (string, error) {
	s := strings.ReplaceAll(src, `\`, "/")
	if slices.Contains(strings.Split(s, "/"), "..") {
		return "", fmt.Errorf("bind source %q contains ..", src)
	}
	return path.Clean(s), nil
}

// checkPull accepts an image pull only for an allowed reference. The reference
// is fromImage, or fromImage:tag when a tag is given and fromImage has no digest.
func (p *policy) checkPull(q url.Values) error {
	// An import (fromSrc) would build an image from an arbitrary tarball under
	// an allowed name. Only registry pulls are allowed.
	if q.Get("fromSrc") != "" {
		return errors.New("image import (fromSrc) is not allowed")
	}
	ref := q.Get("fromImage")
	if tag := q.Get("tag"); tag != "" && !strings.Contains(ref, "@") {
		ref += ":" + tag
	}
	if !p.images[ref] {
		return fmt.Errorf("image %q is not allowed", ref)
	}
	return nil
}

// cutHostPrefix strips prefix from s. Windows drive paths compare ASCII
// case-insensitively; folding only ASCII keeps byte offsets aligned.
func cutHostPrefix(s, prefix string) (string, bool) {
	if len(s) < len(prefix) || hostFold(s[:len(prefix)]) != hostFold(prefix) {
		return "", false
	}
	return s[len(prefix):], true
}

// hostFold lowercases ASCII letters in Windows drive paths and leaves every
// other path alone.
func hostFold(s string) string {
	if !winDrive.MatchString(s) {
		return s
	}
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

func plainDir(p string) bool {
	fi, err := os.Lstat(p)
	return err == nil && fi.IsDir()
}

func normalizeCap(c string) string {
	return strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(c)), "CAP_")
}

// isZero reports whether a JSON value is one Docker treats as unset. A value
// that does not decode counts as set, so the check fails closed.
// isZero reports whether a JSON value is one Docker treats as unset. A value
// that does not decode counts as set, so the check fails closed.
func isZero(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return true
	}
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return false
	}
	switch t := v.(type) {
	case nil:
		return true
	case bool:
		return !t
	case float64:
		return t == 0
	case string:
		return t == ""
	case []any:
		return len(t) == 0
	case map[string]any:
		return len(t) == 0
	}
	return false
}

// logConfigUnset reports whether a LogConfig is the unset form the CLI sends on
// every run: no driver and no options. Any other value would route container
// output to a log driver the operator did not choose.
func logConfigUnset(raw json.RawMessage) bool {
	var lc struct {
		Type   string
		Config map[string]string
	}
	if err := json.Unmarshal(raw, &lc); err != nil {
		return false
	}
	return lc.Type == "" && len(lc.Config) == 0
}

// field decodes one member of a JSON object. An absent member decodes to the
// zero value.
func field[T any](m map[string]json.RawMessage, key string) (T, error) {
	var v T
	raw, ok := m[key]
	if !ok {
		return v, nil
	}
	err := json.Unmarshal(raw, &v)
	return v, err
}
