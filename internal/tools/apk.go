package tools

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"

	"parrier/internal/sandbox"
)

const (
	apkTargetsEnv       = "PARRIER_TARGETS_DIR"
	apkDefaultOutDir    = "decompiled"
	apkDefaultTimeout   = 180
	apkMaxTimeout       = 600
	apkMaxIncludeFiles  = 200
	apkMaxNativeLibs    = 50
	apkMaxInteresting   = 50
	apkMaxPermissions   = 100
	apkMaxExportedComps = 100
	apkMaxManifestBytes = 16 << 20
	apkMaxOutputTail    = 4000

	apkMissingBinaryHint = "jadx/apktool not found in this sandbox image — update/rebuild parrier-sandbox (or run ./parrier.sh build-lab). On older images without them, use apk_inspect, hermes_decompile, and frida_* instead."
)

// APKInspectInput is the apk_inspect tool schema.
type APKInspectInput struct {
	Path         string `json:"path" jsonschema:"description=APK file path under /workspace/... (or relative) or /targets/..."`
	IncludeFiles bool   `json:"include_files,omitempty" jsonschema:"description=When true, include up to 200 ZIP entry names from the APK"`
}

// APKDecompileInput is the apk_decompile tool schema.
type APKDecompileInput struct {
	Path        string `json:"path" jsonschema:"description=APK file path under /workspace/... (or relative) or /targets/..."`
	Tool        string `json:"tool,omitempty" jsonschema:"description=Decompiler to run: jadx (default), apktool, or both"`
	OutDir      string `json:"out_dir,omitempty" jsonschema:"description=Workspace output directory (default decompiled; outputs land in <out_dir>/java and/or <out_dir>/smali)"`
	TimeoutSecs int    `json:"timeout_secs,omitempty" jsonschema:"description=Wall-clock timeout in seconds (default 180, max 600)"`
}

// apkSigning captures APK signature schemes present in the archive.
type apkSigning struct {
	V1   bool `json:"v1"`
	V2V3 bool `json:"v2_v3"`
}

// apkIntentFilter holds extracted actions, URI schemes, and hosts from an <intent-filter>.
type apkIntentFilter struct {
	Actions []string `json:"actions,omitempty"`
	Schemes []string `json:"schemes,omitempty"`
	Hosts   []string `json:"hosts,omitempty"`
}

// apkExportedComponent describes an exported manifest component.
type apkExportedComponent struct {
	Type          string            `json:"type"`
	Name          string            `json:"name"`
	Permission    string            `json:"permission,omitempty"`
	Exported      bool              `json:"exported"`
	IntentFilters []apkIntentFilter `json:"intent_filters,omitempty"`
}

// apkManifest holds parsed AndroidManifest.xml security attributes and components.
type apkManifest struct {
	Package               string                 `json:"package,omitempty"`
	VersionName           string                 `json:"version_name,omitempty"`
	VersionCode           int64                  `json:"version_code,omitempty"`
	MinSDK                int                    `json:"min_sdk,omitempty"`
	TargetSDK             int                    `json:"target_sdk,omitempty"`
	Debuggable            bool                   `json:"debuggable"`
	AllowBackup           bool                   `json:"allow_backup"`
	UsesCleartextTraffic  bool                   `json:"uses_cleartext_traffic"`
	NetworkSecurityConfig string                 `json:"network_security_config,omitempty"`
	Permissions           []string               `json:"permissions,omitempty"`
	ExportedComponents    []apkExportedComponent `json:"exported_components,omitempty"`
}

// newAPKTools builds the apk_inspect and apk_decompile tools when enabled.
func newAPKTools(ws *Workspace, runner sandbox.Runner, cfg HermesConfig) ([]tool.InvokableTool, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	inspectTool, err := utils.InferTool("apk_inspect",
		"Inspect an Android APK statically without Java or the lab image. Accepts an APK under /workspace/... (or relative) or /targets/... and returns structured JSON: size, sha256, ZIP/DEX counts, detected framework (flutter, react-native-hermes, react-native-jsc, xamarin, cordova, native), native .so libraries by ABI, v1 and v2/v3 signing flags, notable config/bundle/certificate files, and parsed AndroidManifest.xml metadata (package, SDKs, debuggable, allow_backup, uses_cleartext_traffic, network_security_config, permissions, exported components and deep-link intent filters). Pass include_files=true to list up to 200 ZIP entries.",
		func(ctx context.Context, in *APKInspectInput) (string, error) {
			return runAPKInspect(ws, in)
		})
	if err != nil {
		return nil, err
	}
	decompileTool, err := utils.InferTool("apk_decompile",
		"Decompile an Android APK in the sandbox with jadx and/or apktool. Accepts an APK under /workspace/... (or relative) or /targets/... and writes output under out_dir inside /workspace (default decompiled -> <out_dir>/java and/or <out_dir>/smali). Returns bounded output_tail and an actionable hint if jadx/apktool are absent.",
		func(ctx context.Context, in *APKDecompileInput) (string, error) {
			return runAPKDecompile(ctx, ws, runner, in)
		})
	if err != nil {
		return nil, err
	}
	return []tool.InvokableTool{inspectTool, decompileTool}, nil
}

type resolvedAPKPath struct {
	hostPath    string
	sandboxPath string
}

func apkTargetsRoot() string {
	if v := strings.TrimSpace(os.Getenv(apkTargetsEnv)); v != "" {
		return filepath.Clean(v)
	}
	return sandbox.TargetsMount
}

// resolveAPKInput resolves a read-only APK path under /workspace (via
// ws.resolve) or /targets (PARRIER_TARGETS_DIR or /targets) with strict
// traversal and symlink containment.
func resolveAPKInput(ws *Workspace, raw string) (resolvedAPKPath, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return resolvedAPKPath{}, fmt.Errorf("path is required")
	}

	targetsRoot := apkTargetsRoot()
	if hasAliasPrefix(p, sandbox.TargetsMount) || hasAliasPrefix(p, `\targets`) {
		tail := strings.TrimPrefix(p, sandbox.TargetsMount)
		tail = strings.TrimPrefix(tail, `\targets`)
		tail = strings.TrimLeft(tail, "\\/")
		if tail == "" {
			return resolvedAPKPath{}, fmt.Errorf("path must name a file under /targets: %s", raw)
		}
		full := filepath.Join(targetsRoot, filepath.FromSlash(tail))
		if !pathWithin(targetsRoot, full) {
			return resolvedAPKPath{}, fmt.Errorf("path escapes /targets: %s", raw)
		}
		if err := ensureNoSymlinkEscape(targetsRoot, full); err != nil {
			return resolvedAPKPath{}, err
		}
		rel, err := filepath.Rel(targetsRoot, full)
		if err != nil || rel == "." {
			return resolvedAPKPath{}, fmt.Errorf("path escapes /targets: %s", raw)
		}
		return resolvedAPKPath{
			hostPath:    full,
			sandboxPath: path.Join(sandbox.TargetsMount, filepath.ToSlash(rel)),
		}, nil
	}

	// If an absolute host path inside PARRIER_TARGETS_DIR was passed directly,
	// accept it under the same containment rules before falling back to ws.resolve.
	if filepath.IsAbs(p) && targetsRoot != "" {
		clean := filepath.Clean(p)
		targetsReal, _ := filepath.EvalSymlinks(targetsRoot)
		var matchedRoot string
		switch {
		case pathWithin(targetsRoot, clean):
			matchedRoot = targetsRoot
		case targetsReal != "" && pathWithin(targetsReal, clean):
			matchedRoot = targetsReal
		}
		if matchedRoot != "" {
			rel, err := filepath.Rel(matchedRoot, clean)
			if err != nil || rel == "." {
				return resolvedAPKPath{}, fmt.Errorf("path must name a file under /targets: %s", raw)
			}
			full := filepath.Join(targetsRoot, rel)
			if !pathWithin(targetsRoot, full) {
				return resolvedAPKPath{}, fmt.Errorf("path escapes /targets: %s", raw)
			}
			if err := ensureNoSymlinkEscape(targetsRoot, full); err != nil {
				return resolvedAPKPath{}, err
			}
			return resolvedAPKPath{
				hostPath:    full,
				sandboxPath: path.Join(sandbox.TargetsMount, filepath.ToSlash(rel)),
			}, nil
		}
	}

	if ws == nil {
		return resolvedAPKPath{}, fmt.Errorf("no workspace configured")
	}
	full, err := ws.resolve(p)
	if err != nil {
		return resolvedAPKPath{}, err
	}
	rel, err := filepath.Rel(ws.Root, full)
	if err != nil {
		return resolvedAPKPath{}, err
	}
	sbx := sandbox.WorkspaceMount
	if rel != "." {
		sbx = path.Join(sandbox.WorkspaceMount, filepath.ToSlash(rel))
	}
	return resolvedAPKPath{hostPath: full, sandboxPath: sbx}, nil
}

func runAPKInspect(ws *Workspace, in *APKInspectInput) (string, error) {
	loc, err := resolveAPKInput(ws, in.Path)
	if err != nil {
		return "", err
	}
	out := map[string]any{
		"success": false,
		"path":    loc.sandboxPath,
	}

	info, err := os.Stat(loc.hostPath)
	if err != nil {
		out["error"] = err.Error()
		return apkJSON(out), nil
	}
	if info.IsDir() {
		out["error"] = fmt.Sprintf("%s is a directory, expected an APK file", loc.sandboxPath)
		return apkJSON(out), nil
	}
	out["size_bytes"] = info.Size()

	sum, hasV2V3, err := inspectAPKFile(loc.hostPath, info.Size())
	if err != nil {
		out["error"] = err.Error()
		return apkJSON(out), nil
	}
	out["sha256"] = sum

	zr, err := zip.OpenReader(loc.hostPath)
	if err != nil {
		out["error"] = fmt.Sprintf("open APK zip: %v", err)
		return apkJSON(out), nil
	}
	defer func() { _ = zr.Close() }()

	scan := scanAPKZip(zr.File, in.IncludeFiles)
	out["entry_count"] = len(zr.File)
	out["dex_count"] = scan.dexCount
	out["framework"] = scan.framework
	out["native_libs"] = scan.nativeLibs
	out["signing"] = apkSigning{V1: scan.v1Signed, V2V3: hasV2V3}
	out["interesting_files"] = scan.interestingFiles
	if in.IncludeFiles {
		out["files"] = scan.files
	}

	var parsedManifest *apkManifest
	if scan.manifestFile == nil {
		out["manifest_error"] = "AndroidManifest.xml not found in APK"
	} else {
		manifestData, readErr := readZipLimited(scan.manifestFile, apkMaxManifestBytes)
		if readErr != nil {
			out["manifest_error"] = fmt.Sprintf("read AndroidManifest.xml: %v", readErr)
		} else if manifest, parseErr := parseAXMLManifest(manifestData); parseErr != nil {
			out["manifest_error"] = fmt.Sprintf("parse AndroidManifest.xml: %v", parseErr)
		} else {
			parsedManifest = manifest
			out["manifest"] = manifest
		}
	}

	if defenses := scanAPKDefenses(zr.File, scan, parsedManifest); !defenses.empty() {
		out["defenses"] = defenses
	}

	out["success"] = true
	return apkJSON(out), nil
}

// inspectAPKFile computes the file SHA-256 and checks for an APK Signing Block
// ("APK Sig Block 42") immediately preceding the ZIP Central Directory.
func inspectAPKFile(p string, size int64) (shaHex string, hasV2V3 bool, err error) {
	f, err := os.Open(p)
	if err != nil {
		return "", false, err
	}
	defer func() { _ = f.Close() }()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", false, err
	}
	shaHex = hex.EncodeToString(h.Sum(nil))
	hasV2V3 = hasAPKSigningBlock(f, size)
	return shaHex, hasV2V3, nil
}

var apkSigBlockMagic = []byte("APK Sig Block 42")

func hasAPKSigningBlock(r io.ReaderAt, size int64) bool {
	const (
		eocdMinLen     = 22
		eocdMaxComment = 65535
	)
	if size < eocdMinLen {
		return false
	}
	tailLen := min(size, int64(eocdMinLen+eocdMaxComment))
	tail := make([]byte, tailLen)
	if _, err := r.ReadAt(tail, size-tailLen); err != nil && !errors.Is(err, io.EOF) {
		return false
	}

	cdOffset := int64(-1)
	for pos := len(tail) - eocdMinLen; pos >= 0; pos-- {
		if tail[pos] != 0x50 || tail[pos+1] != 0x4b || tail[pos+2] != 0x05 || tail[pos+3] != 0x06 {
			continue
		}
		commentLen := int(binary.LittleEndian.Uint16(tail[pos+20 : pos+22]))
		if pos+eocdMinLen+commentLen == len(tail) {
			cdOffset = int64(binary.LittleEndian.Uint32(tail[pos+16 : pos+20]))
			break
		}
	}
	if cdOffset < int64(len(apkSigBlockMagic)) || cdOffset > size {
		return false
	}
	var magic [16]byte
	if _, err := r.ReadAt(magic[:], cdOffset-int64(len(magic))); err != nil {
		return false
	}
	return bytes.Equal(magic[:], apkSigBlockMagic)
}

type apkZipScan struct {
	dexCount         int
	framework        string
	nativeLibs       map[string][]string
	v1Signed         bool
	interestingFiles []string
	files            []string
	manifestFile     *zip.File
}

var knownABIs = map[string]bool{
	"arm64-v8a":   true,
	"armeabi-v7a": true,
	"x86_64":      true,
	"x86":         true,
}

func scanAPKZip(entries []*zip.File, includeFiles bool) apkZipScan {
	res := apkZipScan{
		nativeLibs: map[string][]string{},
	}
	libSet := map[string]map[string]bool{}
	interestingSet := map[string]bool{}

	var (
		hasFlutter    bool
		hasHermesLib  bool
		hasXamarin    bool
		hasCordova    bool
		rnBundleFiles []*zip.File
	)

	if includeFiles {
		res.files = make([]string, 0, min(len(entries), apkMaxIncludeFiles))
	}

	for _, f := range entries {
		clean := path.Clean(strings.TrimPrefix(filepath.ToSlash(f.Name), "/"))
		if clean == "." || clean == "" || strings.HasSuffix(f.Name, "/") {
			// Directory entries still count for Cordova/Xamarin folder detection.
			if strings.HasPrefix(clean, "assemblies") {
				hasXamarin = true
			}
			if strings.HasPrefix(clean, "assets/www") || strings.HasPrefix(clean, "assets/public") {
				hasCordova = true
			}
			continue
		}

		if includeFiles && len(res.files) < apkMaxIncludeFiles {
			res.files = append(res.files, clean)
		}

		if clean == "AndroidManifest.xml" && res.manifestFile == nil {
			res.manifestFile = f
		}
		if !strings.Contains(clean, "/") && strings.HasPrefix(clean, "classes") && strings.HasSuffix(clean, ".dex") {
			res.dexCount++
		}

		base := path.Base(clean)
		lower := strings.ToLower(clean)
		lowerBase := strings.ToLower(base)

		// Framework indicators.
		switch lowerBase {
		case "libflutter.so", "libapp.so":
			hasFlutter = true
		case "libhermes.so":
			hasHermesLib = true
		case "libmonodroid.so":
			hasXamarin = true
		}
		if strings.HasPrefix(lower, "assemblies/") {
			hasXamarin = true
		}
		if strings.HasPrefix(lower, "assets/www/") || strings.HasPrefix(lower, "assets/public/") {
			hasCordova = true
		}
		if isRNBundleEntry(lower) {
			rnBundleFiles = append(rnBundleFiles, f)
		}

		// Native libraries by ABI.
		if strings.HasPrefix(clean, "lib/") {
			parts := strings.Split(clean, "/")
			if len(parts) == 3 && knownABIs[parts[1]] && strings.HasSuffix(lowerBase, ".so") {
				abi := parts[1]
				if libSet[abi] == nil {
					libSet[abi] = map[string]bool{}
				}
				libSet[abi][parts[2]] = true
			}
		}

		// v1 JAR signature files in META-INF/.
		if path.Dir(lower) == "meta-inf" {
			switch path.Ext(lowerBase) {
			case ".rsa", ".dsa", ".ec":
				res.v1Signed = true
			}
		}

		if isInterestingAPKFile(lower, lowerBase) {
			interestingSet[clean] = true
		}
	}

	for abi, set := range libSet {
		list := make([]string, 0, len(set))
		for name := range set {
			list = append(list, name)
		}
		sort.Strings(list)
		if len(list) > apkMaxNativeLibs {
			list = list[:apkMaxNativeLibs]
		}
		res.nativeLibs[abi] = list
	}

	interesting := make([]string, 0, len(interestingSet))
	for name := range interestingSet {
		interesting = append(interesting, name)
	}
	sort.Strings(interesting)
	if len(interesting) > apkMaxInteresting {
		interesting = interesting[:apkMaxInteresting]
	}
	res.interestingFiles = interesting

	res.framework = detectAPKFramework(hasFlutter, hasHermesLib, hasXamarin, hasCordova, rnBundleFiles)
	return res
}

func isRNBundleEntry(lower string) bool {
	for _, candidate := range hermesBundleNames {
		if lower == candidate {
			return true
		}
	}
	return strings.HasSuffix(lower, "/index.android.bundle") || lower == "index.android.bundle"
}

func isInterestingAPKFile(lower, lowerBase string) bool {
	if lower == "res/xml/network_security_config.xml" || strings.Contains(lowerBase, "network_security_config") && strings.HasSuffix(lowerBase, ".xml") {
		return true
	}
	if (strings.Contains(lowerBase, "file_paths") || strings.HasSuffix(lowerBase, "_paths.xml")) && strings.HasSuffix(lowerBase, ".xml") {
		return true
	}
	if lower == "assets/index.android.bundle" || lowerBase == "google-services.json" {
		return true
	}
	switch path.Ext(lowerBase) {
	case ".pem", ".cer", ".p12", ".bks", ".jks":
		return true
	}
	return false
}

func detectAPKFramework(hasFlutter, hasHermesLib, hasXamarin, hasCordova bool, rnBundles []*zip.File) string {
	if hasFlutter {
		return "flutter"
	}
	if hasHermesLib {
		return "react-native-hermes"
	}
	var hasPlainJS bool
	for _, bf := range rnBundles {
		head, err := readZipLimited(bf, hermesHeadBytes)
		if err != nil {
			continue
		}
		switch hermesSniffBytes(head) {
		case hermesKindBytecode:
			return "react-native-hermes"
		case hermesKindPlainJS:
			hasPlainJS = true
		}
	}
	if hasPlainJS {
		return "react-native-jsc"
	}
	if hasXamarin {
		return "xamarin"
	}
	if hasCordova {
		return "cordova"
	}
	return "native"
}

func readZipLimited(f *zip.File, limit int64) ([]byte, error) {
	if f.UncompressedSize64 > uint64(limit) && limit > hermesHeadBytes {
		return nil, fmt.Errorf("%s is %d bytes, larger than the %d byte limit", f.Name, f.UncompressedSize64, limit)
	}
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	data, err := io.ReadAll(io.LimitReader(rc, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit && limit > hermesHeadBytes {
		return nil, fmt.Errorf("%s exceeds %d byte limit", f.Name, limit)
	}
	if int64(len(data)) > limit {
		data = data[:limit]
	}
	return data, nil
}

// AXML chunk and value type constants from Android ResourceTypes.h.
const (
	axmlChunkXML         = 0x0003
	axmlChunkStringPool  = 0x0001
	axmlChunkResourceMap = 0x0180
	axmlChunkStartNS     = 0x0100
	axmlChunkEndNS       = 0x0101
	axmlChunkStartElem   = 0x0102
	axmlChunkEndElem     = 0x0103
	axmlChunkCDATA       = 0x0104

	axmlFlagUTF8 = 1 << 8

	axmlTypeReference = 0x01
	axmlTypeString    = 0x03
	axmlTypeIntDec    = 0x10
	axmlTypeIntHex    = 0x11
	axmlTypeIntBool   = 0x12
)

// Android framework attribute resource IDs (android.R.attr).
const (
	attrIDName                  uint32 = 0x01010003
	attrIDPermission            uint32 = 0x01010006
	attrIDDebuggable            uint32 = 0x0101000f
	attrIDExported              uint32 = 0x01010010
	attrIDScheme                uint32 = 0x01010027
	attrIDHost                  uint32 = 0x01010028
	attrIDMinSDKVersion         uint32 = 0x0101020c
	attrIDVersionCode           uint32 = 0x0101021b
	attrIDVersionName           uint32 = 0x0101021c
	attrIDTargetSDKVersion      uint32 = 0x01010270
	attrIDAllowBackup           uint32 = 0x01010280
	attrIDUsesCleartextTraffic  uint32 = 0x010104ec
	attrIDNetworkSecurityConfig uint32 = 0x01010527
)

type axmlAttr struct {
	ns       string
	name     string
	resID    uint32
	dataType uint8
	data     uint32
	strVal   string
	hasStr   bool
}

const androidXMLNS = "http://schemas.android.com/apk/res/android"

func (a axmlAttr) isAndroidNS() bool {
	return a.ns == "" || a.ns == androidXMLNS || a.ns == "android"
}

func (a axmlAttr) asString() string {
	if a.hasStr {
		return a.strVal
	}
	switch a.dataType {
	case axmlTypeIntDec:
		return strconv.FormatInt(int64(int32(a.data)), 10)
	case axmlTypeIntHex:
		return fmt.Sprintf("0x%x", a.data)
	case axmlTypeIntBool:
		if a.data != 0 {
			return "true"
		}
		return "false"
	case axmlTypeReference:
		return fmt.Sprintf("@0x%08x", a.data)
	}
	return ""
}

func (a axmlAttr) asBool() (val, ok bool) {
	switch a.dataType {
	case axmlTypeIntBool, axmlTypeIntDec, axmlTypeIntHex:
		return a.data != 0, true
	case axmlTypeString:
		if a.hasStr {
			if strings.EqualFold(a.strVal, "true") {
				return true, true
			}
			if strings.EqualFold(a.strVal, "false") {
				return false, true
			}
		}
	}
	if a.hasStr {
		if strings.EqualFold(a.strVal, "true") {
			return true, true
		}
		if strings.EqualFold(a.strVal, "false") {
			return false, true
		}
	}
	return false, false
}

func (a axmlAttr) asInt64() (int64, bool) {
	switch a.dataType {
	case axmlTypeIntDec:
		return int64(int32(a.data)), true
	case axmlTypeIntHex:
		return int64(a.data), true
	}
	if a.hasStr {
		if v, err := strconv.ParseInt(strings.TrimSpace(a.strVal), 10, 64); err == nil {
			return v, true
		}
	}
	return 0, false
}

// parseAXMLManifest parses Android Binary XML (AXML) into apkManifest.
func parseAXMLManifest(data []byte) (*apkManifest, error) {
	if len(data) < 8 {
		return nil, fmt.Errorf("AXML truncated (%d bytes)", len(data))
	}
	rootType := binary.LittleEndian.Uint16(data[0:2])
	rootHdr := binary.LittleEndian.Uint16(data[2:4])
	rootSize := binary.LittleEndian.Uint32(data[4:8])
	if rootType != axmlChunkXML {
		return nil, fmt.Errorf("not an AXML document (type 0x%04x)", rootType)
	}
	if rootHdr < 8 || uint32(rootHdr) > rootSize || uint64(rootSize) > uint64(len(data)) {
		return nil, fmt.Errorf("invalid AXML root chunk header=%d size=%d len=%d", rootHdr, rootSize, len(data))
	}

	var (
		pool       []string
		resIDs     []uint32
		hasPool    bool
		manifest   = &apkManifest{}
		sawRootTag bool
		permSeen   = map[string]bool{}
		stack      []string
	)

	type compBuild struct {
		comp           apkExportedComponent
		hasExplicitExp bool
		explicitExpVal bool
		filter         *apkIntentFilter
		actionSeen     map[string]bool
		schemeSeen     map[string]bool
		hostSeen       map[string]bool
	}
	var curComp *compBuild

	pos := int(rootHdr)
	xmlEnd := int(rootSize)
	for pos < xmlEnd {
		if pos+8 > xmlEnd {
			return nil, fmt.Errorf("truncated chunk header at offset %d", pos)
		}
		chunkType := binary.LittleEndian.Uint16(data[pos : pos+2])
		hdrSize64 := uint64(binary.LittleEndian.Uint16(data[pos+2 : pos+4]))
		chunkSize64 := uint64(binary.LittleEndian.Uint32(data[pos+4 : pos+8]))
		if hdrSize64 < 8 || chunkSize64 < hdrSize64 || uint64(pos)+chunkSize64 > uint64(xmlEnd) {
			return nil, fmt.Errorf("invalid chunk bounds type=0x%04x hdr=%d size=%d at %d", chunkType, hdrSize64, chunkSize64, pos)
		}
		hdrSize := int(hdrSize64)
		chunkSize := int(chunkSize64)
		chunk := data[pos : pos+chunkSize]
		pos += chunkSize

		switch chunkType {
		case axmlChunkStringPool:
			var err error
			pool, err = parseAXMLStringPool(chunk, hdrSize)
			if err != nil {
				return nil, err
			}
			hasPool = true

		case axmlChunkResourceMap:
			body := chunk[hdrSize:]
			count := len(body) / 4
			resIDs = make([]uint32, count)
			for i := 0; i < count; i++ {
				resIDs[i] = binary.LittleEndian.Uint32(body[i*4 : i*4+4])
			}

		case axmlChunkStartNS, axmlChunkEndNS, axmlChunkCDATA:
			// Namespace and CDATA chunks are ignored for manifest extraction.

		case axmlChunkStartElem:
			if !hasPool {
				return nil, fmt.Errorf("element chunk encountered before string pool")
			}
			if hdrSize+20 > len(chunk) {
				return nil, fmt.Errorf("truncated start-element chunk")
			}
			ext := chunk[hdrSize:]
			nameIdx := binary.LittleEndian.Uint32(ext[4:8])
			attrStart := int(binary.LittleEndian.Uint16(ext[8:10]))
			attrSize := int(binary.LittleEndian.Uint16(ext[10:12]))
			attrCount := int(binary.LittleEndian.Uint16(ext[12:14]))

			tag, err := axmlString(pool, nameIdx)
			if err != nil {
				return nil, fmt.Errorf("invalid element tag index: %w", err)
			}
			attrs, err := parseAXMLAttrs(ext, attrStart, attrSize, attrCount, pool, resIDs)
			if err != nil {
				return nil, err
			}

			depth := len(stack)
			parent := ""
			if depth > 0 {
				parent = stack[depth-1]
			}
			stack = append(stack, tag)

			switch {
			case depth == 0 && tag == "manifest":
				sawRootTag = true
				for _, a := range attrs {
					switch {
					case a.ns == "" && a.name == "package":
						manifest.Package = a.asString()
					case a.isAndroidNS() && (a.name == "versionName" || a.resID == attrIDVersionName):
						manifest.VersionName = a.asString()
					case a.isAndroidNS() && (a.name == "versionCode" || a.resID == attrIDVersionCode):
						if v, ok := a.asInt64(); ok {
							manifest.VersionCode = v
						}
					}
				}

			case depth == 1 && parent == "manifest" && tag == "uses-sdk":
				for _, a := range attrs {
					if !a.isAndroidNS() {
						continue
					}
					switch {
					case a.name == "minSdkVersion" || a.resID == attrIDMinSDKVersion:
						if v, ok := a.asInt64(); ok {
							manifest.MinSDK = int(v)
						}
					case a.name == "targetSdkVersion" || a.resID == attrIDTargetSDKVersion:
						if v, ok := a.asInt64(); ok {
							manifest.TargetSDK = int(v)
						}
					}
				}

			case depth == 1 && parent == "manifest" && (tag == "uses-permission" || tag == "uses-permission-sdk-23"):
				for _, a := range attrs {
					if a.isAndroidNS() && (a.name == "name" || a.resID == attrIDName) {
						if p := a.asString(); p != "" && !permSeen[p] && len(manifest.Permissions) < apkMaxPermissions {
							permSeen[p] = true
							manifest.Permissions = append(manifest.Permissions, p)
						}
					}
				}

			case depth == 1 && parent == "manifest" && tag == "application":
				for _, a := range attrs {
					if !a.isAndroidNS() {
						continue
					}
					switch {
					case a.name == "debuggable" || a.resID == attrIDDebuggable:
						if v, ok := a.asBool(); ok {
							manifest.Debuggable = v
						}
					case a.name == "allowBackup" || a.resID == attrIDAllowBackup:
						if v, ok := a.asBool(); ok {
							manifest.AllowBackup = v
						}
					case a.name == "usesCleartextTraffic" || a.resID == attrIDUsesCleartextTraffic:
						if v, ok := a.asBool(); ok {
							manifest.UsesCleartextTraffic = v
						}
					case a.name == "networkSecurityConfig" || a.resID == attrIDNetworkSecurityConfig:
						manifest.NetworkSecurityConfig = a.asString()
					}
				}

			case depth == 2 && parent == "application" && isComponentTag(tag):
				cb := &compBuild{
					comp: apkExportedComponent{Type: tag},
				}
				for _, a := range attrs {
					if !a.isAndroidNS() {
						continue
					}
					switch {
					case a.name == "name" || a.resID == attrIDName:
						cb.comp.Name = a.asString()
					case a.name == "permission" || a.resID == attrIDPermission:
						cb.comp.Permission = a.asString()
					case a.name == "exported" || a.resID == attrIDExported:
						if v, ok := a.asBool(); ok {
							cb.hasExplicitExp = true
							cb.explicitExpVal = v
						}
					}
				}
				curComp = cb

			case depth == 3 && curComp != nil && tag == "intent-filter":
				curComp.filter = &apkIntentFilter{}
				curComp.actionSeen = map[string]bool{}
				curComp.schemeSeen = map[string]bool{}
				curComp.hostSeen = map[string]bool{}

			case depth == 4 && curComp != nil && curComp.filter != nil && tag == "action":
				for _, a := range attrs {
					if a.isAndroidNS() && (a.name == "name" || a.resID == attrIDName) {
						if act := a.asString(); act != "" && !curComp.actionSeen[act] {
							curComp.actionSeen[act] = true
							curComp.filter.Actions = append(curComp.filter.Actions, act)
						}
					}
				}

			case depth == 4 && curComp != nil && curComp.filter != nil && tag == "data":
				for _, a := range attrs {
					if !a.isAndroidNS() {
						continue
					}
					switch {
					case a.name == "scheme" || a.resID == attrIDScheme:
						if s := a.asString(); s != "" && !curComp.schemeSeen[s] {
							curComp.schemeSeen[s] = true
							curComp.filter.Schemes = append(curComp.filter.Schemes, s)
						}
					case a.name == "host" || a.resID == attrIDHost:
						if h := a.asString(); h != "" && !curComp.hostSeen[h] {
							curComp.hostSeen[h] = true
							curComp.filter.Hosts = append(curComp.filter.Hosts, h)
						}
					}
				}
			}

		case axmlChunkEndElem:
			if !hasPool || hdrSize+8 > len(chunk) {
				return nil, fmt.Errorf("invalid end-element chunk")
			}
			if len(stack) == 0 {
				return nil, fmt.Errorf("unbalanced AXML end element")
			}
			depth := len(stack) - 1
			if curComp != nil && depth == 3 && curComp.filter != nil && stack[depth] == "intent-filter" {
				curComp.comp.IntentFilters = append(curComp.comp.IntentFilters, *curComp.filter)
				curComp.filter = nil
			}
			if curComp != nil && depth == 2 && stack[depth] == curComp.comp.Type {
				exported := (curComp.hasExplicitExp && curComp.explicitExpVal) ||
					(!curComp.hasExplicitExp && len(curComp.comp.IntentFilters) > 0)
				if exported && len(manifest.ExportedComponents) < apkMaxExportedComps {
					curComp.comp.Exported = true
					manifest.ExportedComponents = append(manifest.ExportedComponents, curComp.comp)
				}
				curComp = nil
			}
			stack = stack[:depth]
		}
	}

	if !sawRootTag {
		return nil, fmt.Errorf("AXML document has no <manifest> root element")
	}
	return manifest, nil
}

func isComponentTag(tag string) bool {
	switch tag {
	case "activity", "activity-alias", "service", "receiver", "provider":
		return true
	}
	return false
}

func parseAXMLStringPool(chunk []byte, hdrSize int) ([]string, error) {
	if hdrSize < 28 || hdrSize > len(chunk) {
		return nil, fmt.Errorf("invalid string pool header size %d", hdrSize)
	}
	stringCount := binary.LittleEndian.Uint32(chunk[8:12])
	flags := binary.LittleEndian.Uint32(chunk[16:20])
	stringsStart := uint64(binary.LittleEndian.Uint32(chunk[20:24]))

	if uint64(stringCount)*4 > uint64(len(chunk)-hdrSize) {
		return nil, fmt.Errorf("string pool offsets exceed chunk bounds")
	}
	if stringsStart < uint64(hdrSize) || stringsStart > uint64(len(chunk)) {
		return nil, fmt.Errorf("string pool data start %d out of bounds (%d)", stringsStart, len(chunk))
	}

	isUTF8 := flags&axmlFlagUTF8 != 0
	out := make([]string, int(stringCount))
	for i := 0; i < int(stringCount); i++ {
		relOff := uint64(binary.LittleEndian.Uint32(chunk[hdrSize+i*4 : hdrSize+i*4+4]))
		off := stringsStart + relOff
		if off < stringsStart || off >= uint64(len(chunk)) {
			return nil, fmt.Errorf("string %d offset %d out of bounds", i, off)
		}
		var err error
		if isUTF8 {
			out[i], err = decodeAXMLUTF8(chunk[int(off):])
		} else {
			out[i], err = decodeAXMLUTF16(chunk[int(off):])
		}
		if err != nil {
			return nil, fmt.Errorf("decode string %d: %w", i, err)
		}
	}
	return out, nil
}

func decodeAXMLUTF8(b []byte) (string, error) {
	// First length is UTF-16 code unit count (1 or 2 bytes), followed by UTF-8 byte length (1 or 2 bytes).
	_, n1, err := readAXMLUTF8Len(b)
	if err != nil {
		return "", err
	}
	byteLen, n2, err := readAXMLUTF8Len(b[n1:])
	if err != nil {
		return "", err
	}
	start := n1 + n2
	if start+byteLen > len(b) {
		return "", fmt.Errorf("UTF-8 string exceeds pool bounds")
	}
	return string(b[start : start+byteLen]), nil
}

func readAXMLUTF8Len(b []byte) (val, consumed int, err error) {
	if len(b) < 1 {
		return 0, 0, fmt.Errorf("truncated UTF-8 string length")
	}
	if b[0]&0x80 != 0 {
		if len(b) < 2 {
			return 0, 0, fmt.Errorf("truncated 2-byte UTF-8 string length")
		}
		return (int(b[0]&0x7f) << 8) | int(b[1]), 2, nil
	}
	return int(b[0]), 1, nil
}

func decodeAXMLUTF16(b []byte) (string, error) {
	if len(b) < 2 {
		return "", fmt.Errorf("truncated UTF-16 string length")
	}
	first := binary.LittleEndian.Uint16(b[0:2])
	off := 2
	charLen := int(first)
	if first&0x8000 != 0 {
		if len(b) < 4 {
			return "", fmt.Errorf("truncated 4-byte UTF-16 string length")
		}
		second := binary.LittleEndian.Uint16(b[2:4])
		charLen = (int(first&0x7fff) << 16) | int(second)
		off = 4
	}
	if charLen < 0 || charLen > (len(b)-off)/2 {
		return "", fmt.Errorf("UTF-16 string exceeds pool bounds")
	}
	u16 := make([]uint16, charLen)
	for i := 0; i < charLen; i++ {
		u16[i] = binary.LittleEndian.Uint16(b[off+i*2 : off+i*2+2])
	}
	return string(utf16.Decode(u16)), nil
}

func axmlString(pool []string, idx uint32) (string, error) {
	if uint64(idx) >= uint64(len(pool)) {
		return "", fmt.Errorf("string index %d out of range (%d)", idx, len(pool))
	}
	return pool[int(idx)], nil
}

func parseAXMLAttrs(ext []byte, attrStart, attrSize, attrCount int, pool []string, resIDs []uint32) ([]axmlAttr, error) {
	if attrCount == 0 {
		return nil, nil
	}
	if attrSize < 20 || attrStart < 0 || attrStart+attrCount*attrSize > len(ext) {
		return nil, fmt.Errorf("attribute table out of bounds (start=%d size=%d count=%d len=%d)", attrStart, attrSize, attrCount, len(ext))
	}
	attrs := make([]axmlAttr, 0, attrCount)
	for i := 0; i < attrCount; i++ {
		rec := ext[attrStart+i*attrSize : attrStart+i*attrSize+attrSize]
		nsIdx := binary.LittleEndian.Uint32(rec[0:4])
		nameIdx := binary.LittleEndian.Uint32(rec[4:8])
		rawIdx := binary.LittleEndian.Uint32(rec[8:12])
		dataType := rec[15]
		dataVal := binary.LittleEndian.Uint32(rec[16:20])

		var ns string
		if nsIdx != 0xFFFFFFFF {
			var err error
			ns, err = axmlString(pool, nsIdx)
			if err != nil {
				return nil, fmt.Errorf("attribute namespace index: %w", err)
			}
		}
		name, err := axmlString(pool, nameIdx)
		if err != nil {
			return nil, fmt.Errorf("attribute name index: %w", err)
		}
		var resID uint32
		if uint64(nameIdx) < uint64(len(resIDs)) {
			resID = resIDs[int(nameIdx)]
		}
		a := axmlAttr{
			ns:       ns,
			name:     name,
			resID:    resID,
			dataType: dataType,
			data:     dataVal,
		}
		if rawIdx != 0xFFFFFFFF {
			s, err := axmlString(pool, rawIdx)
			if err != nil {
				return nil, fmt.Errorf("attribute raw value index: %w", err)
			}
			a.strVal, a.hasStr = s, true
		} else if dataType == axmlTypeString {
			s, err := axmlString(pool, dataVal)
			if err != nil {
				return nil, fmt.Errorf("attribute string data index: %w", err)
			}
			a.strVal, a.hasStr = s, true
		}
		attrs = append(attrs, a)
	}
	return attrs, nil
}

func runAPKDecompile(ctx context.Context, ws *Workspace, runner sandbox.Runner, in *APKDecompileInput) (string, error) {
	if ws == nil {
		return "", fmt.Errorf("no workspace configured")
	}
	toolMode, err := normalizeAPKDecompileTool(in.Tool)
	if err != nil {
		return "", err
	}
	loc, err := resolveAPKInput(ws, in.Path)
	if err != nil {
		return "", err
	}
	if st, statErr := os.Stat(loc.hostPath); statErr == nil && st.IsDir() {
		return "", fmt.Errorf("%s is a directory, expected an APK file", loc.sandboxPath)
	}

	outHostDir, err := ws.resolve(firstNonEmpty(in.OutDir, apkDefaultOutDir))
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(outHostDir, 0o755); err != nil {
		return "", err
	}
	outRel, err := filepath.Rel(ws.Root, outHostDir)
	if err != nil {
		return "", err
	}
	outSandboxDir := sandbox.WorkspaceMount
	if outRel != "." {
		outSandboxDir = path.Join(sandbox.WorkspaceMount, filepath.ToSlash(outRel))
	}

	if runner == nil {
		return apkJSON(map[string]any{
			"success": false,
			"tool":    toolMode,
			"apk":     loc.sandboxPath,
			"out_dir": outSandboxDir,
			"error":   "no sandbox executor configured",
		}), nil
	}

	secs := in.TimeoutSecs
	if secs <= 0 {
		secs = apkDefaultTimeout
	}
	if secs > apkMaxTimeout {
		secs = apkMaxTimeout
	}
	deadline := time.Now().Add(time.Duration(secs) * time.Second)

	javaDir := path.Join(outSandboxDir, "java")
	smaliDir := path.Join(outSandboxDir, "smali")

	type step struct {
		name string
		cmd  string
	}
	var steps []step
	if toolMode == "jadx" || toolMode == "both" {
		steps = append(steps, step{
			name: "jadx",
			cmd:  fmt.Sprintf(`JAVA_OPTS="-Xmx2g" jadx --no-debug-info --show-bad-code -d %s %s`, shellQuote(javaDir), shellQuote(loc.sandboxPath)),
		})
	}
	if toolMode == "apktool" || toolMode == "both" {
		steps = append(steps, step{
			name: "apktool",
			cmd:  fmt.Sprintf(`JAVA_OPTS="-Xmx2g" apktool d -f -o %s %s`, shellQuote(smaliDir), shellQuote(loc.sandboxPath)),
		})
	}

	var combined strings.Builder
	for i, s := range steps {
		rem := time.Until(deadline)
		if rem <= 0 {
			rem = time.Second
		}
		res, execErr := runner.Exec(ctx, s.cmd, rem)
		if out := strings.TrimSpace(res.Output); out != "" {
			if combined.Len() > 0 {
				combined.WriteString("\n")
			}
			if len(steps) > 1 {
				combined.WriteString("[" + s.name + "]\n")
			}
			combined.WriteString(out)
		}
		if i > 0 && combined.Len() > apkMaxOutputTail*2 {
			// Keep bounded while multi-step runs concatenate logs.
			s := apkOutputTail(combined.String(), apkMaxOutputTail)
			combined.Reset()
			combined.WriteString(s)
		}

		if apkBinaryMissing(res, execErr) {
			errMsg := fmt.Sprintf("%s is not installed in the sandbox image", s.name)
			if res.ExitCode != 0 {
				errMsg = fmt.Sprintf("%s exited with status %d (binary not found)", s.name, res.ExitCode)
			}
			return apkJSON(map[string]any{
				"success":     false,
				"tool":        toolMode,
				"apk":         loc.sandboxPath,
				"out_dir":     outSandboxDir,
				"error":       errMsg,
				"hint":        apkMissingBinaryHint,
				"output_tail": apkOutputTail(combined.String(), apkMaxOutputTail),
			}), nil
		}
		if res.TimedOut {
			return apkJSON(map[string]any{
				"success":     false,
				"tool":        toolMode,
				"apk":         loc.sandboxPath,
				"out_dir":     outSandboxDir,
				"error":       fmt.Sprintf("%s timed out after %ds", s.name, secs),
				"output_tail": apkOutputTail(combined.String(), apkMaxOutputTail),
			}), nil
		}
		if execErr != nil {
			return apkJSON(map[string]any{
				"success":     false,
				"tool":        toolMode,
				"apk":         loc.sandboxPath,
				"out_dir":     outSandboxDir,
				"error":       fmt.Sprintf("%s failed: %v", s.name, execErr),
				"output_tail": apkOutputTail(combined.String(), apkMaxOutputTail),
			}), nil
		}
		if res.ExitCode != 0 {
			return apkJSON(map[string]any{
				"success":     false,
				"tool":        toolMode,
				"apk":         loc.sandboxPath,
				"out_dir":     outSandboxDir,
				"error":       fmt.Sprintf("%s exited with status %d", s.name, res.ExitCode),
				"output_tail": apkOutputTail(combined.String(), apkMaxOutputTail),
			}), nil
		}
	}

	out := map[string]any{
		"success":     true,
		"tool":        toolMode,
		"apk":         loc.sandboxPath,
		"out_dir":     outSandboxDir,
		"output_tail": apkOutputTail(combined.String(), apkMaxOutputTail),
	}
	if toolMode == "jadx" || toolMode == "both" {
		out["java_dir"] = javaDir
	}
	if toolMode == "apktool" || toolMode == "both" {
		out["smali_dir"] = smaliDir
	}
	return apkJSON(out), nil
}

func normalizeAPKDecompileTool(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "jadx":
		return "jadx", nil
	case "apktool":
		return "apktool", nil
	case "both":
		return "both", nil
	}
	return "", fmt.Errorf(`tool must be "jadx", "apktool", or "both", got %q`, raw)
}

func apkBinaryMissing(res sandbox.Result, err error) bool {
	if res.ExitCode == 127 || errors.Is(err, exec.ErrNotFound) {
		return true
	}
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "not found") {
		return true
	}
	return strings.Contains(strings.ToLower(res.Output), "not found")
}

func apkOutputTail(s string, maxBytes int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxBytes {
		return s
	}
	start := len(s) - maxBytes
	for start < len(s) && !utf8.RuneStart(s[start]) {
		start++
	}
	return "...[truncated]\n" + s[start:]
}

func apkJSON(v any) string {
	data, _ := json.MarshalIndent(v, "", "  ")
	return string(data)
}
