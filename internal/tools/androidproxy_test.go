package tools

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// TestMain keeps every test in this package off the real ~/.parrier pin; the
// pin-specific tests point it at their own temp home (isolateCaPin).
func TestMain(m *testing.M) {
	home, err := os.MkdirTemp("", "parrier-ca-pin-home-")
	if err != nil {
		panic(err)
	}
	caPinHome = func() (string, error) { return home, nil }
	code := m.Run()
	os.RemoveAll(home)
	os.Exit(code)
}

// isolateCaPin gives one test its own home so the pin file starts empty.
func isolateCaPin(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	prev := caPinHome
	caPinHome = func() (string, error) { return home, nil }
	t.Cleanup(func() { caPinHome = prev })
	return home
}

// caPEMsha256Hex is the CA's identity, the same digest the pin records.
func caPEMsha256Hex(pem string) string {
	sum := sha256.Sum256([]byte(pem))
	return fmt.Sprintf("%x", sum)
}

// Two real self-signed certs and the filenames Android's store looks them up
// by, taken from `openssl x509 -subject_hash_old` (see androidCAHashName):
//
//	a: C=US (PrintableString), O/CN=Caido (UTF8String)
//	b: double spaces and mixed case in O/OU/CN
//
// The old hash is MD5 over the raw DER subject, so b hashes as-is: if the
// implementation started canonicalizing, b's expected hash would change.
const (
	testCaidoCA = `-----BEGIN CERTIFICATE-----
MIIDOzCCAiOgAwIBAgIUcFY653yx6wfjYplUJWWgkDfjBZkwDQYJKoZIhvcNAQEL
BQAwLTELMAkGA1UEBhMCVVMxDjAMBgNVBAoMBUNhaWRvMQ4wDAYDVQQDDAVDYWlk
bzAeFw0yNjEwMzExOTI0MjNaFw0zNjEwMjgxOTI0MjNaMC0xCzAJBgNVBAYTAlVT
MQ4wDAYDVQQKDAVDYWlkbzEOMAwGA1UEAwwFQ2FpZG8wggEiMA0GCSqGSIb3DQEB
AQUAA4IBDwAwggEKAoIBAQC8mZgrnq5gZnGQPYKJA72nWdz9YwAxT8ayegQdtn46
BYis2r90Kx42Zy6x6cI4SDiLi52aUALkDuzcJlm0RUZF9U/F2/RO4uDyy7WqT1Qt
rci64qXIV2Ya4FE4cPqyelMTaWI2bMguWEvKoI2HxLS6gPtrTTEMANAFmI4Xnx8o
ucbAgMAH4VGRn3duaca6S32ScKkX4oAL/qqY8XwjjtkhFVRmyCzhmenmtglBA9P/
t7hOiYs9tzkjSqcmcz2uDK6c4uEy5uBs47RZz8CDTHHRmAeW9w/Kps5uoYYGAccp
NXQxWz5qM4a4I9OOmofJqaEHpd6iAVVVw8qowAQC1a7PAgMBAAGjUzBRMB0GA1Ud
DgQWBBSgySSXNl0/AVDXfd+UPBKerX9eGTAfBgNVHSMEGDAWgBSgySSXNl0/AVDX
fd+UPBKerX9eGTAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQC1
VR1VUGPc8dRAQKCm2AHRZM84HhVsyVPRxF+RdcbviT7kV1TDTf2KFUkqtWWO4D9T
hAytrPiOojY8dnI63zcX+q2u8ui+1oVCD4d8eAKYj6+1Z6qp8tobc+hoQBiidU4n
g8yZLkIxOiR+9OyUKmBkHLL0k5Pz4gE5dwyUvWe7aAl37K3xc/orHiU5cbdl1q7I
v8YXhDiY4S6BOsv6FbHelf2HgNAB0kznuGlLRJgrZNCq5w6+882b9oPxFbCFit+Q
TAFcglZKbZ9PP7mVSe17sjSTm9UloLMgoKtnDIdz/GYtxCHiWaI42TPTHVJ7blp1
MqCEGqneLTHM/EKa72Bx
-----END CERTIFICATE-----
`
	testCaidoCAHashName = "a1a0f989.0"

	testSpacedCert = `-----BEGIN CERTIFICATE-----
MIIDoTCCAomgAwIBAgIUEPwNbqhxmCmIoeTC9P2XO16qO/gwDQYJKoZIhvcNAQEL
BQAwYDELMAkGA1UEBhMCVVMxCzAJBgNVBAgMAkNBMRQwEgYDVQQKDAtBQ01FICBD
T1JQLjERMA8GA1UECwwIU2VjIFRlYW0xGzAZBgNVBAMMElRlc3QgIFdlYnNpdGUg
IENBIDAeFw0yNjEwMzExOTI0MjNaFw0zNjEwMjgxOTI0MjNaMGAxCzAJBgNVBAYT
AlVTMQswCQYDVQQIDAJDQTEUMBIGA1UECgwLQUNNRSAgQ09SUC4xETAPBgNVBAsM
CFNlYyBUZWFtMRswGQYDVQQDDBJUZXN0ICBXZWJzaXRlICBDQSAwggEiMA0GCSqG
SIb3DQEBAQUAA4IBDwAwggEKAoIBAQCvOjsPL49OXQL3RyXbPnZ811HhpECOr/fE
D+lWiAitkWcqLW/yrmex93LVHH8EdvzOicQGVtB2fSx+4Fa1IP96JzFxA6+jxXAY
6ua9nleSoOdNfyGGPy0u+vrfAoNxYX8KuUHPTXyBP/LIE8dm78et27cGzIAFiBV6
tce6cRV4TaDRHGac+7yc9fuK+iluEmtmK5epDItHyPidvNz3BLIc+gjr3vZju9xr
NWTkBfzZT1kubAgXrdJFgFoP4no5JHpENBI1u4UlWCy5tpfhq8xg7UbPkH/diBIF
DpCykBLDdMGefu9o9G8YPFUq/+Qbhv2c4xdvQEtrHXP8fUfsfoLtAgMBAAGjUzBR
MB0GA1UdDgQWBBQqSEngeeHrwbZMxEbe2Oy/NouCmTAfBgNVHSMEGDAWgBQqSEng
eeHrwbZMxEbe2Oy/NouCmTAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUA
A4IBAQBRhPxi8OTtBDWEK4mT8j4hROq1V2iV4mwhAOmFrKQidX+O9EfOnIpac2pj
i4ajQCXQ7Nbogqc4uCfqgt53v6qItLSMQEwIgmX1Ju//K+rv/KutR+IwfwU+U6Kt
F5Mi29V7Z5qmYSzPQid3iIaTzxrjQWuJ4wMcZ0V1gcDsKcR7vrhrBiBLzixNDwVX
S0wDVe5W1nE0nO6s5i6WRRAC3UQ+YBJzD/sQ/SjG3aK8A77gjr5yRLDGmevvt5nl
qJfluJ88wM9zhNg7cqQu+Ie4DoqtpUXT1YLlUS5YXbZbdgawaTZHMVR/Ptj8DZFj
FTcNAggoEOO6f+65i87FuO0DHoDT
-----END CERTIFICATE-----
`
	testSpacedCertHashName = "d03d163c.0"
)

// fakeProxyADB is a scripted android.Runner: every call is recorded and answered
// by reply.
type fakeProxyADB struct {
	calls [][]string
	reply func(args []string) (string, error)
}

func (f *fakeProxyADB) run(_ context.Context, _ string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, args)
	// Default healthy device; individual tests can override transport failures.
	if hasArgs(args, "get-state") {
		return []byte("device\n"), nil
	}
	if hasArgs(args, "devices", "-l") {
		return []byte("List of devices attached\nemulator-5554\tdevice\n"), nil
	}
	if hasArgs(args, "getprop", "sys.boot_completed") {
		return []byte("1\n"), nil
	}
	out, err := f.reply(args)
	return []byte(out), err
}

func (f *fakeProxyADB) find(match func(args []string) bool) []string {
	for _, call := range f.calls {
		if match(call) {
			return call
		}
	}
	return nil
}

func hasArgs(args []string, want ...string) bool {
	joined := strings.Join(args, " ")
	return strings.Contains(joined, strings.Join(want, " "))
}

// caServer serves the CA the way Caido does, on /ca.crt.
func caServer(t *testing.T) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ca.crt" {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(testCaidoCA))
	}))
	t.Cleanup(server.Close)
	return server
}

func TestSetupAndroidProxyWiresReverseProxyCAAndVerify(t *testing.T) {
	isolateCaPin(t)
	server := caServer(t)
	adb := &fakeProxyADB{reply: func(args []string) (string, error) {
		switch {
		case hasArgs(args, "get-serialno"):
			return "emulator-5554\n", nil
		case hasArgs(args, "shell", "sha256sum"):
			// The install copies the pushed bytes verbatim, so the read-back is
			// the fetched hash.
			return caPEMsha256Hex(testCaidoCA) + "  /system/etc/security/cacerts/" + testCaidoCAHashName + "\n", nil
		case hasArgs(args, "shell", "curl"):
			return "200", nil
		case hasArgs(args, "push"):
			// The pushed file must be the CA we fetched.
			data, err := os.ReadFile(args[len(args)-2])
			if err != nil {
				t.Fatalf("pushed file unreadable: %v", err)
			}
			if string(data) != testCaidoCA {
				t.Fatalf("pushed file is not the fetched CA: %q", string(data))
			}
			return "", nil
		}
		return "", nil
	}}

	report, err := SetupAndroidProxy(context.Background(), AndroidProxyOptions{
		ADB: "adb", CaidoURL: server.URL, Runner: adb.run, Client: server.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !report.Success || !report.ProxySet || !report.CAInstalled {
		t.Fatalf("report=%+v", report)
	}
	if report.Device != "emulator-5554" {
		t.Fatalf("device=%q", report.Device)
	}
	if report.ListenPort != 8080 || report.CaidoPort == 0 {
		t.Fatalf("ports listen=%d caido=%d", report.ListenPort, report.CaidoPort)
	}
	if report.CAHashName != testCaidoCAHashName {
		t.Fatalf("hash name=%q want %q", report.CAHashName, testCaidoCAHashName)
	}
	if report.Verify.Status != "ok" || report.Verify.HTTPCode != "200" {
		t.Fatalf("verify=%+v", report.Verify)
	}
	// The installed cert is read back off the device and matches what Caido
	// served; the pin is adopted on a machine's first run and silent after.
	wantSHA := caPEMsha256Hex(testCaidoCA)
	if report.CAFetchedSHA256 != wantSHA || report.CAInstalledSHA256 != wantSHA || !report.CAMatch {
		t.Fatalf("hash verify fetched=%q installed=%q match=%v",
			report.CAFetchedSHA256, report.CAInstalledSHA256, report.CAMatch)
	}
	if report.CAPin != "adopted" || report.CAPinNotice != "" {
		t.Fatalf("pin=%q notice=%q want a silent first adoption", report.CAPin, report.CAPinNotice)
	}
	verifyCA := adb.find(func(a []string) bool { return hasArgs(a, "shell", "sha256sum") })
	if verifyCA == nil || !hasArgs(verifyCA, "sha256sum", "/system/etc/security/cacerts/"+testCaidoCAHashName) {
		t.Fatalf("ca_verify args=%v", verifyCA)
	}

	// adb reverse device:8080 -> host:<caido port>.
	if call := adb.find(func(a []string) bool { return hasArgs(a, "reverse", "tcp:8080") }); call == nil {
		t.Fatalf("no reverse call: %v", adb.calls)
	} else if !hasArgs(call, "-s", "emulator-5554", "reverse", "tcp:8080", "tcp:"+strconv.Itoa(report.CaidoPort)) {
		t.Fatalf("reverse args=%v", call)
	}
	// Device global proxy points at the reversed port.
	if call := adb.find(func(a []string) bool { return hasArgs(a, "settings", "put") }); call == nil {
		t.Fatalf("no settings call: %v", adb.calls)
	} else if !hasArgs(call, "put", "global", "http_proxy", "127.0.0.1:8080") {
		t.Fatalf("settings args=%v", call)
	}
	// CA push lands on the device staging path.
	if call := adb.find(func(a []string) bool { return hasArgs(a, "push") }); call == nil {
		t.Fatalf("no push call: %v", adb.calls)
	} else if call[len(call)-1] != deviceCAPath {
		t.Fatalf("push target=%q want %q", call[len(call)-1], deviceCAPath)
	}
	// The install script runs as root with the hash as a positional argument,
	// never interpolated into the script body.
	install := adb.find(func(a []string) bool { return hasArgs(a, "su 0 sh -c") })
	if install == nil {
		t.Fatalf("no root install call: %v", adb.calls)
	}
	cmd := install[len(install)-1]
	if !strings.HasPrefix(cmd, "su 0 sh -c '") || !strings.HasSuffix(cmd, "sh a1a0f989") {
		t.Fatalf("install command=%q", cmd)
	}
	if !strings.Contains(strings.SplitN(cmd, "sh a1a0f989", 2)[0], "$1.0") {
		t.Fatalf("install script does not install $1.0: %q", cmd)
	}
	// Caido proved alive (its CA fetched) BEFORE the device was pointed at
	// the proxy — the contamination guard.
	if step := stepInReport(report, "caido_alive"); step == nil || !step.OK {
		t.Fatalf("caido_alive step missing: %+v", report.Steps)
	}
	// Verify goes through the proxy explicitly.
	verify := adb.find(func(a []string) bool {
		return hasArgs(a, "curl") && strings.Contains(strings.Join(a, " "), "https://example.com")
	})
	if verify == nil || !hasArgs(verify, "curl", "-s", "-x", "127.0.0.1:8080") {
		t.Fatalf("verify args=%v", verify)
	}
}

func TestSetupAndroidProxyReportsVerifyFailureHonestly(t *testing.T) {
	server := caServer(t)
	adb := &fakeProxyADB{reply: func(args []string) (string, error) {
		if hasArgs(args, "shell", "curl") {
			return "502", nil
		}
		return "", nil
	}}
	report, err := SetupAndroidProxy(context.Background(), AndroidProxyOptions{
		ADB: "adb", Device: "emulator-5554", CaidoURL: server.URL,
		Runner: adb.run, Client: server.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Success {
		t.Fatalf("a failed verify must not report success: %+v", report)
	}
	if report.Verify.Status != "failed" || report.Verify.Reason == "" || report.Verify.HTTPCode != "502" {
		t.Fatalf("verify=%+v", report.Verify)
	}
	// A failed verify rolls the wiring back: the device must not stay pointed
	// at a broken capture path (every app offline until someone notices).
	if report.ProxySet {
		t.Fatalf("a failed verify must clear the device proxy: %+v", report)
	}
	hasRollback := false
	for _, step := range report.Steps {
		if step.Step == "rollback" && step.OK {
			hasRollback = true
		}
	}
	if !hasRollback {
		t.Fatalf("no rollback step after failed verify: %+v", report.Steps)
	}
	// The wiring itself still happened and is reported as such.
	if !report.CAInstalled {
		t.Fatalf("report=%+v", report)
	}
}

func TestSetupAndroidProxyWithoutCurlIsUnverifiedNotFailed(t *testing.T) {
	server := caServer(t)
	adb := &fakeProxyADB{reply: func(args []string) (string, error) {
		if hasArgs(args, "shell", "curl") {
			return "", errors.New("adb shell curl: exit status 127: /system/bin/sh: curl: not found")
		}
		return "", nil
	}}
	report, err := SetupAndroidProxy(context.Background(), AndroidProxyOptions{
		ADB: "adb", CaidoURL: server.URL, Runner: adb.run, Client: server.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Verify.Status != "skipped" {
		t.Fatalf("verify=%+v", report.Verify)
	}
	if !report.Success {
		t.Fatalf("a missing device curl must not sink reverse+proxy: %+v", report)
	}
}

func TestSetupAndroidProxyCaidoUnreachable(t *testing.T) {
	server := caServer(t)
	closed := server.URL
	server.Close() // nothing is listening there any more
	adb := &fakeProxyADB{reply: func([]string) (string, error) { return "200", nil }}
	report, err := SetupAndroidProxy(context.Background(), AndroidProxyOptions{
		ADB: "adb", CaidoURL: closed, Runner: adb.run,
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.CAInstalled || report.CAHashName != "" {
		t.Fatalf("report=%+v", report)
	}
	var detail string
	for _, step := range report.Steps {
		if step.Step == "ca_fetch" {
			detail = step.Detail
		}
	}
	if !strings.Contains(detail, "not reachable") {
		t.Fatalf("ca_fetch detail=%q", detail)
	}
	if !strings.Contains(report.Error, "not reachable") {
		t.Fatalf("report error=%q", report.Error)
	}
	for _, call := range adb.calls {
		if len(call) > 0 && call[len(call)-1] == "root" {
			t.Fatalf("proxy setup must not restart adbd with adb root: %v", call)
		}
	}
}

func TestTeardownAndroidProxyRemovesReverseAndProxy(t *testing.T) {
	adb := &fakeProxyADB{reply: func([]string) (string, error) { return "", nil }}
	report, err := SetupAndroidProxy(context.Background(), AndroidProxyOptions{
		ADB: "adb", Device: "emulator-5554", ListenPort: 8081, Teardown: true,
		Runner: adb.run, Client: caServer(t).Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !report.Success {
		t.Fatalf("report=%+v", report)
	}
	if call := adb.find(func(a []string) bool { return hasArgs(a, "reverse", "--remove") }); call == nil {
		t.Fatalf("no reverse --remove call: %v", adb.calls)
	} else if !hasArgs(call, "--remove", "tcp:8081") {
		t.Fatalf("reverse args=%v", call)
	}
	if call := adb.find(func(a []string) bool { return hasArgs(a, "settings", "delete") }); call == nil {
		t.Fatalf("no settings delete call: %v", adb.calls)
	} else if !hasArgs(call, "delete", "global", "http_proxy") {
		t.Fatalf("settings args=%v", call)
	}
	// The legacy per-field proxy settings must be cleared too: leaving them
	// behind keeps the device proxied even with http_proxy null (the field
	// Android's own proxy dialog writes).
	for _, key := range []string{"global_http_proxy_host", "global_http_proxy_port"} {
		if call := adb.find(func(a []string) bool { return hasArgs(a, "delete", "global", key) }); call == nil {
			t.Fatalf("missing legacy clear %s: %v", key, adb.calls)
		}
	}
	// Teardown pushes no cert, curls nothing through adb, and never restarts
	// adbd just to remove the cert (su is sufficient).
	for _, call := range adb.calls {
		if hasArgs(call, "push") || hasArgs(call, "curl") || (len(call) > 0 && call[len(call)-1] == "root") {
			t.Fatalf("teardown ran a setup/disruptive step: %v", adb.calls)
		}
	}
}

func TestAndroidCAHashNameMatchesOpenSSLSubjectHashOld(t *testing.T) {
	for _, tc := range []struct{ name, pem, want string }{
		{"caido", testCaidoCA, testCaidoCAHashName},
		{"spaced", testSpacedCert, testSpacedCertHashName},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert, err := parseCACertificate([]byte(tc.pem))
			if err != nil {
				t.Fatal(err)
			}
			got, err := androidCAHashName(cert)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("hash name=%q want %q (openssl x509 -subject_hash_old + \".0\")", got, tc.want)
			}
		})
	}
}

func TestCaidoPort(t *testing.T) {
	for _, tc := range []struct {
		url  string
		want int
		bad  bool
	}{
		{url: "http://127.0.0.1:48080", want: 48080},
		{url: "http://127.0.0.1:48080/", want: 48080},
		{url: "https://caido.internal", want: 443},
		{url: "http://caido.internal", want: 80},
		{url: "", want: 48080},
		{url: "not a url", bad: true},
	} {
		t.Run(tc.url, func(t *testing.T) {
			got, err := caidoPort(tc.url)
			if tc.bad {
				if err == nil {
					t.Fatalf("want an error for %q, got port %d", tc.url, got)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("port=%d err=%v want %d", got, err, tc.want)
			}
		})
	}
}

func TestNewAndroidProxyToolsDisabledAndEnabled(t *testing.T) {
	off, err := newAndroidProxyTools(AndroidProxyConfig{})
	if err != nil || len(off) != 0 {
		t.Fatalf("disabled tools=%v err=%v", off, err)
	}
	on, err := newAndroidProxyTools(AndroidProxyConfig{Enabled: true, CaidoURL: "http://127.0.0.1:48080"})
	if err != nil || len(on) != 1 {
		t.Fatalf("enabled tools=%v err=%v", on, err)
	}
	info, err := on[0].Info(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// The skill documents this exact name; a rename has to change both.
	if info.Name != "setup_android_proxy" {
		t.Fatalf("tool name=%q", info.Name)
	}
}

// The pin is an adoption record, not an enforcement: first run writes it, an
// unchanged CA stays silent, and a changed CA is reported and re-adopted.
func TestCaidoCAPinLifecycle(t *testing.T) {
	home := isolateCaPin(t)
	path := filepath.Join(home, caPinDir, caPinFile)

	status, sum := recordCaidoCAPin([]byte(testCaidoCA))
	if status != caPinAdopted || sum != caPEMsha256Hex(testCaidoCA) {
		t.Fatalf("first run: status=%q sum=%q want an adoption", status, sum)
	}
	pinned, err := os.ReadFile(path)
	if err != nil || strings.TrimSpace(string(pinned)) != sum {
		t.Fatalf("pin file=%q err=%v want %q", pinned, err, sum)
	}

	if status, sum = recordCaidoCAPin([]byte(testCaidoCA)); status != caPinMatched {
		t.Fatalf("second run: status=%q want a silent match", status)
	}

	status, sum = recordCaidoCAPin([]byte(testSpacedCert))
	if status != caPinChanged || sum != caPEMsha256Hex(testSpacedCert) {
		t.Fatalf("changed CA: status=%q sum=%q want a change", status, sum)
	}
	pinned, err = os.ReadFile(path)
	if err != nil || strings.TrimSpace(string(pinned)) != sum {
		t.Fatalf("pin not re-adopted: %q err=%v want %q", pinned, err, sum)
	}

	// Fail-open: no home means no pin, and the CA work carries on without it.
	caPinHome = func() (string, error) { return "", errors.New("no home") }
	if status, _ := recordCaidoCAPin([]byte(testCaidoCA)); status != caPinUnavailable {
		t.Fatalf("no home: status=%q want unavailable", status)
	}
}

// A cert on the device that is not what Caido served is reported with both
// hashes, and the capture path keeps working: ca_match=false is not a failure.
func TestSetupAndroidProxyReportsCAMismatch(t *testing.T) {
	isolateCaPin(t)
	server := caServer(t)
	const installed = "1111111111111111111111111111111111111111111111111111111111111111"
	adb := &fakeProxyADB{reply: func(args []string) (string, error) {
		switch {
		case hasArgs(args, "shell", "sha256sum"):
			return installed + "  /system/etc/security/cacerts/" + testCaidoCAHashName + "\n", nil
		case hasArgs(args, "shell", "curl"):
			return "200", nil
		}
		return "", nil
	}}
	report, err := SetupAndroidProxy(context.Background(), AndroidProxyOptions{
		ADB: "adb", CaidoURL: server.URL, Runner: adb.run, Client: server.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.CAMatch {
		t.Fatalf("mismatch reported as a match: %+v", report)
	}
	if report.CAFetchedSHA256 != caPEMsha256Hex(testCaidoCA) || report.CAInstalledSHA256 != installed {
		t.Fatalf("fetched=%q installed=%q", report.CAFetchedSHA256, report.CAInstalledSHA256)
	}
	if !report.Success || !report.CAInstalled {
		t.Fatalf("a hash mismatch must not undo a working install: %+v", report)
	}
	var verify *AndroidProxyStep
	for i := range report.Steps {
		if report.Steps[i].Step == "ca_verify" {
			verify = &report.Steps[i]
		}
	}
	if verify == nil || verify.OK {
		t.Fatalf("ca_verify step=%+v want an honest mismatch", verify)
	}
	// The JSON is the contract the model reads.
	data, _ := json.Marshal(report)
	for _, want := range []string{`"ca_fetched_sha256"`, `"ca_installed_sha256"`, `"ca_match":false`} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("result JSON missing %s: %s", want, data)
		}
	}
}

// A CA whose identity differs from the recorded pin reaches the caller as the
// loud notice, with the capture path still wired.
func TestSetupAndroidProxyNoticesChangedCA(t *testing.T) {
	isolateCaPin(t)
	// What this machine recorded on an earlier run was a different CA.
	if status, _ := recordCaidoCAPin([]byte(testSpacedCert)); status != caPinAdopted {
		t.Fatalf("pin seed status=%q", status)
	}
	server := caServer(t)
	adb := &fakeProxyADB{reply: func([]string) (string, error) { return "200", nil }}
	report, err := SetupAndroidProxy(context.Background(), AndroidProxyOptions{
		ADB: "adb", CaidoURL: server.URL, Runner: adb.run, Client: server.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.CAPin != caPinChanged || report.CAPinNotice != caPinChangedNotice {
		t.Fatalf("pin=%q notice=%q want a loud change", report.CAPin, report.CAPinNotice)
	}
	if !report.CAInstalled {
		t.Fatalf("a changed pin must not stop the install: %+v", report)
	}
}

func TestSetupAndroidProxyDeviceFallsBackToEnv(t *testing.T) {
	isolateCaPin(t)
	server := caServer(t)
	t.Setenv("PARRIER_ANDROID_DEVICE", "emulator-5556")

	adb := &fakeProxyADB{reply: func(args []string) (string, error) {
		switch {
		case hasArgs(args, "shell", "sha256sum"):
			return caPEMsha256Hex(testCaidoCA) + "  /system/etc/security/cacerts/" + testCaidoCAHashName + "\n", nil
		case hasArgs(args, "shell", "curl"):
			return "200", nil
		}
		return "", nil
	}}

	report, err := SetupAndroidProxy(context.Background(), AndroidProxyOptions{
		ADB: "adb", CaidoURL: server.URL, Runner: adb.run, Client: server.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !report.Success || report.Device != "emulator-5556" {
		t.Fatalf("report=%+v, want device=emulator-5556", report)
	}
	if call := adb.find(func(a []string) bool { return hasArgs(a, "devices", "-l") }); call != nil {
		t.Fatalf("must not probe devices -l when PARRIER_ANDROID_DEVICE is set: %v", call)
	}
	if call := adb.find(func(a []string) bool { return hasArgs(a, "reverse", "tcp:8080") }); call == nil || !hasArgs(call, "-s", "emulator-5556") {
		t.Fatalf("reverse did not target PARRIER_ANDROID_DEVICE: %v", call)
	}

	// Tool wrapper runSetupAndroidProxy also respects PARRIER_ANDROID_DEVICE on both success and failure.
	out := runSetupAndroidProxy(context.Background(), AndroidProxyConfig{
		Enabled: true, ADB: "adb", CaidoURL: server.URL, Runner: adb.run, Client: server.Client(),
	}, &SetupAndroidProxyInput{})
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("result is not JSON: %v\n%s", err, out)
	}
	if doc["success"] != true || doc["device"] != "emulator-5556" {
		t.Fatalf("runSetupAndroidProxy doc=%v", doc)
	}

	errOut := runSetupAndroidProxy(context.Background(), AndroidProxyConfig{
		Enabled: true, ADB: "adb", CaidoURL: "not a url", Runner: adb.run, Client: server.Client(),
	}, &SetupAndroidProxyInput{})
	var errDoc map[string]any
	if err := json.Unmarshal([]byte(errOut), &errDoc); err != nil {
		t.Fatalf("error result is not JSON: %v\n%s", err, errOut)
	}
	if errDoc["success"] != false || errDoc["device"] != "emulator-5556" {
		t.Fatalf("runSetupAndroidProxy error doc=%v", errDoc)
	}

	// Explicit device overrides PARRIER_ANDROID_DEVICE.
	explicitReport, err := SetupAndroidProxy(context.Background(), AndroidProxyOptions{
		ADB: "adb", Device: "emulator-5554", CaidoURL: server.URL, Runner: adb.run, Client: server.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if explicitReport.Device != "emulator-5554" {
		t.Fatalf("explicit device=%q want emulator-5554", explicitReport.Device)
	}
}

func TestSetupAndroidProxyCAInstallScriptSupportsApexConscrypt(t *testing.T) {
	isolateCaPin(t)
	server := caServer(t)
	adb := &fakeProxyADB{reply: func(args []string) (string, error) {
		switch {
		case hasArgs(args, "shell", "curl"):
			return "200", nil
		case hasArgs(args, "shell", "sha256sum"):
			return caPEMsha256Hex(testCaidoCA) + "  /system/etc/security/cacerts/" + testCaidoCAHashName + "\n", nil
		}
		return "", nil
	}}
	if _, err := SetupAndroidProxy(context.Background(), AndroidProxyOptions{
		ADB: "adb", Device: "emulator-5554", CaidoURL: server.URL, Runner: adb.run, Client: server.Client(),
	}); err != nil {
		t.Fatal(err)
	}
	install := adb.find(func(a []string) bool { return hasArgs(a, "su 0 sh -c") })
	if install == nil {
		t.Fatalf("no root install call: %v", adb.calls)
	}
	cmd := install[len(install)-1]
	for _, want := range []string{
		"/system/etc/security/cacerts",
		"/apex/com.android.conscrypt/cacerts",
		"if [ -d $A ]",
		"mount -t tmpfs tmpfs $A",
		"$A/$1.0",
		"chown root:root $A/*",
		"chmod 644 $A/*",
		"chcon",
		"command -v nsenter",
		"command -v pidof",
		"zygote",
		"zygote64",
		"nsenter --mount=/proc/$pid/ns/mnt",
		"|| true",
	} {
		if !strings.Contains(cmd, want) {
			t.Fatalf("install command missing %q:\n%s", want, cmd)
		}
	}
	if runtime.GOOS != "windows" {
		if out, err := exec.Command("sh", "-n", "-c", androidCAInstallScript).CombinedOutput(); err != nil {
			t.Fatalf("sh -n failed: %v\n%s", err, out)
		}
	}
}
