package frida

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func TestDriverFileEmbedded(t *testing.T) {
	path, err := driverPath()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	script := string(data)
	if !strings.Contains(script, "get_usb_device") || !strings.Contains(script, "--spawn") {
		t.Fatalf("driver.py is missing its control flow: %d bytes", len(script))
	}
}

func TestDecodeResultFlattensMessages(t *testing.T) {
	res, err := decode([]byte(`{"ok":true,"messages":[{"message":{"type":"send","payload":{"k":"v"}},"data_base64":"AA=="}]}`), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	msgs := res.DecodeMessages()
	if len(msgs) != 1 {
		t.Fatalf("messages=%+v", msgs)
	}
	if msgs[0].Type != "send" || string(msgs[0].Payload) != `{"k":"v"}` || msgs[0].DataBase64 != "AA==" {
		t.Fatalf("message=%+v", msgs[0])
	}
}

func TestDecodeFailureFallsBackToStderr(t *testing.T) {
	_, err := decode(nil, []byte("Traceback (most recent call last):\n  boom\n"), errors.New("exit status 1"))
	if err == nil || !strings.Contains(err.Error(), "Traceback") {
		t.Fatalf("err=%v", err)
	}
}

func TestClampWindow(t *testing.T) {
	if got := clampWindow(0); got != DefaultTimeout {
		t.Fatalf("window=%v", got)
	}
	if got := clampWindow(time.Hour); got != MaxTimeout {
		t.Fatalf("window=%v", got)
	}
}

// The images pip-install the host frida module; it must be the exact version
// of the frida-server EnsureFridaServer installs, or every spawn aborts.
func TestDockerfilesPinServerVersion(t *testing.T) {
	for _, path := range []string{"../../docker/Dockerfile", "../../containers/Dockerfile.lab"} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if want := "ARG FRIDA_VERSION=" + ServerVersion; !strings.Contains(string(data), want) {
			t.Errorf("%s does not pin %q", path, want)
		}
	}
}
