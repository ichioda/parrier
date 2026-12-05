package tools

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFrodoToolsJSONAndSSE(t *testing.T) {
	t.Run("json response", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Method string `json:"method"`
				Params struct {
					Name      string         `json:"name"`
					Arguments map[string]any `json:"arguments"`
				} `json:"params"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode req: %v", err)
			}
			if req.Method != "tools/call" {
				t.Fatalf("method = %q, want tools/call", req.Method)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      1,
				"result": map[string]any{
					"content": []map[string]any{{
						"type": "text",
						"text": "tool=" + req.Params.Name + " ok",
					}},
				},
			})
		}))
		defer srv.Close()

		t.Setenv("PARRIER_FRODO_URL", srv.URL+"/mcp")
		toolsList, err := newFrodoTools(newFrodoManager(), nil)
		if err != nil {
			t.Fatalf("newFrodoTools: %v", err)
		}
		if len(toolsList) != 3 {
			t.Fatalf("len(toolsList) = %d, want 3", len(toolsList))
		}

		out, err := toolsList[0].InvokableRun(context.Background(), `{"query":"ssl pinning"}`)
		if err != nil || !strings.Contains(out, "tool=search_scripts ok") {
			t.Fatalf("frida_search out=%q err=%v", out, err)
		}
		out, err = toolsList[1].InvokableRun(context.Background(), `{"name":"Backtracer"}`)
		if err != nil || !strings.Contains(out, "tool=get_api_doc ok") {
			t.Fatalf("frida_api_doc out=%q err=%v", out, err)
		}
		out, err = toolsList[2].InvokableRun(context.Background(), `{"id":"abc123"}`)
		if err != nil || !strings.Contains(out, "tool=get_script ok") {
			t.Fatalf("frida_get_script out=%q err=%v", out, err)
		}
	})

	t.Run("sse response", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"sse-ok\"}]}}\n\n"))
		}))
		defer srv.Close()

		t.Setenv("PARRIER_FRODO_URL", srv.URL+"/mcp")
		toolsList, err := newFrodoTools(newFrodoManager(), nil)
		if err != nil {
			t.Fatalf("newFrodoTools: %v", err)
		}
		out, err := toolsList[1].InvokableRun(context.Background(), `{"name":"Interceptor"}`)
		if err != nil || out != "sse-ok" {
			t.Fatalf("sse out=%q err=%v", out, err)
		}
	})

	t.Run("disabled via env", func(t *testing.T) {
		t.Setenv("PARRIER_FRODO_URL", "off")
		toolsList, err := newFrodoTools(newFrodoManager(), nil)
		if err != nil {
			t.Fatalf("newFrodoTools: %v", err)
		}
		out, err := toolsList[0].InvokableRun(context.Background(), `{"query":"root"}`)
		if err != nil || !strings.Contains(out, `"success": false`) {
			t.Fatalf("disabled out=%q err=%v", out, err)
		}
	})
}

func TestLintAndPrepareFridaScript(t *testing.T) {
	t.Run("auto-prepends Java bridge import", func(t *testing.T) {
		got, err := lintAndPrepareFridaScript("", `Java.perform(function () { send(1); });`)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if !strings.HasPrefix(got, fridaJavaImport) {
			t.Fatalf("expected Java import prepended, got: %q", got)
		}
	})

	t.Run("rejects Backtrace typo", func(t *testing.T) {
		_, err := lintAndPrepareFridaScript("", `Thread.backtrace(this.context, Backtrace.ACCURATE);`)
		if err == nil || !strings.Contains(err.Error(), "Backtracer") {
			t.Fatalf("want Backtracer lint error, got %v", err)
		}
	})

	t.Run("rejects libc android_dlopen_ext", func(t *testing.T) {
		_, err := lintAndPrepareFridaScript("", `var p = libc.findExportByName("android_dlopen_ext");`)
		if err == nil || !strings.Contains(err.Error(), "libdl.so") {
			t.Fatalf("want libdl.so lint error, got %v", err)
		}
	})

	t.Run("rejects this.context in NativeCallback", func(t *testing.T) {
		_, err := lintAndPrepareFridaScript("", `new NativeCallback(function () { return Thread.backtrace(this.context, Backtracer.ACCURATE); }, "int", []);`)
		if err == nil || !strings.Contains(err.Error(), "this.context") {
			t.Fatalf("want NativeCallback this.context lint error, got %v", err)
		}
	})

	t.Run("valid script with bypass modes succeeds", func(t *testing.T) {
		got, err := lintAndPrepareFridaScript("bypass", `Java.perform(function () { send({ok: true}); });`)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if strings.Count(got, "frida-java-bridge") != 1 {
			t.Fatalf("expected exactly 1 frida-java-bridge import, got: %s", got)
		}
	})
}

func TestEnsureWritableFrodoDB(t *testing.T) {
	t.Run("writable source used directly", func(t *testing.T) {
		dir := t.TempDir()
		db := filepath.Join(dir, "frodo.db")
		if err := os.WriteFile(db, []byte("sqlite-bytes"), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := ensureWritableFrodoDB(db)
		if err != nil {
			t.Fatalf("ensureWritableFrodoDB: %v", err)
		}
		if got != db {
			t.Fatalf("got %q, want direct path %q", got, db)
		}
	})

	t.Run("read-only source copied to writable temp cache", func(t *testing.T) {
		srcDir := t.TempDir()
		src := filepath.Join(srcDir, "ro-frodo.db")
		if err := os.WriteFile(src, []byte("sqlite-ro-bytes"), 0o444); err != nil {
			t.Fatal(err)
		}
		tmpRoot := t.TempDir()
		t.Setenv("TMPDIR", tmpRoot)
		got, err := ensureWritableFrodoDB(src)
		if err != nil {
			t.Fatalf("ensureWritableFrodoDB: %v", err)
		}
		if got == src {
			t.Fatalf("expected cached copy path, got source %q", got)
		}
		if !strings.HasPrefix(got, tmpRoot) {
			t.Fatalf("expected cached path under %q, got %q", tmpRoot, got)
		}
		body, err := os.ReadFile(got)
		if err != nil || string(body) != "sqlite-ro-bytes" {
			t.Fatalf("cached contents=%q err=%v", string(body), err)
		}
		// Second call reuses the cached file when size+mtime match.
		got2, err := ensureWritableFrodoDB(src)
		if err != nil || got2 != got {
			t.Fatalf("second call got=%q want=%q err=%v", got2, got, err)
		}
	})
}
