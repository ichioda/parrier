package tools

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cloudwego/eino/components/tool"
)

func captchaTestConfig(t *testing.T, key string, srv *httptest.Server) CaptchaConfig {
	t.Helper()
	cfg := CaptchaConfig{
		APIKey:       key,
		Client:       &http.Client{Timeout: 5 * time.Second},
		pollInterval: 5 * time.Millisecond,
	}
	if srv != nil {
		cfg.BaseURL = srv.URL
	}
	return cfg
}

type captchaFake struct {
	mu         sync.Mutex
	createTask map[string]any
	createErr  string
	polls      int
	alwaysProc bool
}

func (f *captchaFake) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("bad request body: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if key, _ := body["clientKey"].(string); key != "k" {
			_ = json.NewEncoder(w).Encode(map[string]any{"errorId": 1, "errorCode": "ERROR_KEY_DOES_NOT_EXIST"})
			return
		}
		switch r.URL.Path {
		case "/createTask":
			f.mu.Lock()
			f.createTask, _ = body["task"].(map[string]any)
			code := f.createErr
			f.mu.Unlock()
			if code != "" {
				_ = json.NewEncoder(w).Encode(map[string]any{"errorId": 1, "errorCode": code, "errorDescription": "boom"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"errorId": 0, "taskId": 7654321})
		case "/getTaskResult":
			f.mu.Lock()
			f.polls++
			n := f.polls
			always := f.alwaysProc
			f.mu.Unlock()
			if always || n <= 2 {
				_ = json.NewEncoder(w).Encode(map[string]any{"errorId": 0, "status": "processing"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"errorId": 0, "status": "ready", "cost": 0.0003,
				"solution": map[string]any{"gRecaptchaResponse": "tok"},
			})
		case "/getBalance":
			_ = json.NewEncoder(w).Encode(map[string]any{"errorId": 0, "balance": 345.678})
		default:
			t.Errorf("unexpected path: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}
}

func captchaRun(t *testing.T, tl tool.InvokableTool, args string) string {
	t.Helper()
	out, err := tl.InvokableRun(context.Background(), args)
	if err != nil {
		t.Fatalf("run error: %v", err)
	}
	return out
}

func TestCaptchaSolvePollsUntilReady(t *testing.T) {
	fake := &captchaFake{}
	srv := httptest.NewServer(fake.handler(t))
	defer srv.Close()
	tl, err := newCaptchaSolveTool(captchaTestConfig(t, "k", srv))
	if err != nil {
		t.Fatal(err)
	}
	out := captchaRun(t, tl, `{"task_type":"RecaptchaV2Task","website_url":"https://example.com","website_key":"6Lc","extra":{"userAgent":"UA"},"wait_secs":30}`)
	for _, want := range []string{
		`"success": true`, `"task_id": 7654321`, `"cost": 0.0003`,
		`"gRecaptchaResponse": "tok"`, `"status": "ready"`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("output missing %s:\n%s", want, out)
		}
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.polls != 3 {
		t.Fatalf("polls=%d, want 3", fake.polls)
	}
	task := fake.createTask
	if task["type"] != "RecaptchaV2Task" || task["websiteURL"] != "https://example.com" || task["websiteKey"] != "6Lc" || task["userAgent"] != "UA" {
		t.Fatalf("task not mapped/merged: %#v", task)
	}
}

func TestCaptchaSolveCreateError(t *testing.T) {
	fake := &captchaFake{createErr: "ERROR_KEY_DOES_NOT_EXIST"}
	srv := httptest.NewServer(fake.handler(t))
	defer srv.Close()
	tl, err := newCaptchaSolveTool(captchaTestConfig(t, "k", srv))
	if err != nil {
		t.Fatal(err)
	}
	out := captchaRun(t, tl, `{"task_type":"RecaptchaV2Task","website_url":"https://example.com","website_key":"6Lc"}`)
	if !strings.Contains(out, `"success": false`) || !strings.Contains(out, "ERROR_KEY_DOES_NOT_EXIST") {
		t.Fatalf("expected provider error surfaced:\n%s", out)
	}
}

func TestCaptchaSolveTimeout(t *testing.T) {
	fake := &captchaFake{alwaysProc: true}
	srv := httptest.NewServer(fake.handler(t))
	defer srv.Close()
	tl, err := newCaptchaSolveTool(captchaTestConfig(t, "k", srv))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	out := captchaRun(t, tl, `{"task_type":"RecaptchaV2Task","website_url":"https://example.com","website_key":"6Lc","wait_secs":1}`)
	if !strings.Contains(out, `"success": false`) || !strings.Contains(out, "not solved within") {
		t.Fatalf("expected timeout error:\n%s", out)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("timeout took %s, wait_secs clamp not respected", elapsed)
	}
}

func TestCaptchaNotConfigured(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("provider must not be called without a key")
	}))
	defer srv.Close()
	cfg := captchaTestConfig(t, "", srv)
	cfg.APIKey = ""
	cfg.getenv = func(string) string { return "" }
	for name, build := range map[string]func() (tool.InvokableTool, error){
		"solve":   func() (tool.InvokableTool, error) { return newCaptchaSolveTool(cfg) },
		"balance": func() (tool.InvokableTool, error) { return newCaptchaBalanceTool(cfg) },
	} {
		tl, err := build()
		if err != nil {
			t.Fatal(err)
		}
		out := captchaRun(t, tl, `{"task_type":"RecaptchaV2Task"}`)
		if !strings.Contains(out, `"success": false`) || !strings.Contains(out, "PARRIER_CAPTCHA_KEY") {
			t.Fatalf("%s output missing not-configured guidance:\n%s", name, out)
		}
	}
}

func TestCaptchaBalance(t *testing.T) {
	fake := &captchaFake{}
	srv := httptest.NewServer(fake.handler(t))
	defer srv.Close()
	tl, err := newCaptchaBalanceTool(captchaTestConfig(t, "k", srv))
	if err != nil {
		t.Fatal(err)
	}
	out := captchaRun(t, tl, `{}`)
	for _, want := range []string{`"success": true`, `"balance": 345.678`, srv.URL} {
		if !strings.Contains(out, want) {
			t.Fatalf("output missing %s:\n%s", want, out)
		}
	}
}

func TestCaptchaSolveRequiresTaskType(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("provider must not be called without task_type")
	}))
	defer srv.Close()
	tl, err := newCaptchaSolveTool(captchaTestConfig(t, "k", srv))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tl.InvokableRun(context.Background(), `{"website_url":"https://example.com"}`); err == nil {
		t.Fatal("expected error for missing task_type")
	}
}
