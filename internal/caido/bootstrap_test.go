package caido

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// bootstrapServer answers the four GraphQL steps Bootstrap drives. selectErr makes
// selectProject report an error, the case where a fresh Caido cannot take a project.
func bootstrapServer(t *testing.T, selectErr bool) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Query string `json:"query"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode: %v", err)
		}
		q := req.Query
		switch {
		case strings.Contains(q, "loginAsGuest"):
			_, _ = w.Write([]byte(`{"data":{"loginAsGuest":{"token":{"accessToken":"guest"}}}}`))
		case strings.Contains(q, "createProject"):
			_, _ = w.Write([]byte(`{"data":{"createProject":{"project":{"id":"p-new"},"error":null}}}`))
		case strings.Contains(q, "selectProject"):
			if selectErr {
				_, _ = w.Write([]byte(`{"data":{"selectProject":{"error":{"__typename":"PermissionDeniedUserError"}}}}`))
				return
			}
			_, _ = w.Write([]byte(`{"data":{"selectProject":{"error":null}}}`))
		case strings.Contains(q, "projects {"):
			_, _ = w.Write([]byte(`{"data":{"projects":[]}}`))
		case strings.Contains(q, "currentProject"):
			_, _ = w.Write([]byte(`{"data":{"currentProject":null}}`))
		default:
			t.Errorf("unexpected query: %s", q)
		}
	}))
}

// A fresh Caido has no current project; Bootstrap creates and selects one.
func TestBootstrapCreatesAndSelectsProject(t *testing.T) {
	srv := bootstrapServer(t, false)
	defer srv.Close()
	client, err := New(Config{URL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Bootstrap(context.Background()); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	if !client.projectReady {
		t.Fatal("projectReady not set after bootstrap")
	}
}

// When Caido refuses to select a project, Bootstrap must fail rather than let the
// device be wired to a proxy that answers 500 on every request.
func TestBootstrapFailsWhenNoProjectSelected(t *testing.T) {
	srv := bootstrapServer(t, true)
	defer srv.Close()
	client, err := New(Config{URL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Bootstrap(context.Background()); err == nil {
		t.Fatal("Bootstrap succeeded with no project selected")
	}
}
