package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/carlos-sarmiento/kalip/internal/render"
)

type fakeRepo struct{ root string }

func (f fakeRepo) Sync(context.Context) (string, error) { return f.root, nil }

type fakeVault struct{ value any }

func (f fakeVault) Load(context.Context, string) (any, string, error) { return f.value, "", nil }

func TestServeHTTPRequiresBearerToken(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "config.json", `{"ok": true}`)

	srv := newTestServer(root)
	req := httptest.NewRequest(http.MethodGet, "/config.json", nil)
	res := httptest.NewRecorder()

	srv.ServeHTTP(res, req)

	if res.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", res.Code, http.StatusUnauthorized)
	}
}

func TestServeHTTPReturnsJSONFile(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "config.json", `{"ok": true}`)

	srv := newTestServer(root)
	req := httptest.NewRequest(http.MethodGet, "/config.json", nil)
	req.Header.Set("Authorization", "Bearer test-token")
	res := httptest.NewRecorder()

	srv.ServeHTTP(res, req)

	if res.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body=%s", res.Code, http.StatusOK, res.Body.String())
	}
	if got := res.Header().Get("X-Kalip-Renderer"); got != "json" {
		t.Fatalf("renderer = %q, want json", got)
	}
	if got := res.Body.String(); got != `{"ok": true}` {
		t.Fatalf("body = %q", got)
	}
}

func TestCleanRequestPath(t *testing.T) {
	tests := map[string]string{
		"/env/prod/app.jsonnet": "env/prod/app.jsonnet",
		"/env%20one/app.json":   "env one/app.json",
		"/a/../b.json":          "b.json",
	}

	for rawURL, want := range tests {
		req := httptest.NewRequest(http.MethodGet, rawURL, nil)
		got, err := cleanRequestPath(req.URL)
		if err != nil {
			t.Fatalf("cleanRequestPath(%q) error: %v", rawURL, err)
		}
		if got != want {
			t.Fatalf("cleanRequestPath(%q) = %q, want %q", rawURL, got, want)
		}
	}
}

func newTestServer(root string) *Server {
	registry := render.NewRegistry()
	registry.Register(render.NewJSONRenderer())
	return New(Config{Token: "test-token"}, fakeRepo{root: root}, fakeVault{value: map[string]any{}}, registry, discardLogger())
}

func writeTestFile(t *testing.T, root, relPath, content string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
