package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/carlos-sarmiento/kalip/internal/render"
	"github.com/carlos-sarmiento/kalip/internal/repo"
)

type fakeRepo struct{ roots map[string]string }

func (f fakeRepo) Sync(_ context.Context, name string) (string, error) {
	root, ok := f.roots[name]
	if !ok {
		return "", repo.ErrUnknownRepository{}
	}
	return root, nil
}

type fakeVault struct{ value any }

func (f fakeVault) Load(context.Context, string) (any, string, error) { return f.value, "", nil }

func TestServeHTTPRequiresBearerToken(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "config.json", `{"ok": true}`)

	srv := newTestServer(root)
	req := httptest.NewRequest(http.MethodGet, "/configs/config.json", nil)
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
	req := httptest.NewRequest(http.MethodGet, "/configs/config.json", nil)
	req.Header.Set("Authorization", "Bearer test-token")
	res := httptest.NewRecorder()

	srv.ServeHTTP(res, req)

	if res.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body=%s", res.Code, http.StatusOK, res.Body.String())
	}
	if got := res.Header().Get("X-Kalip-Repo"); got != "configs" {
		t.Fatalf("repo = %q, want configs", got)
	}
	if got := res.Header().Get("X-Kalip-Renderer"); got != "json" {
		t.Fatalf("renderer = %q, want json", got)
	}
	if got := res.Body.String(); got != `{"ok": true}` {
		t.Fatalf("body = %q", got)
	}
}

func TestServeHTTPRejectsSymlinkEscape(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.json")
	if err := os.WriteFile(outside, []byte(`{"secret": true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "leak.json")); err != nil {
		t.Fatal(err)
	}

	srv := newTestServer(root)
	req := httptest.NewRequest(http.MethodGet, "/configs/leak.json", nil)
	req.Header.Set("Authorization", "Bearer test-token")
	res := httptest.NewRecorder()

	srv.ServeHTTP(res, req)

	if res.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d; body=%s", res.Code, http.StatusBadRequest, res.Body.String())
	}
}

func TestServeHTTPReturnsUnknownRepo(t *testing.T) {
	root := t.TempDir()
	srv := newTestServer(root)
	req := httptest.NewRequest(http.MethodGet, "/missing/config.json", nil)
	req.Header.Set("Authorization", "Bearer test-token")
	res := httptest.NewRecorder()

	srv.ServeHTTP(res, req)

	if res.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want %d", res.Code, http.StatusNotFound)
	}
}

func TestCleanRequestPath(t *testing.T) {
	tests := map[string]struct {
		repo string
		path string
	}{
		"/configs/env/prod/app.jsonnet": {repo: "configs", path: "env/prod/app.jsonnet"},
		"/configs/env%20one/app.json":   {repo: "configs", path: "env one/app.json"},
		"/configs/a/../b.json":          {repo: "configs", path: "b.json"},
	}

	for rawURL, want := range tests {
		req := httptest.NewRequest(http.MethodGet, rawURL, nil)
		gotRepo, gotPath, err := cleanRequestPath(req.URL)
		if err != nil {
			t.Fatalf("cleanRequestPath(%q) error: %v", rawURL, err)
		}
		if gotRepo != want.repo || gotPath != want.path {
			t.Fatalf("cleanRequestPath(%q) = %q, %q; want %q, %q", rawURL, gotRepo, gotPath, want.repo, want.path)
		}
	}
}

func TestCleanRequestPathRequiresRepoAndPath(t *testing.T) {
	for _, rawURL := range []string{"/", "/configs"} {
		req := httptest.NewRequest(http.MethodGet, rawURL, nil)
		if _, _, err := cleanRequestPath(req.URL); err == nil {
			t.Fatalf("cleanRequestPath(%q) expected error", rawURL)
		}
	}
}

func newTestServer(root string) *Server {
	registry := render.NewRegistry()
	registry.Register(render.NewJSONRenderer())
	return New(Config{Token: "test-token"}, fakeRepo{roots: map[string]string{"configs": root}}, fakeVault{value: map[string]any{}}, registry, discardLogger())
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
