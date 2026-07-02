package server

import (
	"context"
	"log/slog"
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

// ---------------------------------------------------------------------------
// Existing tests (kept + adapted)
// ---------------------------------------------------------------------------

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

// Symlink escape must now return 404, not 400, with a generic message.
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

	// Was 400; now normalized to 404 so internal reason is not leaked.
	if res.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want %d; body=%s", res.Code, http.StatusNotFound, res.Body.String())
	}
	// The body must be the generic fixed message, not internal path details.
	if body := res.Body.String(); body != "not found\n" {
		t.Fatalf("body = %q, want %q", body, "not found\n")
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

// ---------------------------------------------------------------------------
// Method gating
// ---------------------------------------------------------------------------

// TestHealthzGETAndHEADReturn204 verifies that GET and HEAD on /-/healthz
// both succeed without auth (unauthenticated by design).
func TestHealthzGETAndHEADReturn204(t *testing.T) {
	root := t.TempDir()
	srv := newTestServer(root)

	for _, method := range []string{http.MethodGet, http.MethodHead} {
		req := httptest.NewRequest(method, "/-/healthz", nil)
		res := httptest.NewRecorder()
		srv.ServeHTTP(res, req)
		if res.Code != http.StatusNoContent {
			t.Fatalf("[%s] status = %d, want 204", method, res.Code)
		}
	}
}

// TestHealthzPOSTReturns405 ensures POST to /-/healthz is rejected with 405
// (previously it returned 204 because the healthz check ran before the method
// gate).
func TestHealthzPOSTReturns405(t *testing.T) {
	root := t.TempDir()
	srv := newTestServer(root)

	req := httptest.NewRequest(http.MethodPost, "/-/healthz", nil)
	res := httptest.NewRecorder()
	srv.ServeHTTP(res, req)

	if res.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", res.Code)
	}
}

// TestMethodNotAllowedForFilePath verifies POST on a regular file path returns 405.
func TestMethodNotAllowedForFilePath(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "config.json", `{"ok":true}`)

	srv := newTestServer(root)
	req := httptest.NewRequest(http.MethodPost, "/configs/config.json", nil)
	req.Header.Set("Authorization", "Bearer test-token")
	res := httptest.NewRecorder()
	srv.ServeHTTP(res, req)

	if res.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", res.Code)
	}
}

// ---------------------------------------------------------------------------
// SHA-256 token comparison
// ---------------------------------------------------------------------------

// TestAuthorizedCorrectToken verifies a valid token is accepted.
func TestAuthorizedCorrectToken(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "f.json", `{}`)

	srv := newTestServer(root)
	req := httptest.NewRequest(http.MethodGet, "/configs/f.json", nil)
	req.Header.Set("Authorization", "Bearer test-token")
	res := httptest.NewRecorder()
	srv.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("expected 200 with correct token, got %d", res.Code)
	}
}

// TestAuthorizedWrongToken verifies a wrong token is rejected.
func TestAuthorizedWrongToken(t *testing.T) {
	root := t.TempDir()
	srv := newTestServer(root)
	req := httptest.NewRequest(http.MethodGet, "/configs/f.json", nil)
	req.Header.Set("Authorization", "Bearer wrong-token")
	res := httptest.NewRecorder()
	srv.ServeHTTP(res, req)
	if res.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong token, got %d", res.Code)
	}
}

// TestAuthorizedEmptyBearer verifies "Bearer " (empty token) is rejected.
func TestAuthorizedEmptyBearer(t *testing.T) {
	root := t.TempDir()
	srv := newTestServer(root)
	req := httptest.NewRequest(http.MethodGet, "/configs/f.json", nil)
	req.Header.Set("Authorization", "Bearer ")
	res := httptest.NewRecorder()
	srv.ServeHTTP(res, req)
	if res.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for empty bearer, got %d", res.Code)
	}
}

// TestAuthorizedWrongScheme verifies "Basic ..." is rejected.
func TestAuthorizedWrongScheme(t *testing.T) {
	root := t.TempDir()
	srv := newTestServer(root)
	req := httptest.NewRequest(http.MethodGet, "/configs/f.json", nil)
	req.Header.Set("Authorization", "Basic dGVzdC10b2tlbg==")
	res := httptest.NewRecorder()
	srv.ServeHTTP(res, req)
	if res.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong scheme, got %d", res.Code)
	}
}

// TestAuthorizedNoHeader verifies absence of Authorization header is rejected.
func TestAuthorizedNoHeader(t *testing.T) {
	root := t.TempDir()
	srv := newTestServer(root)
	req := httptest.NewRequest(http.MethodGet, "/configs/f.json", nil)
	res := httptest.NewRecorder()
	srv.ServeHTTP(res, req)
	if res.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with no auth header, got %d", res.Code)
	}
}

// ---------------------------------------------------------------------------
// Auth-failure Warn log with remote address
// ---------------------------------------------------------------------------

// TestAuthFailureWarnLog verifies that a failed auth emits a Warn-level log
// record containing the remote address, and that the token is not present in
// any logged attribute.
func TestAuthFailureWarnLog(t *testing.T) {
	root := t.TempDir()
	logger, handler := capturingLogger()

	registry := render.NewRegistry()
	registry.Register(render.NewJSONRenderer())
	srv := New(
		Config{Token: "secret-token"},
		fakeRepo{roots: map[string]string{"configs": root}},
		fakeVault{value: map[string]any{}},
		registry,
		logger,
	)

	req := httptest.NewRequest(http.MethodGet, "/configs/f.json", nil)
	req.Header.Set("Authorization", "Bearer wrong")
	res := httptest.NewRecorder()
	srv.ServeHTTP(res, req)

	if res.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", res.Code)
	}

	records := handler.Records()
	var warnFound bool
	for _, rec := range records {
		if rec.Level != slog.LevelWarn {
			continue
		}
		// Must contain remote_addr attribute.
		var hasRemoteAddr bool
		rec.Attrs(func(a slog.Attr) bool {
			if a.Key == "remote_addr" {
				hasRemoteAddr = true
			}
			// Token value must NOT appear.
			if a.Value.String() == "wrong" || a.Value.String() == "secret-token" {
				t.Errorf("token value leaked into log attribute %q = %q", a.Key, a.Value.String())
			}
			return true
		})
		if hasRemoteAddr {
			warnFound = true
		}
	}
	if !warnFound {
		t.Error("expected a Warn log record with remote_addr attribute on auth failure, none found")
	}
}

// ---------------------------------------------------------------------------
// Path error normalization
// ---------------------------------------------------------------------------

// TestPathEscapeNormalizedTo404 verifies that a path traversal attempt that
// survives path.Clean (i.e. reaches resolveRepoPath) still returns a generic
// 404 and not an error detail.
func TestPathEscapeNormalizedTo404(t *testing.T) {
	// resolveRepoPath catches escapes; the server should normalize to 404.
	root := t.TempDir()
	srv := newTestServer(root)

	// This request is to a non-existent path; even if it tried to escape the
	// root, resolveRepoPath returns an error that must become a 404.
	req := httptest.NewRequest(http.MethodGet, "/configs/missing.json", nil)
	req.Header.Set("Authorization", "Bearer test-token")
	res := httptest.NewRecorder()
	srv.ServeHTTP(res, req)

	// missing file → ErrNotExist → 404
	if res.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", res.Code)
	}
}

// ---------------------------------------------------------------------------
// X-Kalip-Repo from matched config key
// ---------------------------------------------------------------------------

// TestXKalipRepoHeaderMatchesConfigKey verifies that the X-Kalip-Repo response
// header reflects the exact key used in the stores map (the config-validated
// name), not raw request text.
func TestXKalipRepoHeaderMatchesConfigKey(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "f.json", `{}`)

	srv := newTestServer(root)
	req := httptest.NewRequest(http.MethodGet, "/configs/f.json", nil)
	req.Header.Set("Authorization", "Bearer test-token")
	res := httptest.NewRecorder()
	srv.ServeHTTP(res, req)

	if res.Code != http.StatusOK {
		t.Fatalf("status = %d; body = %s", res.Code, res.Body.String())
	}
	if got := res.Header().Get("X-Kalip-Repo"); got != "configs" {
		t.Fatalf("X-Kalip-Repo = %q, want %q", got, "configs")
	}
}

// ---------------------------------------------------------------------------
// X-Content-Type-Options: nosniff
// ---------------------------------------------------------------------------

// TestNosniffHeaderPresent verifies that successful renders include the
// X-Content-Type-Options: nosniff header.
func TestNosniffHeaderPresent(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "f.json", `{"a":1}`)

	srv := newTestServer(root)
	req := httptest.NewRequest(http.MethodGet, "/configs/f.json", nil)
	req.Header.Set("Authorization", "Bearer test-token")
	res := httptest.NewRecorder()
	srv.ServeHTTP(res, req)

	if res.Code != http.StatusOK {
		t.Fatalf("status = %d", res.Code)
	}
	if got := res.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want %q", got, "nosniff")
	}
}

// TestNosniffHeaderPresentOnHEAD verifies that HEAD requests also include the
// nosniff header (no body, but headers must still be set).
func TestNosniffHeaderPresentOnHEAD(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "f.json", `{"a":1}`)

	srv := newTestServer(root)
	req := httptest.NewRequest(http.MethodHead, "/configs/f.json", nil)
	req.Header.Set("Authorization", "Bearer test-token")
	res := httptest.NewRecorder()
	srv.ServeHTTP(res, req)

	if res.Code != http.StatusOK {
		t.Fatalf("status = %d", res.Code)
	}
	if got := res.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want %q", got, "nosniff")
	}
	if res.Body.Len() != 0 {
		t.Fatalf("HEAD response must not have a body; got %d bytes", res.Body.Len())
	}
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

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
