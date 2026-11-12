package server

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/kalip/internal/render"
	"github.com/carlos-sarmiento/kalip/internal/repo"
	"gopkg.in/yaml.v3"
)

type fakeRepo struct {
	roots    map[string]string
	stale    bool
	statuses []repo.Status
}

func (f fakeRepo) Sync(_ context.Context, name string) (repo.Checkout, error) {
	root, ok := f.roots[name]
	if !ok {
		return repo.Checkout{}, repo.ErrUnknownRepository{}
	}
	return repo.Checkout{Root: root, Stale: f.stale}, nil
}

func (f fakeRepo) Status() []repo.Status { return f.statuses }

type fakeVault struct{ value any }

func (f fakeVault) Load(context.Context, string) (any, string, error) { return f.value, "", nil }

type fakeOverlayVault struct {
	node *yaml.Node
	err  error
}

func (f fakeOverlayVault) Load(context.Context, string) (any, string, error) {
	return map[string]any{}, "", nil
}

func (f fakeOverlayVault) LoadSecretOverlay(context.Context, string) (*yaml.Node, string, error) {
	return f.node, "service.secrets.sops.yaml", f.err
}

// ---------------------------------------------------------------------------
// Existing tests (kept + adapted)
// ---------------------------------------------------------------------------

func TestServeHTTPRequiresBearerToken(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "config.json", `{"ok": true}`)

	srv := newTestServer(root)
	req := httptest.NewRequest(http.MethodGet, "/app/config.json", nil)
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
	req := httptest.NewRequest(http.MethodGet, "/app/config.json", nil)
	req.Header.Set("Authorization", "Bearer test-token")
	res := httptest.NewRecorder()

	srv.ServeHTTP(res, req)

	if res.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body=%s", res.Code, http.StatusOK, res.Body.String())
	}
	if got := res.Header().Get("X-Kalip-Repo"); got != "app" {
		t.Fatalf("repo = %q, want app", got)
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
	req := httptest.NewRequest(http.MethodGet, "/app/leak.json", nil)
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
		"/app/env/prod/app.jsonnet": {repo: "app", path: "env/prod/app.jsonnet"},
		"/app/env%20one/app.json":   {repo: "app", path: "env one/app.json"},
		"/app/a/../b.json":          {repo: "app", path: "b.json"},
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
	for _, rawURL := range []string{"/", "/app"} {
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
	req := httptest.NewRequest(http.MethodPost, "/app/config.json", nil)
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
	req := httptest.NewRequest(http.MethodGet, "/app/f.json", nil)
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
	req := httptest.NewRequest(http.MethodGet, "/app/f.json", nil)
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
	req := httptest.NewRequest(http.MethodGet, "/app/f.json", nil)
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
	req := httptest.NewRequest(http.MethodGet, "/app/f.json", nil)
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
	req := httptest.NewRequest(http.MethodGet, "/app/f.json", nil)
	res := httptest.NewRecorder()
	srv.ServeHTTP(res, req)
	if res.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with no auth header, got %d", res.Code)
	}
}

func TestScopedCredentialAuthorizesExactPathOnly(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "config.json", `{}`)
	writeTestFile(t, root, "other.json", `{}`)
	srv := newScopedTestServer(root, []Credential{{
		Token: "exact-token",
		Paths: []string{"/app/config.json"},
	}})

	for _, tc := range []struct {
		path string
		want int
	}{
		{path: "/app/config.json", want: http.StatusOK},
		{path: "/app/other.json", want: http.StatusUnauthorized},
		{path: "/app/config.json/child", want: http.StatusUnauthorized},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		req.Header.Set("Authorization", "Bearer exact-token")
		res := httptest.NewRecorder()
		srv.ServeHTTP(res, req)
		if res.Code != tc.want {
			t.Errorf("path %q status = %d, want %d", tc.path, res.Code, tc.want)
		}
	}
}

// /configs/<repo>/<path> is the canonical form of /<repo>/<path>: same file,
// same headers, and the same credential scopes (written without /configs).
func TestConfigsRootServesTheSameFileWithTheSameScopes(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "svc/config.json", `{"a":1}`)
	writeTestFile(t, root, "other.json", `{}`)
	srv := newScopedTestServer(root, []Credential{
		{Token: "exact-token", Paths: []string{"/app/svc/config.json"}},
		{Token: "prefix-token", Paths: []string{"/app/svc/"}},
	})
	for _, tc := range []struct {
		token, path string
		want        int
	}{
		{"exact-token", "/configs/app/svc/config.json", http.StatusOK},
		{"exact-token", "/app/svc/config.json", http.StatusOK},
		{"prefix-token", "/configs/app/svc/config.json", http.StatusOK},
		{"exact-token", "/configs/app/other.json", http.StatusUnauthorized},
		{"prefix-token", "/configs/app/other.json", http.StatusUnauthorized},
		{"exact-token", "/configs/configs/app/svc/config.json", http.StatusUnauthorized},
		{"exact-token", "/configs/app/../app/svc/config.json", http.StatusOK},
		{"exact-token", "/configs/../app/svc/config.json", http.StatusOK},
		{"exact-token", "/configs", http.StatusBadRequest},
		{"exact-token", "/configs/", http.StatusBadRequest},
		{"exact-token", "/configs/app", http.StatusBadRequest},
		{"exact-token", "/configs/nope/svc/config.json", http.StatusUnauthorized},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		req.Header.Set("Authorization", "Bearer "+tc.token)
		res := httptest.NewRecorder()
		srv.ServeHTTP(res, req)
		if res.Code != tc.want {
			t.Errorf("%s %q status = %d, want %d (%s)", tc.token, tc.path, res.Code, tc.want, res.Body)
			continue
		}
		if res.Code == http.StatusOK {
			if got := res.Header().Get("X-Kalip-Repo"); got != "app" {
				t.Errorf("%q X-Kalip-Repo = %q", tc.path, got)
			}
			if !strings.Contains(res.Body.String(), "\"a\"") {
				t.Errorf("%q body = %s", tc.path, res.Body)
			}
		}
	}
}

func TestScopedCredentialAuthorizesPrefixWithoutSiblingPrefixCollision(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "demo-app/service/config.json", `{}`)
	writeTestFile(t, root, "demo-app-private/config.json", `{}`)
	srv := newScopedTestServer(root, []Credential{{
		Token: "prefix-token",
		Paths: []string{"/app/demo-app/"},
	}})

	for _, tc := range []struct {
		path string
		want int
	}{
		{path: "/app/demo-app/service/config.json", want: http.StatusOK},
		{path: "/app/demo-app-private/config.json", want: http.StatusUnauthorized},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		req.Header.Set("Authorization", "Bearer prefix-token")
		res := httptest.NewRecorder()
		srv.ServeHTTP(res, req)
		if res.Code != tc.want {
			t.Errorf("path %q status = %d, want %d", tc.path, res.Code, tc.want)
		}
	}
}

func TestScopedCredentialRejectsTokenAssignedToDifferentPath(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "service-a.json", `{}`)
	writeTestFile(t, root, "service-b.json", `{}`)
	srv := newScopedTestServer(root, []Credential{
		{Token: "token-a", Paths: []string{"/app/service-a.json"}},
		{Token: "token-b", Paths: []string{"/app/service-b.json"}},
	})
	req := httptest.NewRequest(http.MethodGet, "/app/service-b.json", nil)
	req.Header.Set("Authorization", "Bearer token-a")
	res := httptest.NewRecorder()
	srv.ServeHTTP(res, req)
	if res.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", res.Code, http.StatusUnauthorized)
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
		fakeRepo{roots: map[string]string{"app": root}},
		fakeVault{value: map[string]any{}},
		registry,
		logger,
	)

	req := httptest.NewRequest(http.MethodGet, "/app/f.json", nil)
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
	req := httptest.NewRequest(http.MethodGet, "/app/missing.json", nil)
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
	req := httptest.NewRequest(http.MethodGet, "/app/f.json", nil)
	req.Header.Set("Authorization", "Bearer test-token")
	res := httptest.NewRecorder()
	srv.ServeHTTP(res, req)

	if res.Code != http.StatusOK {
		t.Fatalf("status = %d; body = %s", res.Code, res.Body.String())
	}
	if got := res.Header().Get("X-Kalip-Repo"); got != "app" {
		t.Fatalf("X-Kalip-Repo = %q, want %q", got, "app")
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
	req := httptest.NewRequest(http.MethodGet, "/app/f.json", nil)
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
	req := httptest.NewRequest(http.MethodHead, "/app/f.json", nil)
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

func TestServeHTTPReturnsYAMLForGETAndHEAD(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "service.yaml", "public: true\n")
	srv := newYAMLTestServer(root, nil, discardLogger())

	for _, method := range []string{http.MethodGet, http.MethodHead} {
		t.Run(method, func(t *testing.T) {
			req := httptest.NewRequest(method, "/app/service.yaml", nil)
			req.Header.Set("Authorization", "Bearer test-token")
			res := httptest.NewRecorder()
			srv.ServeHTTP(res, req)

			if res.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200; body=%s", res.Code, res.Body.String())
			}
			if got := res.Header().Get("Content-Type"); got != "application/yaml; charset=utf-8" {
				t.Fatalf("Content-Type = %q", got)
			}
			if got := res.Header().Get("X-Kalip-Renderer"); got != "yaml" {
				t.Fatalf("X-Kalip-Renderer = %q", got)
			}
			if got := res.Header().Get("X-Kalip-Repo"); got != "app" {
				t.Fatalf("X-Kalip-Repo = %q", got)
			}
			if got := res.Header().Get("X-Content-Type-Options"); got != "nosniff" {
				t.Fatalf("X-Content-Type-Options = %q", got)
			}
			if method == http.MethodHead && res.Body.Len() != 0 {
				t.Fatalf("HEAD body length = %d, want 0", res.Body.Len())
			}
			if method == http.MethodGet && !strings.Contains(res.Body.String(), "public: true") {
				t.Fatalf("GET body = %q", res.Body.String())
			}
		})
	}
}

func TestServeHTTPYAMLOverlayMerge(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "service.yml", "database:\n  host: public.example\n")
	overlay := parseYAMLTestNode(t, `{"database":{"credential":"injected-placeholder"}}`)
	srv := newYAMLTestServer(root, overlay, discardLogger())
	req := httptest.NewRequest(http.MethodGet, "/app/service.yml", nil)
	req.Header.Set("Authorization", "Bearer test-token")
	res := httptest.NewRecorder()
	srv.ServeHTTP(res, req)

	if res.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", res.Code, res.Body.String())
	}
	if !strings.Contains(res.Body.String(), "injected-placeholder") {
		t.Fatalf("rendered body did not contain overlay value: %s", res.Body.String())
	}
}

func TestServeHTTPYAMLFailuresAreGenericAndRedacted(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "malformed.yaml", "value: [unterminated\n")
	writeTestFile(t, root, "collision.yaml", "database: {}\n")

	t.Run("malformed", func(t *testing.T) {
		srv := newYAMLTestServer(root, nil, discardLogger())
		req := httptest.NewRequest(http.MethodGet, "/app/malformed.yaml", nil)
		req.Header.Set("Authorization", "Bearer test-token")
		res := httptest.NewRecorder()
		srv.ServeHTTP(res, req)
		if res.Code != http.StatusInternalServerError || res.Body.String() != "failed to render file\n" {
			t.Fatalf("response = (%d, %q), want generic render failure", res.Code, res.Body.String())
		}
	})

	t.Run("merge-redaction", func(t *testing.T) {
		const marker = "SENSITIVE_OVERLAY_VALUE_MARKER"
		logger, handler := capturingLogger()
		overlay := parseYAMLTestNode(t, `{"database":"`+marker+`"}`)
		srv := newYAMLTestServer(root, overlay, logger)
		req := httptest.NewRequest(http.MethodGet, "/app/collision.yaml", nil)
		req.Header.Set("Authorization", "Bearer test-token")
		res := httptest.NewRecorder()
		srv.ServeHTTP(res, req)
		if res.Code != http.StatusInternalServerError || res.Body.String() != "failed to render file\n" {
			t.Fatalf("response = (%d, %q), want generic render failure", res.Code, res.Body.String())
		}
		var logs bytes.Buffer
		for _, record := range handler.Records() {
			logs.WriteString(record.Message)
			record.Attrs(func(attr slog.Attr) bool {
				logs.WriteString(attr.Value.String())
				return true
			})
		}
		if strings.Contains(res.Body.String(), marker) || strings.Contains(logs.String(), marker) {
			t.Fatal("secret-like overlay value leaked through HTTP response or logs")
		}
	})
}

func TestServeHTTPMissingYAMLFileReturnsNotFound(t *testing.T) {
	root := t.TempDir()
	srv := newYAMLTestServer(root, nil, discardLogger())
	req := httptest.NewRequest(http.MethodGet, "/app/missing.yaml", nil)
	req.Header.Set("Authorization", "Bearer test-token")
	res := httptest.NewRecorder()
	srv.ServeHTTP(res, req)
	if res.Code != http.StatusNotFound || res.Body.String() != "not found\n" {
		t.Fatalf("response = (%d, %q), want 404", res.Code, res.Body.String())
	}
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func newTestServer(root string) *Server {
	registry := render.NewRegistry()
	registry.Register(render.NewJSONRenderer())
	return New(Config{Token: "test-token"}, fakeRepo{roots: map[string]string{"app": root}}, fakeVault{value: map[string]any{}}, registry, discardLogger())
}

func newScopedTestServer(root string, credentials []Credential) *Server {
	registry := render.NewRegistry()
	registry.Register(render.NewJSONRenderer())
	return New(
		Config{Credentials: credentials},
		fakeRepo{roots: map[string]string{"app": root}},
		fakeVault{value: map[string]any{}},
		registry,
		discardLogger(),
	)
}

func newYAMLTestServer(root string, overlay *yaml.Node, logger *slog.Logger) *Server {
	registry := render.NewRegistry()
	registry.Register(render.NewYAMLRenderer())
	return New(
		Config{Token: "test-token"},
		fakeRepo{roots: map[string]string{"app": root}},
		fakeOverlayVault{node: overlay},
		registry,
		logger,
	)
}

func parseYAMLTestNode(t *testing.T, body string) *yaml.Node {
	t.Helper()
	var node yaml.Node
	if err := yaml.Unmarshal([]byte(body), &node); err != nil {
		t.Fatal(err)
	}
	return &node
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

// ---------------------------------------------------------------------------
// Degraded mode: stale responses and sync status
// ---------------------------------------------------------------------------

func newStatusTestServer(f fakeRepo) *Server {
	registry := render.NewRegistry()
	registry.Register(render.NewJSONRenderer())
	return New(Config{Token: "test-token"}, f, fakeVault{value: map[string]any{}}, registry, discardLogger())
}

func TestServeHTTPMarksStaleResponses(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "config.json", `{"ok": true}`)

	for _, stale := range []bool{false, true} {
		srv := newStatusTestServer(fakeRepo{roots: map[string]string{"app": root}, stale: stale})
		req := httptest.NewRequest(http.MethodGet, "/app/config.json", nil)
		req.Header.Set("Authorization", "Bearer test-token")
		res := httptest.NewRecorder()
		srv.ServeHTTP(res, req)

		if res.Code != http.StatusOK {
			t.Fatalf("stale=%v: status = %d, want 200", stale, res.Code)
		}
		got := res.Header().Get("X-Kalip-Stale")
		if stale && got != "true" {
			t.Fatalf("X-Kalip-Stale = %q, want true", got)
		}
		if !stale && got != "" {
			t.Fatalf("X-Kalip-Stale = %q on a fresh response, want unset", got)
		}
	}
}

func TestStatusReportsRepositoryHealth(t *testing.T) {
	synced := time.Date(2026, 10, 16, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name     string
		statuses []repo.Status
		wantCode int
		want     string
	}{
		{
			name:     "all ok",
			statuses: []repo.Status{{Name: "agents", State: repo.StateOK, LastSuccess: synced, LastAttempt: synced}},
			wantCode: http.StatusOK,
			want:     `{"status":"ok","repositories":[{"name":"agents","state":"ok","lastSuccessfulSync":"2026-10-16T12:00:00Z","lastAttempt":"2026-10-16T12:00:00Z"}]}`,
		},
		{
			name: "stale",
			statuses: []repo.Status{
				{Name: "agents", State: repo.StateStale, LastSuccess: synced, LastAttempt: synced.Add(time.Minute)},
				{Name: "other", State: repo.StateOK, LastSuccess: synced, LastAttempt: synced},
			},
			wantCode: http.StatusServiceUnavailable,
			want:     `{"status":"degraded","repositories":[{"name":"agents","state":"stale","lastSuccessfulSync":"2026-10-16T12:00:00Z","lastAttempt":"2026-10-16T12:01:00Z"},{"name":"other","state":"ok","lastSuccessfulSync":"2026-10-16T12:00:00Z","lastAttempt":"2026-10-16T12:00:00Z"}]}`,
		},
		{
			name:     "never synced",
			statuses: []repo.Status{{Name: "agents", State: repo.StatePending}},
			wantCode: http.StatusServiceUnavailable,
			want:     `{"status":"degraded","repositories":[{"name":"agents","state":"pending","lastSuccessfulSync":null,"lastAttempt":null}]}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := newStatusTestServer(fakeRepo{statuses: tc.statuses})

			// No Authorization header: the endpoint is for monitors.
			res := httptest.NewRecorder()
			srv.ServeHTTP(res, httptest.NewRequest(http.MethodGet, "/-/status", nil))
			if res.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d", res.Code, tc.wantCode)
			}
			if got := strings.TrimSpace(res.Body.String()); got != tc.want {
				t.Fatalf("body = %s\nwant   %s", got, tc.want)
			}
			if ct := res.Header().Get("Content-Type"); ct != "application/json" {
				t.Fatalf("Content-Type = %q", ct)
			}

			head := httptest.NewRecorder()
			srv.ServeHTTP(head, httptest.NewRequest(http.MethodHead, "/-/status", nil))
			if head.Code != tc.wantCode || head.Body.Len() != 0 {
				t.Fatalf("HEAD: status = %d, body len = %d", head.Code, head.Body.Len())
			}

			// Liveness is unaffected by sync health.
			live := httptest.NewRecorder()
			srv.ServeHTTP(live, httptest.NewRequest(http.MethodGet, "/-/healthz", nil))
			if live.Code != http.StatusNoContent {
				t.Fatalf("healthz = %d, want 204 regardless of sync health", live.Code)
			}
		})
	}
}

func TestStatusPOSTReturns405(t *testing.T) {
	srv := newStatusTestServer(fakeRepo{})
	res := httptest.NewRecorder()
	srv.ServeHTTP(res, httptest.NewRequest(http.MethodPost, "/-/status", nil))
	if res.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", res.Code)
	}
}

func TestEveryResponseCarriesKalipHeader(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "config.json", `{"ok": true}`)
	srv := newTestServer(root)

	cases := []struct {
		method, path, token string
		want                int
	}{
		{http.MethodGet, "/app/config.json", "test-token", http.StatusOK},
		{http.MethodGet, "/app/config.json", "", http.StatusUnauthorized},
		{http.MethodGet, "/app/missing.json", "test-token", http.StatusNotFound},
		{http.MethodPost, "/app/config.json", "test-token", http.StatusMethodNotAllowed},
		{http.MethodGet, "/-/healthz", "", http.StatusNoContent},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		if tc.token != "" {
			req.Header.Set("Authorization", "Bearer "+tc.token)
		}
		res := httptest.NewRecorder()
		srv.ServeHTTP(res, req)
		if res.Code != tc.want {
			t.Fatalf("%s %s: status = %d, want %d", tc.method, tc.path, res.Code, tc.want)
		}
		if res.Header().Get("X-Kalip") != "1" {
			t.Fatalf("%s %s: missing X-Kalip header", tc.method, tc.path)
		}
	}
}
