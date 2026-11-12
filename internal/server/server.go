package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/carlos-sarmiento/kalip/internal/pathsafe"
	"github.com/carlos-sarmiento/kalip/internal/render"
	"github.com/carlos-sarmiento/kalip/internal/repo"
	"github.com/carlos-sarmiento/kalip/internal/vault"
)

type Config struct {
	Token       string
	Credentials []Credential
}

type Credential struct {
	Token string
	Paths []string
}

type Server struct {
	cfg      Config
	repo     repo.Store
	vault    vault.Loader
	renderer *render.Registry
	logger   *slog.Logger
}

func New(cfg Config, repoStore repo.Store, vaultLoader vault.Loader, registry *render.Registry, logger *slog.Logger) *Server {
	return &Server{cfg: cfg, repo: repoStore, vault: vaultLoader, renderer: registry, logger: logger}
}

// kalipHeader marks every response Kalip itself produces, errors included, so
// clients can tell a Kalip answer (the same on every instance) from a reverse
// proxy error in front of an instance that is down (worth retrying elsewhere).
const kalipHeader = "X-Kalip"

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set(kalipHeader, "1")
	start := time.Now()
	status := http.StatusOK
	stale := false
	defer func() {
		s.logger.Info("request complete", "method", r.Method, "path", r.URL.Path, "status", status, "stale", stale, "duration", time.Since(start))
	}()

	// Method check is now above the healthz branch so POST/PUT to /-/healthz
	// correctly returns 405 instead of 204.
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		status = http.StatusMethodNotAllowed
		http.Error(w, "method not allowed", status)
		return
	}

	// /-/healthz is liveness only and stays 204 while the Git server is down,
	// so container health checks and the router keep serving instances that
	// can still answer from their last synced checkout. Sync health is
	// reported separately by /-/status.
	if r.URL.Path == "/-/healthz" {
		w.WriteHeader(http.StatusNoContent)
		status = http.StatusNoContent
		return
	}

	if r.URL.Path == "/-/status" {
		status = s.serveStatus(w, r)
		return
	}

	if r.URL.Path == openAPIPath {
		serveOpenAPI(w, r)
		return
	}

	repoName, relPath, err := cleanRequestPath(r.URL)
	if err != nil {
		status = http.StatusBadRequest
		http.Error(w, err.Error(), status)
		return
	}
	requestPath := "/" + repoName + "/" + relPath

	if !s.authorized(r, requestPath) {
		// Emit a distinct Warn-level log on auth failure including the
		// client remote address. The provided token is never logged.
		s.logger.Warn("auth failed", "remote_addr", r.RemoteAddr, "method", r.Method, "path", r.URL.Path)
		status = http.StatusUnauthorized
		http.Error(w, "unauthorized", status)
		return
	}

	renderer, err := s.renderer.Match(relPath)
	if err != nil {
		status = http.StatusUnsupportedMediaType
		http.Error(w, err.Error(), status)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	checkout, err := s.repo.Sync(ctx, repoName)
	if err != nil {
		var unknown repo.ErrUnknownRepository
		if errors.As(err, &unknown) {
			status = http.StatusNotFound
			http.Error(w, "unknown repository", status)
			return
		}
		status = http.StatusBadGateway
		http.Error(w, "failed to sync repo", status)
		s.logger.Error("repo sync failed", "repo", repoName, "error", err)
		return
	}
	repoRoot := checkout.Root
	stale = checkout.Stale

	absPath, err := resolveRepoPath(repoRoot, relPath)
	if err != nil {
		// Normalize ALL path-resolution failures (escape, symlink escape,
		// missing intermediate, bad encoding) to a generic 404 with a fixed
		// message; log the detailed reason server-side only.
		if errors.Is(err, os.ErrNotExist) {
			status = http.StatusNotFound
			http.Error(w, "not found", status)
			return
		}
		s.logger.Info("path resolution failed", "repo", repoName, "path", relPath, "error", err)
		status = http.StatusNotFound
		http.Error(w, "not found", status)
		return
	}
	if _, err := os.Stat(absPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			status = http.StatusNotFound
			http.Error(w, "not found", status)
			return
		}
		status = http.StatusInternalServerError
		http.Error(w, "failed to inspect requested file", status)
		return
	}

	vaultValue := any(map[string]any{})
	if renderer.NeedsVault() {
		var vaultPath string
		vaultValue, vaultPath, err = s.vault.Load(ctx, absPath)
		if err != nil {
			status = http.StatusInternalServerError
			http.Error(w, "failed to load vault", status)
			s.logger.Error("vault load failed", "repo", repoName, "path", relPath, "error", err)
			return
		}
		if vaultPath != "" {
			s.logger.Info("loaded vault", "repo", repoName, "request_path", relPath, "vault_path", vaultPath)
		}
	}

	var moduleSecrets render.ModuleSecretsLoader
	if loader, ok := s.vault.(render.ModuleSecretsLoader); ok {
		moduleSecrets = loader
	}
	var secretOverlays render.SecretOverlayLoader
	if loader, ok := s.vault.(render.SecretOverlayLoader); ok {
		secretOverlays = loader
	}
	resp, err := renderer.Render(ctx, render.Request{
		RepoRoot:       repoRoot,
		RelPath:        relPath,
		AbsPath:        absPath,
		Vault:          vaultValue,
		ModuleSecrets:  moduleSecrets,
		SecretOverlays: secretOverlays,
	})
	if err != nil {
		status = http.StatusInternalServerError
		http.Error(w, "failed to render file", status)
		s.logger.Error("render failed", "repo", repoName, "path", relPath, "renderer", renderer.Name(), "error", err)
		return
	}

	// Use repoName (the matched config/store key) for X-Kalip-Repo.
	// repoName is the exact key that Sync() looked up in the stores map, so it
	// is already equal to the configured key — not raw request text that could
	// diverge if validation were ever relaxed.
	// Set X-Content-Type-Options: nosniff to prevent browsers from
	// sniffing the content type.
	w.Header().Set("Content-Type", resp.ContentType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Kalip-Repo", repoName)
	w.Header().Set("X-Kalip-Renderer", renderer.Name())
	if stale {
		w.Header().Set("X-Kalip-Stale", "true")
	}
	if r.Method != http.MethodHead {
		_, _ = w.Write(resp.Body)
	}
}

type statusResponse struct {
	Status       string             `json:"status"`
	Repositories []repositoryStatus `json:"repositories"`
}

type repositoryStatus struct {
	Name               string     `json:"name"`
	State              repo.State `json:"state"`
	LastSuccessfulSync *time.Time `json:"lastSuccessfulSync"`
	LastAttempt        *time.Time `json:"lastAttempt"`
}

// serveStatus reports every repository's sync health without authentication,
// so monitors can poll it. It answers 200 when every repository is "ok" and
// 503 otherwise. It exposes only repository names, states, and times; never
// URLs or error details.
func (s *Server) serveStatus(w http.ResponseWriter, r *http.Request) int {
	resp := statusResponse{Status: "ok", Repositories: []repositoryStatus{}}
	for _, st := range s.repo.Status() {
		if st.State != repo.StateOK {
			resp.Status = "degraded"
		}
		resp.Repositories = append(resp.Repositories, repositoryStatus{
			Name:               st.Name,
			State:              st.State,
			LastSuccessfulSync: optionalTime(st.LastSuccess),
			LastAttempt:        optionalTime(st.LastAttempt),
		})
	}
	body, err := json.Marshal(resp)
	if err != nil {
		http.Error(w, "failed to encode status", http.StatusInternalServerError)
		return http.StatusInternalServerError
	}

	code := http.StatusOK
	if resp.Status != "ok" {
		code = http.StatusServiceUnavailable
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	if r.Method != http.MethodHead {
		_, _ = w.Write(append(body, '\n'))
	}
	return code
}

func optionalTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	utc := t.UTC()
	return &utc
}

// authorized checks the Bearer token using constant-time comparison of SHA-256
// digests so that neither token length nor byte values leak via timing.
//
// Both the provided and configured tokens are hashed with SHA-256 before
// comparison, ensuring ConstantTimeCompare operates on fixed-size 32-byte
// digests and neither the length nor the raw value of the configured secret
// leaks via timing.
func (s *Server) authorized(r *http.Request, requestPath string) bool {
	header := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if !strings.HasPrefix(header, prefix) {
		return false
	}
	provided := strings.TrimSpace(strings.TrimPrefix(header, prefix))
	if provided == "" {
		return false
	}
	if len(s.cfg.Credentials) == 0 {
		return tokensEqual(provided, s.cfg.Token)
	}
	for _, credential := range s.cfg.Credentials {
		if credentialAuthorizesPath(credential.Paths, requestPath) && tokensEqual(provided, credential.Token) {
			return true
		}
	}
	return false
}

func tokensEqual(provided, configured string) bool {
	providedHash := sha256.Sum256([]byte(provided))
	configuredHash := sha256.Sum256([]byte(configured))
	return subtle.ConstantTimeCompare(providedHash[:], configuredHash[:]) == 1
}

func credentialAuthorizesPath(scopes []string, requestPath string) bool {
	for _, scope := range scopes {
		if strings.HasSuffix(scope, "/") {
			if strings.HasPrefix(requestPath, scope) {
				return true
			}
			continue
		}
		if requestPath == scope {
			return true
		}
	}
	return false
}

// ConfigsPrefix is the canonical root for rendered files.
const ConfigsPrefix = "/configs/"

func cleanRequestPath(u *url.URL) (string, string, error) {
	decoded, err := url.PathUnescape(u.EscapedPath())
	if err != nil {
		return "", "", fmt.Errorf("invalid path encoding")
	}
	if decoded == "/" || decoded == "" {
		return "", "", fmt.Errorf("repository and file path are required")
	}
	cleaned := path.Clean("/" + decoded)
	if cleaned == "/" || strings.Contains(cleaned, "\x00") {
		return "", "", fmt.Errorf("invalid path")
	}

	// /configs/<repo>/<path> is the canonical form; /<repo>/<path> stays
	// supported while consumers migrate. "configs" is a reserved repository
	// name, so the prefix is never ambiguous, and both forms resolve (and are
	// authorized) as the same /<repo>/<path>.
	if rest, ok := strings.CutPrefix(cleaned, ConfigsPrefix); ok {
		cleaned = "/" + rest
	} else if cleaned == strings.TrimSuffix(ConfigsPrefix, "/") {
		return "", "", fmt.Errorf("repository and file path are required")
	}

	parts := strings.SplitN(strings.TrimPrefix(cleaned, "/"), "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" || parts[1] == "." {
		return "", "", fmt.Errorf("repository and file path are required")
	}

	return parts[0], parts[1], nil
}

func resolveRepoPath(repoRoot, relPath string) (string, error) {
	root, err := filepath.Abs(repoRoot)
	if err != nil {
		return "", fmt.Errorf("resolve repo root: %w", err)
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return "", fmt.Errorf("resolve repo root symlinks: %w", err)
	}
	candidate, err := filepath.Abs(filepath.Join(root, filepath.FromSlash(relPath)))
	if err != nil {
		return "", fmt.Errorf("resolve requested path: %w", err)
	}
	if !pathsafe.Within(root, candidate) {
		return "", fmt.Errorf("path escapes repo root")
	}
	candidate, err = filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", fmt.Errorf("resolve requested path symlinks: %w", err)
	}
	if !pathsafe.Within(root, candidate) {
		return "", fmt.Errorf("path escapes repo root")
	}
	return candidate, nil
}
