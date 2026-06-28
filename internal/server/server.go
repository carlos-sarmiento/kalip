package server

import (
	"context"
	"crypto/subtle"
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

	"github.com/carlos-sarmiento/kalip/internal/render"
	"github.com/carlos-sarmiento/kalip/internal/repo"
	"github.com/carlos-sarmiento/kalip/internal/vault"
)

type Config struct {
	Token string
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

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	status := http.StatusOK
	defer func() {
		s.logger.Info("request complete", "method", r.Method, "path", r.URL.Path, "status", status, "duration", time.Since(start))
	}()

	if r.URL.Path == "/-/healthz" {
		w.WriteHeader(http.StatusNoContent)
		status = http.StatusNoContent
		return
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		status = http.StatusMethodNotAllowed
		http.Error(w, "method not allowed", status)
		return
	}

	if !s.authorized(r) {
		status = http.StatusUnauthorized
		http.Error(w, "unauthorized", status)
		return
	}

	repoName, relPath, err := cleanRequestPath(r.URL)
	if err != nil {
		status = http.StatusBadRequest
		http.Error(w, err.Error(), status)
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

	repoRoot, err := s.repo.Sync(ctx, repoName)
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

	absPath, err := resolveRepoPath(repoRoot, relPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			status = http.StatusNotFound
			http.Error(w, "not found", status)
			return
		}
		status = http.StatusBadRequest
		http.Error(w, err.Error(), status)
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
	resp, err := renderer.Render(ctx, render.Request{RepoRoot: repoRoot, RelPath: relPath, AbsPath: absPath, Vault: vaultValue, ModuleSecrets: moduleSecrets})
	if err != nil {
		status = http.StatusInternalServerError
		http.Error(w, "failed to render file", status)
		s.logger.Error("render failed", "repo", repoName, "path", relPath, "renderer", renderer.Name(), "error", err)
		return
	}

	w.Header().Set("Content-Type", resp.ContentType)
	w.Header().Set("X-Kalip-Repo", repoName)
	w.Header().Set("X-Kalip-Renderer", renderer.Name())
	if r.Method != http.MethodHead {
		_, _ = w.Write(resp.Body)
	}
}

func (s *Server) authorized(r *http.Request) bool {
	header := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if !strings.HasPrefix(header, prefix) {
		return false
	}
	provided := strings.TrimSpace(strings.TrimPrefix(header, prefix))
	if provided == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(s.cfg.Token)) == 1
}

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
	if candidate != root && !strings.HasPrefix(candidate, root+string(filepath.Separator)) {
		return "", fmt.Errorf("path escapes repo root")
	}
	candidate, err = filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", fmt.Errorf("resolve requested path symlinks: %w", err)
	}
	if candidate != root && !strings.HasPrefix(candidate, root+string(filepath.Separator)) {
		return "", fmt.Errorf("path escapes repo root")
	}
	return candidate, nil
}
