package repo

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
)

type Config struct {
	Name    string
	URL     string
	Ref     string
	WorkDir string
}

type Store interface {
	Sync(context.Context, string) (string, error)
}

type Manager struct {
	stores map[string]*GitStore
}

func NewManager(stores map[string]*GitStore) *Manager {
	return &Manager{stores: stores}
}

func (m *Manager) Sync(ctx context.Context, name string) (string, error) {
	store, ok := m.stores[name]
	if !ok {
		return "", ErrUnknownRepository{name: name}
	}
	return store.Sync(ctx)
}

type ErrUnknownRepository struct {
	name string
}

func (e ErrUnknownRepository) Error() string {
	return fmt.Sprintf("unknown repository %q", e.name)
}

func (e ErrUnknownRepository) Name() string {
	return e.name
}

type GitStore struct {
	cfg    Config
	logger *slog.Logger
	mu     sync.Mutex
}

func NewGitStore(cfg Config, logger *slog.Logger) *GitStore {
	return &GitStore{cfg: cfg, logger: logger}
}

func (s *GitStore) Sync(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	root := filepath.Join(s.cfg.WorkDir, "repos", s.cfg.Name)
	if err := os.MkdirAll(filepath.Dir(root), 0o700); err != nil {
		return "", fmt.Errorf("create repositories workdir: %w", err)
	}

	if _, err := os.Stat(filepath.Join(root, ".git")); os.IsNotExist(err) {
		if err := s.run(ctx, "git", "clone", s.cfg.URL, root); err != nil {
			return "", err
		}
	} else if err != nil {
		return "", fmt.Errorf("inspect git checkout: %w", err)
	}

	if s.cfg.Ref != "" {
		if err := s.run(ctx, "git", "-C", root, "fetch", "origin", s.cfg.Ref); err != nil {
			return "", err
		}
		if err := s.run(ctx, "git", "-C", root, "checkout", "--force", "FETCH_HEAD"); err != nil {
			return "", err
		}
	} else {
		if err := s.run(ctx, "git", "-C", root, "pull", "--ff-only"); err != nil {
			return "", err
		}
	}

	return root, nil
}

func (s *GitStore) run(ctx context.Context, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	output, err := cmd.CombinedOutput()
	if err != nil {
		s.logger.Error("command failed", "repo", s.cfg.Name, "command", name, "args", args, "output", string(output), "error", err)
		return fmt.Errorf("%s %v: %w: %s", name, args, err, string(output))
	}
	return nil
}
