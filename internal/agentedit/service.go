// Package agentedit is Kalip's agent surface for editing SOPS files: an MCP
// endpoint and a plain HTTP route, both authorized per file by Nebartva.
//
// An edit reads the file as committed at the synced HEAD of the configured
// repository, applies the agent's patch (Kalip YAML merge language plus
// !kalip/delete), and returns the re-encrypted file to the caller. Kalip
// never writes the result anywhere, never commits or pushes, and never
// creates or deletes files.
package agentedit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"path"
	"strings"
	"time"

	"github.com/carlos-sarmiento/kalip/internal/repo"
	"github.com/carlos-sarmiento/kalip/internal/sopsedit"
)

const (
	// MaxFileBytes bounds the committed SOPS file an edit reads.
	MaxFileBytes int64 = 1 << 20
	// EditTimeout bounds one edit, inside the server's 90 s write timeout.
	EditTimeout = 60 * time.Second
	// maxConcurrentEdits bounds simultaneous edits; each runs sops processes.
	maxConcurrentEdits = 4
)

// Reader reads a file as committed at the latest synced commit.
type Reader interface {
	ReadCommitted(ctx context.Context, repository, relPath string, maxBytes int64) (repo.CommittedFile, error)
}

// Service performs edits.
type Service struct {
	repos  Reader
	known  map[string]bool
	editor sopsedit.Editor
	logger *slog.Logger
	slots  chan struct{}
}

// NewService builds a service over the configured repositories.
func NewService(repos Reader, repositories []string, editor sopsedit.Editor, logger *slog.Logger) *Service {
	known := make(map[string]bool, len(repositories))
	for _, name := range repositories {
		known[name] = true
	}
	return &Service{repos: repos, known: known, editor: editor, logger: logger, slots: make(chan struct{}, maxConcurrentEdits)}
}

// Target names one file.
type Target struct {
	Repository string `json:"repository"`
	Path       string `json:"path"`
}

// Result is a completed edit. Content is the full encrypted file.
type Result struct {
	Repository string            `json:"repository"`
	Path       string            `json:"path"`
	BaseCommit string            `json:"base_commit"`
	Changed    bool              `json:"changed"`
	SHA256     string            `json:"sha256"`
	Size       int               `json:"size"`
	Changes    []sopsedit.Change `json:"changes"`
	Content    []byte            `json:"-"`
}

// Error is a failure that is safe to show the agent.
type Error struct {
	Status  int
	Message string
}

func (e *Error) Error() string { return e.Message }

// ValidTarget checks a target without touching the repository. Paths are
// repository-relative, forward-slash, and canonical.
func (s *Service) ValidTarget(target Target) error {
	if !s.known[target.Repository] {
		return &Error{Status: 404, Message: fmt.Sprintf("unknown repository %q", target.Repository)}
	}
	return ValidPath(target.Path)
}

// ValidPath checks a repository-relative SOPS file path.
func ValidPath(p string) error {
	if p == "" || len(p) > 1024 || strings.HasPrefix(p, "/") || path.Clean(p) != p || p == "." || strings.HasPrefix(p, "../") || p == ".." {
		return &Error{Status: 400, Message: "path must be a canonical repository-relative file path"}
	}
	if strings.ContainsFunc(p, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return &Error{Status: 400, Message: "path must not contain control characters"}
	}
	for _, part := range strings.Split(p, "/") {
		if part == ".git" {
			return &Error{Status: 400, Message: "path must not enter .git"}
		}
	}
	lower := strings.ToLower(p)
	if !strings.HasSuffix(lower, ".yaml") && !strings.HasSuffix(lower, ".yml") && !strings.HasSuffix(lower, ".json") {
		return &Error{Status: 400, Message: "only .yaml, .yml, and .json SOPS files can be edited"}
	}
	return nil
}

// Edit applies patch to the target file and returns the re-encrypted file.
func (s *Service) Edit(ctx context.Context, agent string, target Target, patch []byte) (Result, error) {
	if err := s.ValidTarget(target); err != nil {
		return Result{}, err
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		return Result{}, &Error{Status: 503, Message: "too many edits in progress; retry shortly"}
	}
	ctx, cancel := context.WithTimeout(ctx, EditTimeout)
	defer cancel()

	file, err := s.repos.ReadCommitted(ctx, target.Repository, target.Path, MaxFileBytes)
	switch {
	case errors.Is(err, repo.ErrFileNotFound):
		return Result{}, &Error{Status: 404, Message: "the file does not exist in the latest commit; Kalip only edits existing files"}
	case errors.Is(err, repo.ErrStale):
		return Result{}, &Error{Status: 503, Message: err.Error()}
	case err != nil && strings.Contains(err.Error(), "maximum size"):
		return Result{}, &Error{Status: 413, Message: err.Error()}
	case err != nil:
		s.logger.Error("sops edit: read committed file", "repo", target.Repository, "path", target.Path, "error", err)
		return Result{}, &Error{Status: 502, Message: "could not read the latest committed file"}
	}

	edited, err := sopsedit.Apply(ctx, s.editor, path.Base(target.Path), file.Content, patch)
	if err != nil {
		var userErr *sopsedit.Error
		if errors.As(err, &userErr) {
			return Result{}, &Error{Status: 422, Message: userErr.Message}
		}
		s.logger.Error("sops edit failed", "repo", target.Repository, "path", target.Path, "agent", agent, "error", err)
		if ctx.Err() != nil {
			return Result{}, &Error{Status: 504, Message: "the edit timed out"}
		}
		return Result{}, &Error{Status: 500, Message: "the edit failed; nothing was returned"}
	}
	sum := sha256.Sum256(edited.Content)
	s.logger.Info("sops edit",
		"repo", target.Repository, "path", target.Path, "agent", agent,
		"base_commit", file.Commit, "changed", edited.Changed, "operations", len(edited.Changes))
	return Result{
		Repository: target.Repository,
		Path:       target.Path,
		BaseCommit: file.Commit,
		Changed:    edited.Changed,
		SHA256:     hex.EncodeToString(sum[:]),
		Size:       len(edited.Content),
		Changes:    edited.Changes,
		Content:    edited.Content,
	}, nil
}
