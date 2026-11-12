package repo

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// ErrFileNotFound reports that a path is not a regular file in the synced
// commit (it is missing, a directory, a symlink, or a submodule).
var ErrFileNotFound = errors.New("file not found in the latest commit")

// ErrStale reports that the remote could not be reached, so the latest
// committed state is unknown.
var ErrStale = errors.New("the repository remote is unreachable; the latest committed state is unknown")

// CommittedFile is one file as committed at the synced HEAD.
type CommittedFile struct {
	Commit  string
	Content []byte
}

// ReadCommitted syncs the repository and returns relPath exactly as committed
// at the synced HEAD, read from the object database rather than the work
// tree. Sync and read happen under the store lock, so a concurrent sync
// cannot move HEAD between them. A stale checkout is refused rather than
// served: callers editing a file need its latest state.
func (s *GitStore) ReadCommitted(ctx context.Context, relPath string, maxBytes int64) (CommittedFile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	checkout, err := s.syncLocked(ctx)
	if err != nil {
		return CommittedFile{}, err
	}
	if checkout.Stale {
		return CommittedFile{}, ErrStale
	}
	commit, err := s.gitOutput(ctx, checkout.Root, "rev-parse", "--verify", "HEAD^{commit}")
	if err != nil {
		return CommittedFile{}, err
	}
	commitID := strings.TrimSpace(string(commit))

	// --literal-pathspecs keeps glob characters in relPath literal; -z keeps
	// the output unquoted.
	listing, err := s.gitOutput(ctx, checkout.Root, "--literal-pathspecs", "ls-tree", "-z", "--full-tree", commitID, "--", relPath)
	if err != nil {
		return CommittedFile{}, err
	}
	entry := bytes.TrimSuffix(listing, []byte{0})
	meta, name, ok := bytes.Cut(entry, []byte{'\t'})
	fields := strings.Fields(string(meta))
	if !ok || string(name) != relPath || len(fields) != 3 || fields[1] != "blob" || (fields[0] != "100644" && fields[0] != "100755") {
		return CommittedFile{}, ErrFileNotFound
	}
	object := fields[2]

	size, err := s.gitOutput(ctx, checkout.Root, "cat-file", "-s", object)
	if err != nil {
		return CommittedFile{}, err
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(size)), 10, 64)
	if err != nil {
		return CommittedFile{}, fmt.Errorf("read committed file size: %w", err)
	}
	if n > maxBytes {
		return CommittedFile{}, fmt.Errorf("file exceeds maximum size of %d bytes", maxBytes)
	}
	content, err := s.gitOutput(ctx, checkout.Root, "cat-file", "blob", object)
	if err != nil {
		return CommittedFile{}, err
	}
	return CommittedFile{Commit: commitID, Content: content}, nil
}

// gitOutput runs a repo-scoped git command and returns its stdout only.
// Failures are logged and returned without output, like git0.
func (s *GitStore) gitOutput(ctx context.Context, root string, args ...string) ([]byte, error) {
	full := append(s.scoped(root), args...)
	cmd := exec.CommandContext(ctx, "git", full...)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	cmd.WaitDelay = commandWaitDelay
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		subcmd := gitSubcommand(full)
		s.logger.Error("git command failed", "repo", s.cfg.Name, "subcommand", subcmd, "error", sanitizeGitError(err))
		return nil, fmt.Errorf("git %s failed: %w", subcmd, sanitizeGitError(err))
	}
	return stdout.Bytes(), nil
}

// ReadCommitted reads a committed file from the named repository.
func (m *Manager) ReadCommitted(ctx context.Context, name, relPath string, maxBytes int64) (CommittedFile, error) {
	store, ok := m.stores[name]
	if !ok {
		return CommittedFile{}, ErrUnknownRepository{name: name}
	}
	return store.ReadCommitted(ctx, relPath, maxBytes)
}
