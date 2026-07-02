package repo

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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
	// stores is immutable after construction. NewManager takes ownership of the
	// map and it is never mutated afterwards, which is why Sync can read it
	// without a lock (per-repo concurrency is serialized by GitStore.mu). If a
	// future "reload config" feature needs to change the mapping live, it must
	// swap the whole Manager (or add synchronization) rather than mutate this
	// map in place, or it will introduce a data race.
	stores map[string]*GitStore
}

func NewManager(stores map[string]*GitStore) *Manager {
	return &Manager{stores: stores}
}

func (m *Manager) Sync(ctx context.Context, name string) (string, error) {
	// Safe without a lock only because m.stores is immutable after
	// construction; see the field comment.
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

	// allowFileProtocol relaxes the file-transport guard. It is false in
	// production (bare local paths / file:// are rejected both at config load
	// and by the git guard below) and set true only by tests that clone from a
	// local repository on disk. The ext-transport guard is always on.
	allowFileProtocol bool
}

func NewGitStore(cfg Config, logger *slog.Logger) *GitStore {
	return &GitStore{cfg: cfg, logger: logger}
}

// protocolGuards returns the -c flags that disable dangerous git transports for
// every invocation as defense in depth. URL scheme validation at config load is
// the primary control; these flags ensure that even a mis-validated or
// remote-helper-driven URL cannot reach an arbitrary-command (ext) or
// local-disclosure (file) transport. The ext guard is unconditional; the file
// guard is dropped only when allowFileProtocol is set (tests cloning a local
// repo).
func (s *GitStore) protocolGuards() []string {
	guards := []string{"-c", "protocol.ext.allow=never"}
	if !s.allowFileProtocol {
		guards = append(guards, "-c", "protocol.file.allow=never")
	}
	return guards
}

func (s *GitStore) Sync(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	root := filepath.Join(s.cfg.WorkDir, "repos", s.cfg.Name)

	// MkdirAll creates "<workDir>/repos" with mode 0700. The intended model is
	// single-UID ownership of workDir at runtime: the container prepares
	// /var/lib/kalip as writable by the arbitrary runtime UID, and the Kalip
	// process (one UID) owns everything it creates underneath. 0700 is therefore
	// correct for the process's own private checkout tree; it is NOT meant to be
	// shared/traversed by a different UID than the one running Kalip. If a
	// future deployment needs multi-UID reuse of the same repos tree, this mode
	// must be revisited alongside the workDir ownership story.
	if err := os.MkdirAll(filepath.Dir(root), 0o700); err != nil {
		return "", fmt.Errorf("create repositories workdir: %w", err)
	}

	if err := s.ensureCheckout(ctx, root); err != nil {
		return "", err
	}

	if s.cfg.Ref != "" {
		// Deterministic, idempotent ref sync: fetch the ref and hard-reset the
		// working tree to it. reset --hard (rather than checkout FETCH_HEAD)
		// keeps behaviour uniform with the no-ref path and never leaves stale
		// working-tree state. The "--" guard stops a ref from being parsed as an
		// option even though the ref was already validated at config load.
		if err := s.git(ctx, root, "fetch", "origin", "--", s.cfg.Ref); err != nil {
			return "", err
		}
		if err := s.git(ctx, root, "reset", "--hard", "FETCH_HEAD"); err != nil {
			return "", err
		}
	} else {
		// No ref: fetch and hard-reset to the remote's default branch. This is
		// deterministic and idempotent regardless of prior state (detached HEAD
		// left by a previous ref sync, force-pushed upstream, etc.), so ref <->
		// no-ref transitions and rewritten histories never wedge the checkout.
		if err := s.git(ctx, root, "fetch", "origin"); err != nil {
			return "", err
		}
		branch, err := s.remoteDefaultBranch(ctx, root)
		if err != nil {
			return "", err
		}
		// The reset target ("origin/<branch>") is derived from git's own output,
		// not from config, so no "--" guard is needed here; `git reset` also
		// treats an argument after "--" as a pathspec, not a commit.
		if err := s.git(ctx, root, "reset", "--hard", "origin/"+branch); err != nil {
			return "", err
		}
	}

	return root, nil
}

// ensureCheckout makes root a valid clone of the configured URL, self-healing
// from a missing, partial, corrupt, or non-git directory. It validates any
// existing checkout cheaply with `rev-parse` and, on failure, removes the
// directory and re-clones so a wedged checkout recovers without operator action.
func (s *GitStore) ensureCheckout(ctx context.Context, root string) error {
	info, err := os.Stat(root)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return s.clone(ctx, root)
	case err != nil:
		return fmt.Errorf("inspect git checkout: %w", err)
	case !info.IsDir():
		// A file where the checkout should be: remove and clone.
		return s.recloneFrom(ctx, root, "checkout root is not a directory")
	}

	// Directory exists. Trust it only if it is a healthy work tree.
	if s.isHealthyWorkTree(ctx, root) {
		return s.ensureOrigin(ctx, root)
	}

	// Empty directory: clone into it directly (git accepts an empty target).
	if empty, derr := isDirEmpty(root); derr == nil && empty {
		return s.clone(ctx, root)
	}

	// Non-empty but not a healthy git work tree (interrupted clone, corrupt
	// object store, or a non-git directory): blow it away and re-clone.
	return s.recloneFrom(ctx, root, "existing checkout is not a healthy git work tree")
}

// isHealthyWorkTree reports whether root is a usable git work tree. It is a
// cheap check that catches partial clones and corrupt object stores.
func (s *GitStore) isHealthyWorkTree(ctx context.Context, root string) bool {
	out, err := s.output(ctx, "git", append(s.scoped(root), "rev-parse", "--is-inside-work-tree")...)
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(out)) == "true"
}

func (s *GitStore) recloneFrom(ctx context.Context, root, reason string) error {
	s.logger.Warn("re-cloning git checkout", "repo", s.cfg.Name, "reason", reason)
	if err := os.RemoveAll(root); err != nil {
		return fmt.Errorf("remove unhealthy checkout: %w", err)
	}
	return s.clone(ctx, root)
}

// clone clones the configured URL into root. The "--" guard stops a URL from
// being parsed as an option even though the URL was validated at config load,
// and the protocol guards disable ext/file transports.
func (s *GitStore) clone(ctx context.Context, root string) error {
	args := append([]string{}, s.protocolGuards()...)
	args = append(args, "clone", "--", s.cfg.URL, root)
	return s.git0(ctx, args...)
}

// ensureOrigin makes root's origin remote point at the configured URL. When the
// origin remote is absent it is created with `remote add` (which also installs
// the standard fetch refspec) instead of failing hard; when present with a
// different URL it is updated with `remote set-url`.
func (s *GitStore) ensureOrigin(ctx context.Context, root string) error {
	// Read the current URL. A missing remote yields a non-zero exit, which we
	// treat as "origin absent".
	currentURL := ""
	originExists := false
	if out, err := s.output(ctx, "git", append(s.scoped(root), "config", "--get", "remote.origin.url")...); err == nil {
		currentURL = strings.TrimSpace(string(out))
		originExists = true
	}

	if originExists && currentURL == s.cfg.URL {
		return nil
	}

	if !originExists {
		// `remote add` creates the remote AND its fetch refspec
		// (+refs/heads/*:refs/remotes/origin/*), which a bare
		// `config remote.origin.url` would omit — leaving later
		// `reset --hard origin/<branch>` with no ref to reset to.
		if err := s.git(ctx, root, "remote", "add", "origin", s.cfg.URL); err != nil {
			return err
		}
		s.logger.Info("added git origin", "repo", s.cfg.Name, "url", redactURL(s.cfg.URL))
		return nil
	}

	if err := s.git(ctx, root, "remote", "set-url", "origin", s.cfg.URL); err != nil {
		return err
	}
	s.logger.Info("updated git origin",
		"repo", s.cfg.Name,
		"old_url", redactURL(currentURL),
		"new_url", redactURL(s.cfg.URL),
	)
	return nil
}

// remoteDefaultBranch resolves origin's default branch (e.g. "main") for the
// no-ref sync path. It reads the remote HEAD symbolic ref, which git updates on
// fetch, and falls back to querying the remote directly if it is not set.
func (s *GitStore) remoteDefaultBranch(ctx context.Context, root string) (string, error) {
	if out, err := s.output(ctx, "git", append(s.scoped(root), "symbolic-ref", "--short", "refs/remotes/origin/HEAD")...); err == nil {
		ref := strings.TrimSpace(string(out))
		if branch, ok := strings.CutPrefix(ref, "origin/"); ok && branch != "" {
			return branch, nil
		}
	}

	// Fallback: ask the remote for its HEAD branch. This also lets us set the
	// local remote-HEAD ref so subsequent syncs take the fast path above.
	out, err := s.output(ctx, "git", append(s.scoped(root), "remote", "show", "origin")...)
	if err != nil {
		return "", fmt.Errorf("resolve remote default branch: %w", sanitizeGitError(err))
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if branch, ok := strings.CutPrefix(line, "HEAD branch:"); ok {
			branch = strings.TrimSpace(branch)
			if branch != "" && branch != "(unknown)" {
				return branch, nil
			}
		}
	}
	return "", fmt.Errorf("resolve remote default branch: could not determine origin HEAD")
}

// git runs a `git -C <root> [protocol guards] <args...>` invocation.
func (s *GitStore) git(ctx context.Context, root string, args ...string) error {
	full := s.scoped(root)
	full = append(full, args...)
	return s.git0(ctx, full...)
}

// git0 runs a raw `git <args...>` invocation (args already include any -C and
// protocol guards). On failure it logs a sanitized record and returns a stable,
// non-sensitive error that never embeds raw argv or raw combined git output.
func (s *GitStore) git0(ctx context.Context, args ...string) error {
	if _, err := s.output(ctx, "git", args...); err != nil {
		subcmd := gitSubcommand(args)
		s.logger.Error("git command failed",
			"repo", s.cfg.Name,
			"subcommand", subcmd,
			"error", sanitizeGitError(err),
		)
		return fmt.Errorf("git %s failed: %w", subcmd, sanitizeGitError(err))
	}
	return nil
}

// output runs a command and returns its combined output. Callers that surface
// errors to logs/returned errors must route them through sanitizeGitError and
// must not embed the returned bytes verbatim, because combined output can carry
// credentialed URLs or secret-bearing stderr.
func (s *GitStore) output(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	return cmd.CombinedOutput()
}

// scoped returns the leading args for a repo-scoped git call: -C <root> plus
// the protocol guards.
func (s *GitStore) scoped(root string) []string {
	args := []string{"-C", root}
	return append(args, s.protocolGuards()...)
}

// isDirEmpty reports whether dir contains no entries.
func isDirEmpty(dir string) (bool, error) {
	f, err := os.Open(dir)
	if err != nil {
		return false, err
	}
	defer f.Close()
	names, err := f.Readdirnames(1)
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	return len(names) == 0, nil
}

// gitSubcommand extracts the human-meaningful git subcommand from an argv for
// logging, skipping leading -C/-c option pairs. It never returns operand values
// (URLs, refs), so it is safe to log.
func gitSubcommand(args []string) string {
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-C", "-c":
			i++ // skip the option's value
			continue
		default:
			return args[i]
		}
	}
	return "git"
}

// sanitizeGitError renders a subprocess error without leaking credentialed
// URLs or secret-bearing combined output. exec.ExitError carries the combined
// output in its Stderr field via CombinedOutput's assignment, but we
// deliberately do not read it; we surface only the exit status.
func sanitizeGitError(err error) error {
	if err == nil {
		return nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return fmt.Errorf("exit status %d", exitErr.ExitCode())
	}
	// Non-exit errors (context cancellation, binary missing) are safe to
	// surface as-is; they do not contain repo content.
	return err
}

// redactURL renders a git URL as scheme://host/path, dropping any userinfo
// (username/password/token) so credentials never reach logs. Values it cannot
// parse as a URL (e.g. scp-like shorthand or empty) are reduced to a stable
// placeholder rather than echoed, since they may still carry a user@ prefix.
func redactURL(raw string) string {
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u.Host != "" {
			redacted := u.Scheme + "://" + u.Hostname()
			if u.Path != "" {
				redacted += u.Path
			}
			return redacted
		}
	}
	// scp-like "user@host:path" or unparseable: keep only host:path, dropping
	// any "user@" userinfo.
	if idx := strings.Index(raw, "@"); idx != -1 {
		if colon := strings.Index(raw, ":"); colon == -1 || idx < colon {
			return raw[idx+1:]
		}
	}
	return raw
}
