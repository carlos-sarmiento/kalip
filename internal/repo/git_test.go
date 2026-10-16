package repo

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// newTestStore builds a GitStore that discards logs and relaxes the file
// protocol guard so tests can clone from a local repository on disk. The
// ext-transport guard remains active.
func newTestStore(cfg Config) *GitStore {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := NewGitStore(cfg, logger)
	s.allowFileProtocol = true
	return s
}

// newLoggingStore builds a test store whose logs are captured into buf so tests
// can assert on log content (e.g. credential redaction).
func newLoggingStore(cfg Config, buf *bytes.Buffer) *GitStore {
	logger := slog.New(slog.NewTextHandler(buf, nil))
	s := NewGitStore(cfg, logger)
	s.allowFileProtocol = true
	return s
}

func TestGitStoreUpdatesOriginWhenURLChanges(t *testing.T) {
	requireGit(t)

	ctx := context.Background()
	workDir := t.TempDir()
	originOne := createGitRepo(t, "one")
	originTwo := cloneAndCommit(t, originOne, "two")

	storeOne := newTestStore(Config{Name: "configs", URL: originOne, WorkDir: workDir})
	if _, err := storeOne.Sync(ctx); err != nil {
		t.Fatalf("initial sync: %v", err)
	}

	storeTwo := newTestStore(Config{Name: "configs", URL: originTwo, WorkDir: workDir})
	root, err := syncRoot(ctx, storeTwo)
	if err != nil {
		t.Fatalf("sync after url change: %v", err)
	}

	remoteURL := strings.TrimSpace(gitOutput(t, root, "remote", "get-url", "origin"))
	if remoteURL != originTwo {
		t.Fatalf("origin url = %q, want %q", remoteURL, originTwo)
	}
}

// TestGitStoreRefSync exercises the Ref != "" branch: fetch the ref and
// reset --hard to it. It verifies the checkout ends up at the ref's content.
func TestGitStoreRefSync(t *testing.T) {
	requireGit(t)

	ctx := context.Background()
	workDir := t.TempDir()
	origin := createGitRepo(t, "on-main")
	// Create a second branch "feature" with distinct content.
	gitRun(t, origin, "checkout", "-b", "feature")
	if err := os.WriteFile(filepath.Join(origin, "config.json"), []byte(`{"value":"feature"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	gitRun(t, origin, "add", "config.json")
	gitRun(t, origin, "commit", "-m", "feature")
	gitRun(t, origin, "checkout", "main")

	store := newTestStore(Config{Name: "configs", URL: origin, Ref: "feature", WorkDir: workDir})
	root, err := syncRoot(ctx, store)
	if err != nil {
		t.Fatalf("ref sync: %v", err)
	}
	body, err := os.ReadFile(filepath.Join(root, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "feature") {
		t.Fatalf("config.json = %s, want feature content", body)
	}
}

// TestGitStoreRefToNoRefTransition checks that a repo synced to a pinned ref
// (leaving a detached HEAD) must be able to switch back to no-ref and sync to
// the remote default branch without wedging.
func TestGitStoreRefToNoRefTransition(t *testing.T) {
	requireGit(t)

	ctx := context.Background()
	workDir := t.TempDir()
	origin := createGitRepo(t, "main-content")
	gitRun(t, origin, "checkout", "-b", "feature")
	if err := os.WriteFile(filepath.Join(origin, "config.json"), []byte(`{"value":"feature"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	gitRun(t, origin, "add", "config.json")
	gitRun(t, origin, "commit", "-m", "feature")
	gitRun(t, origin, "checkout", "main")

	// First sync pinned to feature -> detached HEAD.
	refStore := newTestStore(Config{Name: "configs", URL: origin, Ref: "feature", WorkDir: workDir})
	if _, err := refStore.Sync(ctx); err != nil {
		t.Fatalf("ref sync: %v", err)
	}

	// Now the operator removes the ref: sync must recover to default branch.
	noRefStore := newTestStore(Config{Name: "configs", URL: origin, WorkDir: workDir})
	root, err := syncRoot(ctx, noRefStore)
	if err != nil {
		t.Fatalf("no-ref sync after ref sync: %v", err)
	}
	body, err := os.ReadFile(filepath.Join(root, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "main-content") {
		t.Fatalf("config.json = %s, want main-content (default branch)", body)
	}
}

// TestGitStoreRecoversFromPartialCheckout checks that a non-empty, non-git
// directory at the checkout root (interrupted clone) must be removed and
// re-cloned instead of wedging.
func TestGitStoreRecoversFromPartialCheckout(t *testing.T) {
	requireGit(t)

	ctx := context.Background()
	workDir := t.TempDir()
	origin := createGitRepo(t, "recovered")

	root := filepath.Join(workDir, "repos", "configs")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	// Simulate a partial clone: files present but no valid .git.
	if err := os.WriteFile(filepath.Join(root, "leftover"), []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}

	store := newTestStore(Config{Name: "configs", URL: origin, WorkDir: workDir})
	got, err := syncRoot(ctx, store)
	if err != nil {
		t.Fatalf("sync into partial checkout: %v", err)
	}
	if !store.isHealthyWorkTree(ctx, got) {
		t.Fatalf("checkout not healthy after recovery")
	}
	if _, err := os.Stat(filepath.Join(got, "config.json")); err != nil {
		t.Fatalf("expected re-cloned config.json: %v", err)
	}
	if _, err := os.Stat(filepath.Join(got, "leftover")); !os.IsNotExist(err) {
		t.Fatalf("leftover junk should have been removed")
	}
}

// TestGitStoreRecoversFromCorruptGit checks that a directory with a corrupt
// .git must be detected via rev-parse and re-cloned.
func TestGitStoreRecoversFromCorruptGit(t *testing.T) {
	requireGit(t)

	ctx := context.Background()
	workDir := t.TempDir()
	origin := createGitRepo(t, "corrupt-recovered")

	// First, do a healthy sync.
	store := newTestStore(Config{Name: "configs", URL: origin, WorkDir: workDir})
	root, err := syncRoot(ctx, store)
	if err != nil {
		t.Fatalf("initial sync: %v", err)
	}
	// Corrupt the checkout: make .git a bogus file.
	if err := os.RemoveAll(filepath.Join(root, ".git")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".git"), []byte("not a git dir"), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := syncRoot(ctx, store)
	if err != nil {
		t.Fatalf("sync into corrupt checkout: %v", err)
	}
	if !store.isHealthyWorkTree(ctx, got) {
		t.Fatalf("checkout not healthy after corrupt recovery")
	}
}

// TestGitStoreRecoversFromMissingOrigin checks that an existing healthy
// checkout that lacks an origin remote must have it added rather than failing.
func TestGitStoreRecoversFromMissingOrigin(t *testing.T) {
	requireGit(t)

	ctx := context.Background()
	workDir := t.TempDir()
	origin := createGitRepo(t, "origin-added")

	store := newTestStore(Config{Name: "configs", URL: origin, WorkDir: workDir})
	root, err := syncRoot(ctx, store)
	if err != nil {
		t.Fatalf("initial sync: %v", err)
	}
	// Remove the origin remote to simulate a checkout without one.
	gitRun(t, root, "remote", "remove", "origin")

	got, err := syncRoot(ctx, store)
	if err != nil {
		t.Fatalf("sync with missing origin: %v", err)
	}
	remoteURL := strings.TrimSpace(gitOutput(t, got, "config", "--get", "remote.origin.url"))
	if remoteURL != origin {
		t.Fatalf("origin url = %q, want %q", remoteURL, origin)
	}
}

// TestGitStoreRedactsCredentialsInLogs checks that a credentialed https URL
// must not appear verbatim in logs; only scheme+host+path is logged.
func TestGitStoreRedactsCredentialsInLogs(t *testing.T) {
	requireGit(t)

	ctx := context.Background()
	workDir := t.TempDir()
	origin := createGitRepo(t, "redact")

	// First sync with the real origin so a checkout exists.
	first := newTestStore(Config{Name: "configs", URL: origin, WorkDir: workDir})
	if _, err := first.Sync(ctx); err != nil {
		t.Fatalf("initial sync: %v", err)
	}

	// Now change the configured URL to a credentialed https URL. This triggers
	// ensureOrigin's "updated git origin" log with old/new URLs. The fetch will
	// fail (host is fake), but we only care that the token is not logged.
	var buf bytes.Buffer
	tokenURL := "https://user:supersecrettoken@example.invalid/org/repo.git"
	store := newLoggingStore(Config{Name: "configs", URL: tokenURL, WorkDir: workDir}, &buf)
	_, _ = store.Sync(ctx) // expected to fail at fetch; ignore error

	logs := buf.String()
	if strings.Contains(logs, "supersecrettoken") {
		t.Fatalf("credential token leaked into logs:\n%s", logs)
	}
	if strings.Contains(logs, "user:") {
		t.Fatalf("userinfo leaked into logs:\n%s", logs)
	}
	if !strings.Contains(logs, "example.invalid") {
		t.Fatalf("expected redacted host in logs, got:\n%s", logs)
	}
}

// TestGitStoreRedactsCredentialsInError checks that the returned error must
// be stable and must not embed raw git output or a credentialed URL.
func TestGitStoreRedactsCredentialsInError(t *testing.T) {
	requireGit(t)

	ctx := context.Background()
	workDir := t.TempDir()
	tokenURL := "https://user:supersecrettoken@example.invalid/org/repo.git"
	store := newTestStore(Config{Name: "configs", URL: tokenURL, WorkDir: workDir})
	_, err := store.Sync(ctx)
	if err == nil {
		t.Fatal("expected clone to fail against fake host")
	}
	if strings.Contains(err.Error(), "supersecrettoken") {
		t.Fatalf("credential leaked into error: %v", err)
	}
}

func TestManagerSyncUnknownRepository(t *testing.T) {
	m := NewManager(map[string]*GitStore{})
	_, err := m.Sync(context.Background(), "missing")
	if err == nil {
		t.Fatal("expected error for unknown repository")
	}
	var unknown ErrUnknownRepository
	if !errors.As(err, &unknown) {
		t.Fatalf("error = %v, want ErrUnknownRepository", err)
	}
	if unknown.Name() != "missing" {
		t.Fatalf("Name() = %q, want missing", unknown.Name())
	}
}

func TestRedactURL(t *testing.T) {
	cases := map[string]string{
		"https://user:token@example.com/org/repo.git": "https://example.com/org/repo.git",
		"ssh://git@example.com/org/repo.git":          "ssh://example.com/org/repo.git",
		"git@github.com:org/repo.git":                 "github.com:org/repo.git",
		"":                                            "",
	}
	for in, want := range cases {
		if got := redactURL(in); got != want {
			t.Errorf("redactURL(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestGitStoreConcurrentSync exercises the per-repo mutex: concurrent Sync calls
// on the same store must serialize without corrupting the checkout.
func TestGitStoreConcurrentSync(t *testing.T) {
	requireGit(t)

	ctx := context.Background()
	workDir := t.TempDir()
	origin := createGitRepo(t, "concurrent")
	store := newTestStore(Config{Name: "configs", URL: origin, WorkDir: workDir})

	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := range errs {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, errs[idx] = store.Sync(ctx)
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent sync %d: %v", i, err)
		}
	}
}

// syncRoot syncs store and returns only the checkout root.
func syncRoot(ctx context.Context, store *GitStore) (string, error) {
	checkout, err := store.Sync(ctx)
	return checkout.Root, err
}

func requireGit(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
}

func createGitRepo(t *testing.T, value string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	gitRun(t, dir, "init", "-b", "main")
	gitRun(t, dir, "config", "user.email", "test@example.com")
	gitRun(t, dir, "config", "user.name", "Test User")
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"value":"`+value+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	gitRun(t, dir, "add", "config.json")
	gitRun(t, dir, "commit", "-m", "initial")
	return dir
}

func cloneAndCommit(t *testing.T, origin, value string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "repo")
	gitRun(t, "", "clone", origin, dir)
	gitRun(t, dir, "config", "user.email", "test@example.com")
	gitRun(t, dir, "config", "user.name", "Test User")
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"value":"`+value+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	gitRun(t, dir, "add", "config.json")
	gitRun(t, dir, "commit", "-m", "update")
	return dir
}

func gitRun(t *testing.T, dir string, args ...string) {
	t.Helper()
	_ = gitOutput(t, dir, args...)
}

func gitOutput(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	if dir != "" {
		cmd.Dir = dir
	}
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, output)
	}
	return string(output)
}

// takeOriginOffline simulates the git server going down by moving the origin
// repository away. It returns a func that restores it.
func takeOriginOffline(t *testing.T, origin string) func() {
	t.Helper()
	parked := origin + ".offline"
	if err := os.Rename(origin, parked); err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		if err := os.Rename(parked, origin); err != nil {
			t.Fatal(err)
		}
	}
}

func readConfigValue(t *testing.T, root string) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(root, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

// TestGitStoreServesLastSyncedCheckoutWhenRemoteDown verifies degraded-mode
// serving: once a checkout has synced successfully, an unreachable remote must
// not fail requests; the last synced content is served instead.
func TestGitStoreServesLastSyncedCheckoutWhenRemoteDown(t *testing.T) {
	requireGit(t)

	for _, ref := range []string{"", "main"} {
		t.Run("ref="+ref, func(t *testing.T) {
			ctx := context.Background()
			workDir := t.TempDir()
			origin := createGitRepo(t, "cached")

			store := newTestStore(Config{Name: "configs", URL: origin, Ref: ref, WorkDir: workDir})
			if _, err := store.Sync(ctx); err != nil {
				t.Fatalf("initial sync: %v", err)
			}

			if st := store.Status(); st.State != StateOK || st.LastSuccess.IsZero() {
				t.Fatalf("status after sync = %+v, want ok with a last success", st)
			}

			takeOriginOffline(t, origin)

			checkout, err := store.Sync(ctx)
			if err != nil {
				t.Fatalf("sync with remote down: %v", err)
			}
			if !checkout.Stale {
				t.Fatal("checkout served with remote down is not marked stale")
			}
			if got := readConfigValue(t, checkout.Root); !strings.Contains(got, "cached") {
				t.Fatalf("config.json = %s, want cached content", got)
			}
			if st := store.Status(); st.State != StateStale {
				t.Fatalf("status with remote down = %+v, want stale", st)
			}

			// A fresh process (new store, same workDir) must also serve the
			// on-disk checkout, as after a container restart, and still know
			// when that checkout last synced.
			lastSuccess := store.Status().LastSuccess
			restarted := newTestStore(Config{Name: "configs", URL: origin, Ref: ref, WorkDir: workDir})
			if _, err := restarted.Sync(ctx); err != nil {
				t.Fatalf("sync after restart with remote down: %v", err)
			}
			if st := restarted.Status(); st.State != StateStale || !st.LastSuccess.Equal(lastSuccess) {
				t.Fatalf("status after restart = %+v, want stale with last success %v", st, lastSuccess)
			}
		})
	}
}

// TestGitStoreFailsWhenRemoteDownAndNeverSynced verifies there is no fallback
// without a previously synced checkout.
func TestGitStoreFailsWhenRemoteDownAndNeverSynced(t *testing.T) {
	requireGit(t)

	ctx := context.Background()
	origin := createGitRepo(t, "never")
	takeOriginOffline(t, origin)

	store := newTestStore(Config{Name: "configs", URL: origin, WorkDir: t.TempDir()})
	if st := store.Status(); st.State != StatePending {
		t.Fatalf("status before sync = %+v, want pending", st)
	}
	if _, err := store.Sync(ctx); err == nil {
		t.Fatal("expected sync to fail with no checkout and remote down")
	}
	if st := store.Status(); st.State != StateError || !st.LastSuccess.IsZero() {
		t.Fatalf("status after failed sync = %+v, want error with no last success", st)
	}
}

// TestGitStoreDoesNotServeStaleCheckoutForChangedConfig verifies the stale
// fallback only applies to the URL and ref that were last synced: a checkout
// of a different ref must not be served as if it were the configured one.
func TestGitStoreDoesNotServeStaleCheckoutForChangedConfig(t *testing.T) {
	requireGit(t)

	ctx := context.Background()
	workDir := t.TempDir()
	origin := createGitRepo(t, "main-content")
	gitRun(t, origin, "branch", "feature")

	store := newTestStore(Config{Name: "configs", URL: origin, Ref: "main", WorkDir: workDir})
	if _, err := store.Sync(ctx); err != nil {
		t.Fatalf("initial sync: %v", err)
	}

	takeOriginOffline(t, origin)

	changedRef := newTestStore(Config{Name: "configs", URL: origin, Ref: "feature", WorkDir: workDir})
	if _, err := changedRef.Sync(ctx); err == nil {
		t.Fatal("expected sync to fail for a ref that was never synced")
	}
}

// TestGitStoreResumesSyncWhenRemoteRecovers verifies the backoff window ends
// and new commits are picked up once the remote is reachable again.
func TestGitStoreResumesSyncWhenRemoteRecovers(t *testing.T) {
	requireGit(t)

	ctx := context.Background()
	workDir := t.TempDir()
	origin := createGitRepo(t, "before")

	store := newTestStore(Config{Name: "configs", URL: origin, WorkDir: workDir})
	now := time.Unix(1_700_000_000, 0)
	store.now = func() time.Time { return now }

	if _, err := store.Sync(ctx); err != nil {
		t.Fatalf("initial sync: %v", err)
	}

	restore := takeOriginOffline(t, origin)
	if _, err := store.Sync(ctx); err != nil {
		t.Fatalf("sync with remote down: %v", err)
	}
	restore()

	if err := os.WriteFile(filepath.Join(origin, "config.json"), []byte(`{"value":"after"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	gitRun(t, origin, "commit", "-am", "after")

	// Still inside the backoff window: the cached checkout is served without
	// contacting the remote.
	checkout, err := store.Sync(ctx)
	if err != nil {
		t.Fatalf("sync during backoff: %v", err)
	}
	if !checkout.Stale {
		t.Fatal("checkout served during backoff is not marked stale")
	}
	if got := readConfigValue(t, checkout.Root); !strings.Contains(got, "before") {
		t.Fatalf("config.json during backoff = %s, want before", got)
	}

	now = now.Add(defaultFetchBackoff + time.Second)
	checkout, err = store.Sync(ctx)
	if err != nil {
		t.Fatalf("sync after backoff: %v", err)
	}
	if checkout.Stale {
		t.Fatal("checkout after recovery is still marked stale")
	}
	if got := readConfigValue(t, checkout.Root); !strings.Contains(got, "after") {
		t.Fatalf("config.json after recovery = %s, want after", got)
	}
	if st := store.Status(); st.State != StateOK || !st.LastSuccess.Equal(now) {
		t.Fatalf("status after recovery = %+v, want ok at %v", st, now)
	}
}

// TestManagerRunSyncsAndReportsStatus verifies the background refresh syncs
// repositories without request traffic and that Status reflects the result.
func TestManagerRunSyncsAndReportsStatus(t *testing.T) {
	requireGit(t)

	workDir := t.TempDir()
	good := newTestStore(Config{Name: "b-good", URL: createGitRepo(t, "good"), WorkDir: workDir})
	missing := createGitRepo(t, "missing")
	takeOriginOffline(t, missing)
	bad := newTestStore(Config{Name: "a-bad", URL: missing, WorkDir: workDir})
	manager := NewManager(map[string]*GitStore{"b-good": good, "a-bad": bad})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		manager.Run(ctx, time.Hour)
		close(done)
	}()

	deadline := time.Now().Add(30 * time.Second)
	for {
		statuses := manager.Status()
		if statuses[0].State != StatePending && statuses[1].State != StatePending {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("background sync did not complete: %+v", statuses)
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-done

	statuses := manager.Status()
	if statuses[0].Name != "a-bad" || statuses[0].State != StateError {
		t.Fatalf("statuses[0] = %+v, want a-bad in error", statuses[0])
	}
	if statuses[1].Name != "b-good" || statuses[1].State != StateOK {
		t.Fatalf("statuses[1] = %+v, want b-good ok", statuses[1])
	}
}
