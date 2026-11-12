package repo

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadCommittedReadsLatestCommitNotWorkTree(t *testing.T) {
	requireGit(t)
	ctx := context.Background()
	origin := createGitRepo(t, "first")
	if err := os.MkdirAll(filepath.Join(origin, "dir [x]"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(origin, "dir [x]", "s*.yaml"), []byte("a: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(origin, "dir [x]", "sz.yaml"), []byte("decoy: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("config.json", filepath.Join(origin, "link.json")); err != nil {
		t.Fatal(err)
	}
	gitRun(t, origin, "add", "-A")
	gitRun(t, origin, "commit", "-m", "more")
	head := strings.TrimSpace(gitOutput(t, origin, "rev-parse", "HEAD"))

	store := newTestStore(Config{Name: "configs", URL: origin, WorkDir: t.TempDir()})
	file, err := store.ReadCommitted(ctx, "config.json", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if file.Commit != head || string(file.Content) != `{"value":"first"}` {
		t.Fatalf("got %s %q", file.Commit, file.Content)
	}

	// A dirty work tree never leaks into the result.
	checkout, _ := store.Sync(ctx)
	if err := os.WriteFile(filepath.Join(checkout.Root, "config.json"), []byte("dirty"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A new upstream commit is picked up.
	if err := os.WriteFile(filepath.Join(origin, "config.json"), []byte(`{"value":"second"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	gitRun(t, origin, "commit", "-am", "second")
	file, err = store.ReadCommitted(ctx, "config.json", 1<<20)
	if err != nil || string(file.Content) != `{"value":"second"}` {
		t.Fatalf("after upstream commit: %q %v", file.Content, err)
	}

	// Glob characters are literal.
	file, err = store.ReadCommitted(ctx, "dir [x]/s*.yaml", 1<<20)
	if err != nil || string(file.Content) != "a: 1\n" {
		t.Fatalf("literal path: %q %v", file.Content, err)
	}

	for _, missing := range []string{"nope.yaml", "dir [x]", "link.json", "dir [x]/s?.yaml"} {
		if _, err := store.ReadCommitted(ctx, missing, 1<<20); !errors.Is(err, ErrFileNotFound) {
			t.Errorf("%s: err = %v, want ErrFileNotFound", missing, err)
		}
	}
	if _, err := store.ReadCommitted(ctx, "config.json", 3); err == nil || !strings.Contains(err.Error(), "maximum size") {
		t.Errorf("size limit: %v", err)
	}
}

func TestReadCommittedRefusesStaleCheckout(t *testing.T) {
	requireGit(t)
	ctx := context.Background()
	origin := createGitRepo(t, "cached")
	store := newTestStore(Config{Name: "configs", URL: origin, WorkDir: t.TempDir()})
	if _, err := store.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	takeOriginOffline(t, origin)
	if _, err := store.ReadCommitted(ctx, "config.json", 1<<20); !errors.Is(err, ErrStale) {
		t.Fatalf("err = %v, want ErrStale", err)
	}
}
