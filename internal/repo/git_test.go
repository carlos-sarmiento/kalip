package repo

import (
	"context"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestGitStoreUpdatesOriginWhenURLChanges(t *testing.T) {
	requireGit(t)

	ctx := context.Background()
	workDir := t.TempDir()
	originOne := createGitRepo(t, "one")
	originTwo := cloneAndCommit(t, originOne, "two")

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	storeOne := NewGitStore(Config{Name: "configs", URL: originOne, WorkDir: workDir}, logger)
	if _, err := storeOne.Sync(ctx); err != nil {
		t.Fatalf("initial sync: %v", err)
	}

	storeTwo := NewGitStore(Config{Name: "configs", URL: originTwo, WorkDir: workDir}, logger)
	root, err := storeTwo.Sync(ctx)
	if err != nil {
		t.Fatalf("sync after url change: %v", err)
	}

	remoteURL := strings.TrimSpace(gitOutput(t, root, "remote", "get-url", "origin"))
	if remoteURL != originTwo {
		t.Fatalf("origin url = %q, want %q", remoteURL, originTwo)
	}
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
