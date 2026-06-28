package render

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestJsonnetRendererInjectsVault(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "app.jsonnet")
	content := `local vault = std.extVar('vault'); {value: vault.message}`
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	resp, err := NewJsonnetRenderer().Render(context.Background(), Request{
		RepoRoot: root,
		RelPath:  "app.jsonnet",
		Vault: map[string]any{
			"message": "hello",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.ContentType != "application/json" {
		t.Fatalf("content type = %q", resp.ContentType)
	}
	if !strings.Contains(string(resp.Body), `"value": "hello"`) {
		t.Fatalf("body does not contain injected vault value: %s", resp.Body)
	}
}

func TestJsonnetRendererImportsFromRepoRoot(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "shared.libsonnet"), []byte(`{message: "hello"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "nested", "app.jsonnet"), []byte(`import "shared.libsonnet"`), 0o600); err != nil {
		t.Fatal(err)
	}

	resp, err := NewJsonnetRenderer().Render(context.Background(), Request{
		RepoRoot: root,
		RelPath:  "nested/app.jsonnet",
		Vault:    map[string]any{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(resp.Body), `"message": "hello"`) {
		t.Fatalf("body does not contain imported value: %s", resp.Body)
	}
}

func TestJsonnetRendererRejectsAbsoluteImport(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "app.jsonnet")
	if err := os.WriteFile(file, []byte(`{value: importstr "/etc/hostname"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := NewJsonnetRenderer().Render(context.Background(), Request{
		RepoRoot: root,
		RelPath:  "app.jsonnet",
		Vault:    map[string]any{},
	})
	if err == nil || !strings.Contains(err.Error(), "escapes repo root") {
		t.Fatalf("expected repo-root escape error, got %v", err)
	}
}

func TestJsonnetRendererRejectsParentImportEscape(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "repo")
	if err := os.MkdirAll(filepath.Join(root, "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(parent, "secret.txt"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "nested", "app.jsonnet"), []byte(`{value: importstr "../../secret.txt"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := NewJsonnetRenderer().Render(context.Background(), Request{
		RepoRoot: root,
		RelPath:  "nested/app.jsonnet",
		Vault:    map[string]any{},
	})
	if err == nil || !strings.Contains(err.Error(), "escapes repo root") {
		t.Fatalf("expected repo-root escape error, got %v", err)
	}
}

func TestJsonnetRendererRejectsSymlinkImportEscape(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outside, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "secret.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "app.jsonnet"), []byte(`{value: importstr "secret.txt"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := NewJsonnetRenderer().Render(context.Background(), Request{
		RepoRoot: root,
		RelPath:  "app.jsonnet",
		Vault:    map[string]any{},
	})
	if err == nil || !strings.Contains(err.Error(), "escapes repo root") {
		t.Fatalf("expected repo-root escape error, got %v", err)
	}
}
