package vault

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFindPrefersFileSpecificVault(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "app.jsonnet")
	writeFile(t, target, "{}")
	writeFile(t, filepath.Join(root, "vault.sops.yaml"), "generic")
	writeFile(t, filepath.Join(root, "app.sops.yaml"), "specific")

	loader := NewSOPSLoader([]string{"vault.sops.yaml"})
	got, ok, err := loader.find(target)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("expected vault")
	}
	if got != filepath.Join(root, "app.sops.yaml") {
		t.Fatalf("vault = %q, want file-specific vault", got)
	}
}

func TestFindAllowsMissingVault(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "app.jsonnet")
	writeFile(t, target, "{}")

	loader := NewSOPSLoader([]string{"vault.sops.yaml"})
	_, ok, err := loader.find(target)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("expected no vault")
	}
}

func TestFindRejectsSymlinkedVault(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "app.jsonnet")
	writeFile(t, target, "{}")
	outside := filepath.Join(t.TempDir(), "outside.sops.yaml")
	writeFile(t, outside, "secret")
	if err := os.Symlink(outside, filepath.Join(root, "app.sops.yaml")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	loader := NewSOPSLoader([]string{"vault.sops.yaml"})
	_, ok, err := loader.find(target)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("expected symlinked vault to be ignored")
	}
}

func TestFindRejectsVaultNameTraversal(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "app.jsonnet")
	writeFile(t, target, "{}")
	writeFile(t, filepath.Join(root, "..", "vault.sops.yaml"), "secret")

	loader := NewSOPSLoader([]string{"../vault.sops.yaml"})
	_, _, err := loader.find(target)
	if err == nil {
		t.Fatal("expected traversal vault name error")
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
