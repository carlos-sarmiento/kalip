package localrender

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestRenderUsesVaultAndPerModuleSecrets(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("stub sops shell script requires a POSIX shell")
	}
	root := t.TempDir()
	writeLocalRenderFile(t, filepath.Join(root, "app.jsonnet"), `{
  vaultValue: std.extVar('vault').value,
  imported: import 'lib.libsonnet',
}`)
	writeLocalRenderFile(t, filepath.Join(root, "lib.libsonnet"), `{public: true}`)
	writeLocalRenderFile(t, filepath.Join(root, "app.sops.json"), "ciphertext")
	writeLocalRenderFile(t, filepath.Join(root, "app.secrets.sops.json"), "ciphertext")
	writeLocalRenderFile(t, filepath.Join(root, "lib.secrets.sops.json"), "ciphertext")

	binDir := t.TempDir()
	script := `#!/bin/sh
case "$5" in
  */app.sops.json) printf '%s' '{"value":"from-vault"}' ;;
  */app.secrets.sops.json) printf '%s' '{"entrySecret":"from-entry-secrets"}' ;;
  */lib.secrets.sops.json) printf '%s' '{"moduleSecret":"from-module-secrets"}' ;;
  *) exit 44 ;;
esac
`
	if err := os.WriteFile(filepath.Join(binDir, "sops"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	resp, err := Render(context.Background(), Options{RepoRoot: root, RelPath: "app.jsonnet"})
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(resp.Body, &got); err != nil {
		t.Fatalf("rendered body is not JSON: %v\n%s", err, resp.Body)
	}
	if got["vaultValue"] != "from-vault" {
		t.Fatalf("vaultValue = %#v, want from-vault", got["vaultValue"])
	}
	if got["entrySecret"] != "from-entry-secrets" {
		t.Fatalf("entrySecret = %#v, want merged entry secret", got["entrySecret"])
	}
	imported, ok := got["imported"].(map[string]any)
	if !ok {
		t.Fatalf("imported = %#v, want object", got["imported"])
	}
	if imported["public"] != true || imported["moduleSecret"] != "from-module-secrets" {
		t.Fatalf("imported = %#v, want public field and merged module secret", imported)
	}
}

func TestRenderRejectsPathEscape(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.jsonnet")
	writeLocalRenderFile(t, outside, `{}`)

	_, err := Render(context.Background(), Options{RepoRoot: root, RelPath: "../outside.jsonnet"})
	if err == nil {
		t.Fatal("expected path escape error")
	}
}

func TestRenderYAMLUsesOnlyFileSpecificSiblingOverlay(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("stub sops shell script requires a POSIX shell")
	}
	root := t.TempDir()
	writeLocalRenderFile(t, filepath.Join(root, "service.yaml"), "database:\n  host: public.example\n")
	writeLocalRenderFile(t, filepath.Join(root, "service.secrets.sops.yml"), "ciphertext")
	writeLocalRenderFile(t, filepath.Join(root, "vault.sops.yaml"), "must-not-load")

	binDir := t.TempDir()
	script := `#!/bin/sh
case "$5" in
  */service.secrets.sops.yml) printf '%s' '{"database":{"credential":"injected-placeholder"}}' ;;
  *) exit 44 ;;
esac
`
	if err := os.WriteFile(filepath.Join(binDir, "sops"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	response, err := Render(context.Background(), Options{RepoRoot: root, RelPath: "service.yaml"})
	if err != nil {
		t.Fatal(err)
	}
	if response.ContentType != "application/yaml; charset=utf-8" {
		t.Fatalf("ContentType = %q", response.ContentType)
	}
	var got map[string]any
	if err := yaml.Unmarshal(response.Body, &got); err != nil {
		t.Fatalf("rendered body is not YAML: %v\n%s", err, response.Body)
	}
	database := got["database"].(map[string]any)
	if database["host"] != "public.example" || database["credential"] != "injected-placeholder" {
		t.Fatalf("database = %#v", database)
	}
}

func TestRenderYAMLWithoutOverlayDoesNotRequireSOPS(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	root := t.TempDir()
	writeLocalRenderFile(t, filepath.Join(root, "service.yml"), "public: true\n")

	response, err := Render(context.Background(), Options{RepoRoot: root, RelPath: "service.yml"})
	if err != nil {
		t.Fatal(err)
	}
	if string(response.Body) != "public: true\n" {
		t.Fatalf("body = %q", response.Body)
	}
}

func writeLocalRenderFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
