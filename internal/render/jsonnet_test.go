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
