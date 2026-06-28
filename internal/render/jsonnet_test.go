package render

import (
	"context"
	"encoding/json"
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

func TestJsonnetRendererMergesPerModuleSecrets(t *testing.T) {
	root := t.TempDir()
	writeRenderTestFile(t, filepath.Join(root, "app.jsonnet"), `{
  app: "public",
  lib: import "lib.libsonnet",
}`)
	writeRenderTestFile(t, filepath.Join(root, "lib.libsonnet"), `{
  name: "lib",
}`)

	loader := fakeModuleSecrets{
		filepath.Join(root, "app.jsonnet"): map[string]any{
			"appSecret": "entry",
		},
		filepath.Join(root, "lib.libsonnet"): map[string]any{
			"libSecret": "imported",
		},
	}

	resp, err := NewJsonnetRenderer().Render(context.Background(), Request{
		RepoRoot:      root,
		RelPath:       "app.jsonnet",
		Vault:         map[string]any{},
		ModuleSecrets: loader,
	})
	if err != nil {
		t.Fatal(err)
	}
	body := string(resp.Body)
	for _, want := range []string{
		`"appSecret": "entry"`,
		`"libSecret": "imported"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("body does not contain %s: %s", want, body)
		}
	}
}

func TestJsonnetRendererExposesPerModuleSecrets(t *testing.T) {
	root := t.TempDir()
	writeRenderTestFile(t, filepath.Join(root, "app.jsonnet"), `import "lib.libsonnet"`)
	writeRenderTestFile(t, filepath.Join(root, "lib.libsonnet"), `{
  token: kalip.secrets.token,
}`)

	resp, err := NewJsonnetRenderer().Render(context.Background(), Request{
		RepoRoot: root,
		RelPath:  "app.jsonnet",
		Vault:    map[string]any{},
		ModuleSecrets: fakeModuleSecrets{
			filepath.Join(root, "lib.libsonnet"): map[string]any{"token": "from-lib-secret"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(resp.Body), `"token": "from-lib-secret"`) {
		t.Fatalf("body does not contain module secret: %s", resp.Body)
	}
}

func TestJsonnetRendererPreservesHiddenFieldsWithoutModuleSecrets(t *testing.T) {
	root := t.TempDir()
	writeRenderTestFile(t, filepath.Join(root, "app.jsonnet"), `local lib = import "lib.libsonnet";
{
  value: lib.helper(2),
}`)
	writeRenderTestFile(t, filepath.Join(root, "lib.libsonnet"), `{
  helper(x):: x + 1,
}`)

	resp, err := NewJsonnetRenderer().Render(context.Background(), Request{
		RepoRoot:      root,
		RelPath:       "app.jsonnet",
		Vault:         map[string]any{},
		ModuleSecrets: fakeModuleSecrets{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(resp.Body), `"value": 3`) {
		t.Fatalf("body does not contain hidden helper result: %s", resp.Body)
	}
}

func TestJsonnetRendererPreservesRawJsonnetImportStringWithoutModuleSecrets(t *testing.T) {
	for _, name := range []string{"snippet.jsonnet", "snippet.libsonnet"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			snippet := `{ text: "raw" }
`
			writeRenderTestFile(t, filepath.Join(root, "app.jsonnet"), `{raw: importstr "`+name+`"}`)
			writeRenderTestFile(t, filepath.Join(root, name), snippet)

			resp, err := NewJsonnetRenderer().Render(context.Background(), Request{
				RepoRoot:      root,
				RelPath:       "app.jsonnet",
				Vault:         map[string]any{},
				ModuleSecrets: fakeModuleSecrets{},
			})
			if err != nil {
				t.Fatal(err)
			}

			var got struct {
				Raw string `json:"raw"`
			}
			if err := json.Unmarshal(resp.Body, &got); err != nil {
				t.Fatalf("unmarshal response: %v; body: %s", err, resp.Body)
			}
			if got.Raw != snippet {
				t.Fatalf("raw import = %q, want %q", got.Raw, snippet)
			}
		})
	}
}

func TestJsonnetRendererPreservesRawImportWithoutModuleSecrets(t *testing.T) {
	root := t.TempDir()
	snippet := `{
  helper(x):: x + 1,
}`
	writeRenderTestFile(t, filepath.Join(root, "app.jsonnet"), `{
  jsonnetRaw: importstr "snippet.jsonnet",
  libsonnetRaw: importstr "snippet.libsonnet",
}`)
	writeRenderTestFile(t, filepath.Join(root, "snippet.jsonnet"), snippet)
	writeRenderTestFile(t, filepath.Join(root, "snippet.libsonnet"), snippet)

	resp, err := NewJsonnetRenderer().Render(context.Background(), Request{
		RepoRoot:      root,
		RelPath:       "app.jsonnet",
		Vault:         map[string]any{},
		ModuleSecrets: fakeModuleSecrets{},
	})
	if err != nil {
		t.Fatal(err)
	}
	body := string(resp.Body)
	for _, field := range []string{"jsonnetRaw", "libsonnetRaw"} {
		want := `"` + field + `": "{\n  helper(x):: x + 1,\n}"`
		if !strings.Contains(body, want) {
			t.Fatalf("body does not contain raw snippet %s: %s", field, body)
		}
	}
	if strings.Contains(body, "local mergeSecrets") || strings.Contains(body, "kalip.withSecrets") {
		t.Fatalf("raw import contains module wrapper: %s", body)
	}
}

func TestJsonnetRendererPreservesRawImportsWithModuleSecrets(t *testing.T) {
	root := t.TempDir()
	snippet := `{
  password: kalip.secrets.password,
}`
	writeRenderTestFile(t, filepath.Join(root, "app.jsonnet"), `{
  rawString: importstr "snippet.libsonnet",
  rawBytes: importbin "snippet.libsonnet",
  evaluated: import "snippet.libsonnet",
}`)
	writeRenderTestFile(t, filepath.Join(root, "snippet.libsonnet"), snippet)

	resp, err := NewJsonnetRenderer().Render(context.Background(), Request{
		RepoRoot: root,
		RelPath:  "app.jsonnet",
		Vault:    map[string]any{},
		ModuleSecrets: fakeModuleSecrets{
			filepath.Join(root, "snippet.libsonnet"): map[string]any{"password": "SECRET"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	var got struct {
		RawString string            `json:"rawString"`
		RawBytes  []int             `json:"rawBytes"`
		Evaluated map[string]string `json:"evaluated"`
	}
	if err := json.Unmarshal(resp.Body, &got); err != nil {
		t.Fatalf("unmarshal response: %v; body: %s", err, resp.Body)
	}
	if got.RawString != snippet {
		t.Fatalf("raw string import = %q, want %q", got.RawString, snippet)
	}
	if len(got.RawBytes) != len(snippet) {
		t.Fatalf("raw binary length = %d, want %d", len(got.RawBytes), len(snippet))
	}
	for index, want := range []byte(snippet) {
		if got.RawBytes[index] != int(want) {
			t.Fatalf("raw binary byte %d = %d, want %d", index, got.RawBytes[index], want)
		}
	}
	if got.Evaluated["password"] != "SECRET" {
		t.Fatalf("evaluated import did not receive module secrets: %s", resp.Body)
	}
	if strings.Contains(got.RawString, "SECRET") || strings.Contains(got.RawString, "local mergeSecrets") || strings.Contains(got.RawString, "kalip.withSecrets") {
		t.Fatalf("raw import leaked wrapper/secrets: %q", got.RawString)
	}
}

func TestJsonnetRendererRejectsForgeableWrappedRawImportWithModuleSecrets(t *testing.T) {
	for name, app := range map[string]string{
		"importstr": `{raw: importstr "\u0000kalip-wrap\u0000snippet.libsonnet"}`,
		"importbin": `{raw: importbin "\u0000kalip-wrap\u0000snippet.libsonnet"}`,
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			writeRenderTestFile(t, filepath.Join(root, "app.jsonnet"), app)
			writeRenderTestFile(t, filepath.Join(root, "snippet.libsonnet"), `{
  password: kalip.secrets.password,
}`)

			_, err := NewJsonnetRenderer().Render(context.Background(), Request{
				RepoRoot: root,
				RelPath:  "app.jsonnet",
				Vault:    map[string]any{},
				ModuleSecrets: fakeModuleSecrets{
					filepath.Join(root, "snippet.libsonnet"): map[string]any{"password": "SECRET"},
				},
			})
			if err == nil || !strings.Contains(err.Error(), "reserved internal wrapper prefix") {
				t.Fatalf("expected reserved wrapper import error, got %v", err)
			}
		})
	}
}

func TestJsonnetRendererPreservesThisFileWithModuleSecrets(t *testing.T) {
	root := t.TempDir()
	appPath := filepath.Join(root, "app.jsonnet")
	libPath := filepath.Join(root, "lib.libsonnet")
	writeRenderTestFile(t, appPath, `{
  here: std.thisFile,
  lib: import "lib.libsonnet",
}`)
	writeRenderTestFile(t, libPath, `{
  here: std.thisFile,
}`)

	resp, err := NewJsonnetRenderer().Render(context.Background(), Request{
		RepoRoot: root,
		RelPath:  "app.jsonnet",
		Vault:    map[string]any{},
		ModuleSecrets: fakeModuleSecrets{
			appPath: map[string]any{"appSecret": "entry"},
			libPath: map[string]any{"libSecret": "imported"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	var got struct {
		Here string `json:"here"`
		Lib  struct {
			Here string `json:"here"`
		} `json:"lib"`
	}
	if err := json.Unmarshal(resp.Body, &got); err != nil {
		t.Fatalf("unmarshal response: %v; body: %s", err, resp.Body)
	}
	if got.Here != appPath {
		t.Fatalf("entry std.thisFile = %q, want %q; body: %s", got.Here, appPath, resp.Body)
	}
	if got.Lib.Here != libPath {
		t.Fatalf("imported std.thisFile = %q, want %q; body: %s", got.Lib.Here, libPath, resp.Body)
	}
}

func TestJsonnetRendererDecodesEscapedEvaluatedImportPaths(t *testing.T) {
	root := t.TempDir()
	libPath := filepath.Join(root, "lib.libsonnet")
	writeRenderTestFile(t, filepath.Join(root, "app.jsonnet"), `import "lib\u002elibsonnet"`)
	writeRenderTestFile(t, libPath, `{
  ok: true,
  token: kalip.secrets.token,
}`)

	resp, err := NewJsonnetRenderer().Render(context.Background(), Request{
		RepoRoot: root,
		RelPath:  "app.jsonnet",
		Vault:    map[string]any{},
		ModuleSecrets: fakeModuleSecrets{
			libPath: map[string]any{"token": "SECRET"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	body := string(resp.Body)
	for _, want := range []string{`"ok": true`, `"token": "SECRET"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("body does not contain %s: %s", want, body)
		}
	}
}

func TestJsonnetRendererPreservesHiddenFieldsWithModuleSecrets(t *testing.T) {
	root := t.TempDir()
	writeRenderTestFile(t, filepath.Join(root, "app.jsonnet"), `local lib = import "lib.libsonnet";
{
  value: lib.helper(2),
  secret: lib.secret,
}`)
	writeRenderTestFile(t, filepath.Join(root, "lib.libsonnet"), `{
  helper(x):: x + 1,
}`)

	resp, err := NewJsonnetRenderer().Render(context.Background(), Request{
		RepoRoot: root,
		RelPath:  "app.jsonnet",
		Vault:    map[string]any{},
		ModuleSecrets: fakeModuleSecrets{
			filepath.Join(root, "lib.libsonnet"): map[string]any{"secret": "merged"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	body := string(resp.Body)
	for _, want := range []string{`"value": 3`, `"secret": "merged"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("body does not contain %s: %s", want, body)
		}
	}
}

func TestJsonnetRendererSecretScalarOverridesErrorPlaceholder(t *testing.T) {
	root := t.TempDir()
	writeRenderTestFile(t, filepath.Join(root, "app.jsonnet"), `{
  password: error "missing secret",
}`)

	resp, err := NewJsonnetRenderer().Render(context.Background(), Request{
		RepoRoot: root,
		RelPath:  "app.jsonnet",
		Vault:    map[string]any{},
		ModuleSecrets: fakeModuleSecrets{
			filepath.Join(root, "app.jsonnet"): map[string]any{"password": "SECRET"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(resp.Body), `"password": "SECRET"`) {
		t.Fatalf("body does not contain secret override: %s", resp.Body)
	}
}

func TestJsonnetRendererMergesArrayObjectsPositionally(t *testing.T) {
	root := t.TempDir()
	writeRenderTestFile(t, filepath.Join(root, "app.jsonnet"), `{
  services: [
    { name: "api", port: 8080 },
    { name: "worker", port: 9090 },
  ],
}`)

	resp, err := NewJsonnetRenderer().Render(context.Background(), Request{
		RepoRoot: root,
		RelPath:  "app.jsonnet",
		Vault:    map[string]any{},
		ModuleSecrets: fakeModuleSecrets{
			filepath.Join(root, "app.jsonnet"): map[string]any{
				"services": []any{
					map[string]any{"password": "api-secret"},
					map[string]any{"password": "worker-secret"},
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	body := string(resp.Body)
	for _, want := range []string{
		`"name": "api"`,
		`"port": 8080`,
		`"password": "api-secret"`,
		`"name": "worker"`,
		`"port": 9090`,
		`"password": "worker-secret"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("body does not contain %s: %s", want, body)
		}
	}
}

func TestJsonnetRendererPreservesArrayTailAndAppendsSecretTail(t *testing.T) {
	root := t.TempDir()
	writeRenderTestFile(t, filepath.Join(root, "app.jsonnet"), `{
  services: [
    { name: "api" },
    { name: "worker" },
  ],
  extras: [
    { name: "existing" },
  ],
}`)

	resp, err := NewJsonnetRenderer().Render(context.Background(), Request{
		RepoRoot: root,
		RelPath:  "app.jsonnet",
		Vault:    map[string]any{},
		ModuleSecrets: fakeModuleSecrets{
			filepath.Join(root, "app.jsonnet"): map[string]any{
				"services": []any{
					map[string]any{"password": "api-secret"},
				},
				"extras": []any{
					map[string]any{"password": "existing-secret"},
					map[string]any{"name": "secret-only"},
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	body := string(resp.Body)
	for _, want := range []string{
		`"name": "worker"`,
		`"password": "api-secret"`,
		`"password": "existing-secret"`,
		`"name": "secret-only"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("body does not contain %s: %s", want, body)
		}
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

type fakeModuleSecrets map[string]any

func (f fakeModuleSecrets) LoadModuleSecrets(_ context.Context, path string) (any, string, error) {
	for key, value := range f {
		if samePath(key, path) {
			return value, key + ".secrets.sops.json", nil
		}
	}
	return map[string]any{}, "", nil
}

func samePath(a, b string) bool {
	absA, errA := filepath.Abs(a)
	absB, errB := filepath.Abs(b)
	return errA == nil && errB == nil && absA == absB
}

func writeRenderTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
