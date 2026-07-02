package render

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

func TestJsonnetRendererRedactsVaultSecretsInErrors(t *testing.T) {
	const secret = "S3CRET-VALUE-do-not-log"
	cases := map[string]struct {
		content       string
		secretInCause bool
	}{
		"error":  {content: `error std.extVar('vault').password`, secretInCause: true},
		"assert": {content: `assert std.extVar('vault').password == "" : std.extVar('vault').password; {}`, secretInCause: true},
		// parseJson echoes only a fragment of the input into the error.
		"parseJson": {content: `{x: std.parseJson(std.extVar('vault').password)}`},
	}
	for name, tc := range cases {
		content := tc.content
		secretInCause := tc.secretInCause
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			writeRenderTestFile(t, filepath.Join(root, "app.jsonnet"), content)

			_, err := NewJsonnetRenderer().Render(context.Background(), Request{
				RepoRoot: root,
				RelPath:  "app.jsonnet",
				Vault:    map[string]any{"password": secret},
			})
			if err == nil {
				t.Fatal("expected evaluation error")
			}
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("error leaks vault secret: %v", err)
			}
			if !strings.Contains(err.Error(), "redacted") {
				t.Fatalf("error is not marked redacted: %v", err)
			}
			var redacted *redactedError
			if !errors.As(err, &redacted) {
				t.Fatalf("error is not a redactedError: %[1]T %[1]v", err)
			}
			if secretInCause && !strings.Contains(redacted.Cause().Error(), secret) {
				t.Fatalf("redacted cause should retain the original message, got: %v", redacted.Cause())
			}
		})
	}
}

func TestJsonnetRendererRedactsModuleSecretsInErrors(t *testing.T) {
	const secret = "M0DULE-SECRET-do-not-log"
	root := t.TempDir()
	writeRenderTestFile(t, filepath.Join(root, "app.jsonnet"), `import "lib.libsonnet"`)
	writeRenderTestFile(t, filepath.Join(root, "lib.libsonnet"), `error kalip.secrets.password`)

	_, err := NewJsonnetRenderer().Render(context.Background(), Request{
		RepoRoot: root,
		RelPath:  "app.jsonnet",
		Vault:    map[string]any{},
		ModuleSecrets: fakeModuleSecrets{
			filepath.Join(root, "lib.libsonnet"): map[string]any{"password": secret},
		},
	})
	if err == nil {
		t.Fatal("expected evaluation error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error leaks module secret: %v", err)
	}
	if !strings.Contains(err.Error(), "redacted") {
		t.Fatalf("error is not marked redacted: %v", err)
	}
}

func TestJsonnetRendererRedactedErrorKeepsSourceLocation(t *testing.T) {
	root := t.TempDir()
	appPath := filepath.Join(root, "app.jsonnet")
	writeRenderTestFile(t, appPath, `error std.extVar('vault').password`)

	_, err := NewJsonnetRenderer().Render(context.Background(), Request{
		RepoRoot: root,
		RelPath:  "app.jsonnet",
		Vault:    map[string]any{"password": "SECRET"},
	})
	if err == nil {
		t.Fatal("expected evaluation error")
	}
	if !strings.Contains(err.Error(), "app.jsonnet") {
		t.Fatalf("redacted error should keep the source location: %v", err)
	}
}

func TestJsonnetRendererPreservesImporterErrorMessages(t *testing.T) {
	root := t.TempDir()
	writeRenderTestFile(t, filepath.Join(root, "app.jsonnet"), `{value: import "missing.libsonnet"}`)

	_, err := NewJsonnetRenderer().Render(context.Background(), Request{
		RepoRoot: root,
		RelPath:  "app.jsonnet",
		Vault:    map[string]any{},
	})
	if err == nil || !strings.Contains(err.Error(), "couldn't open import") {
		t.Fatalf("expected importer error to be preserved, got %v", err)
	}
}

func TestJsonnetRendererReturnsPromptlyOnCancelledContext(t *testing.T) {
	root := t.TempDir()
	writeRenderTestFile(t, filepath.Join(root, "app.jsonnet"), `{value: 1}`)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := NewJsonnetRenderer().Render(ctx, Request{
		RepoRoot: root,
		RelPath:  "app.jsonnet",
		Vault:    map[string]any{},
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestJsonnetRendererAbandonsEvaluationOnDeadline(t *testing.T) {
	root := t.TempDir()
	// A computation that takes far longer than the deadline; go-jsonnet
	// cannot be interrupted, so Render must return without waiting for it.
	writeRenderTestFile(t, filepath.Join(root, "app.jsonnet"),
		`{value: std.foldl(function(acc, i) acc + i, std.range(1, 50000000), 0)}`)

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := NewJsonnetRenderer().Render(ctx, Request{
		RepoRoot: root,
		RelPath:  "app.jsonnet",
		Vault:    map[string]any{},
	})
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("Render did not return promptly after deadline: took %s", elapsed)
	}
}

func TestJsonnetRendererBoundsRecursionWithMaxStack(t *testing.T) {
	root := t.TempDir()
	writeRenderTestFile(t, filepath.Join(root, "app.jsonnet"), `local f(x) = f(x + 1); f(0)`)

	_, err := NewJsonnetRenderer().Render(context.Background(), Request{
		RepoRoot: root,
		RelPath:  "app.jsonnet",
		Vault:    map[string]any{},
	})
	if err == nil {
		t.Fatal("expected max-stack runtime error")
	}
	if !strings.Contains(err.Error(), "runtime error") {
		t.Fatalf("expected redacted runtime error, got %v", err)
	}
}

func TestJsonnetRendererRejectsOversizedImport(t *testing.T) {
	restore := maxJsonnetImportBytes
	maxJsonnetImportBytes = 128
	defer func() { maxJsonnetImportBytes = restore }()

	root := t.TempDir()
	writeRenderTestFile(t, filepath.Join(root, "app.jsonnet"), `{value: importstr "big.txt"}`)
	writeRenderTestFile(t, filepath.Join(root, "big.txt"), strings.Repeat("a", 256))

	_, err := NewJsonnetRenderer().Render(context.Background(), Request{
		RepoRoot: root,
		RelPath:  "app.jsonnet",
		Vault:    map[string]any{},
	})
	if err == nil || !strings.Contains(err.Error(), "maximum import size") {
		t.Fatalf("expected import size limit error, got %v", err)
	}
}

func TestJsonnetRendererRejectsOversizedEntryFile(t *testing.T) {
	restore := maxJsonnetImportBytes
	maxJsonnetImportBytes = 64
	defer func() { maxJsonnetImportBytes = restore }()

	root := t.TempDir()
	writeRenderTestFile(t, filepath.Join(root, "app.jsonnet"), `{value: "`+strings.Repeat("a", 128)+`"}`)

	_, err := NewJsonnetRenderer().Render(context.Background(), Request{
		RepoRoot: root,
		RelPath:  "app.jsonnet",
		Vault:    map[string]any{},
	})
	if err == nil || !strings.Contains(err.Error(), "maximum import size") {
		t.Fatalf("expected import size limit error, got %v", err)
	}
}

func TestJsonnetRendererRejectsOversizedOutput(t *testing.T) {
	restore := maxJsonnetOutputBytes
	maxJsonnetOutputBytes = 1024
	defer func() { maxJsonnetOutputBytes = restore }()

	root := t.TempDir()
	writeRenderTestFile(t, filepath.Join(root, "app.jsonnet"), `{data: std.repeat("a", 100000)}`)

	_, err := NewJsonnetRenderer().Render(context.Background(), Request{
		RepoRoot: root,
		RelPath:  "app.jsonnet",
		Vault:    map[string]any{},
	})
	if err == nil || !strings.Contains(err.Error(), "maximum output size") {
		t.Fatalf("expected output size limit error, got %v", err)
	}
}

func TestJsonnetRendererWrapsNestedEvaluatedImports(t *testing.T) {
	root := t.TempDir()
	writeRenderTestFile(t, filepath.Join(root, "app.jsonnet"), `local viaLocal = import "one.libsonnet";
{
  fromLocal: viaLocal,
  fromArray: [import "two.libsonnet"],
  fromObject: { inner: import "three.libsonnet" },
  fromCall: std.prune(import "four.libsonnet"),
}`)
	for _, name := range []string{"one", "two", "three", "four"} {
		writeRenderTestFile(t, filepath.Join(root, name+".libsonnet"), `{token: kalip.secrets.token}`)
	}

	loader := fakeModuleSecrets{}
	for _, name := range []string{"one", "two", "three", "four"} {
		loader[filepath.Join(root, name+".libsonnet")] = map[string]any{"token": "secret-" + name}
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
		`"token": "secret-one"`,
		`"token": "secret-two"`,
		`"token": "secret-three"`,
		`"token": "secret-four"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("nested evaluated import missing module secrets %s: %s", want, body)
		}
	}
}

func TestJsonnetRendererNeverWrapsNestedRawImports(t *testing.T) {
	root := t.TempDir()
	snippet := `{ value: "raw" }`
	writeRenderTestFile(t, filepath.Join(root, "app.jsonnet"), `local viaLocal = importstr "snippet.libsonnet";
{
  fromLocal: viaLocal,
  fromArray: [importstr "snippet.libsonnet"],
  fromObject: { inner: importbin "snippet.libsonnet" },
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
		FromLocal  string `json:"fromLocal"`
		FromArray  []string
		FromObject struct {
			Inner []int `json:"inner"`
		} `json:"fromObject"`
	}
	if err := json.Unmarshal(resp.Body, &got); err != nil {
		t.Fatalf("unmarshal response: %v; body: %s", err, resp.Body)
	}
	if got.FromLocal != snippet {
		t.Fatalf("raw import via local = %q, want %q", got.FromLocal, snippet)
	}
	body := string(resp.Body)
	for _, banned := range []string{"SECRET", "mergeSecrets", "kalip.withSecrets"} {
		if strings.Contains(body, banned) {
			t.Fatalf("raw import gained wrapper/secrets (%s): %s", banned, body)
		}
	}
	if len(got.FromObject.Inner) != len(snippet) {
		t.Fatalf("raw binary length = %d, want %d", len(got.FromObject.Inner), len(snippet))
	}
}

func TestJsonnetStringUnescape(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		wantErr string
	}{
		{name: "plain", input: "hello", want: "hello"},
		{name: "empty", input: "", want: ""},
		{name: "double quote", input: `\"`, want: `"`},
		{name: "single quote", input: `\'`, want: `'`},
		{name: "backslash", input: `\\`, want: `\`},
		{name: "forward slash", input: `\/`, want: `/`},
		{name: "backspace", input: `\b`, want: "\b"},
		{name: "form feed", input: `\f`, want: "\f"},
		{name: "newline", input: `\n`, want: "\n"},
		{name: "carriage return", input: `\r`, want: "\r"},
		{name: "tab", input: `\t`, want: "\t"},
		{name: "all simple escapes mixed", input: `a\"b\'c\\d\/e\bf\fg\nh\ri\tj`, want: "a\"b'c\\d/e\bf\fg\nh\ri\tj"},
		{name: "bmp unicode", input: `\u0041`, want: "A"},
		{name: "bmp unicode non-ascii", input: `\u00e9`, want: "\u00e9"},
		{name: "bmp unicode uppercase hex", input: `\u00E9`, want: "\u00e9"},
		{name: "surrogate pair", input: `\ud83d\ude00`, want: "\U0001F600"},
		{name: "surrogate pair in text", input: `x\ud83d\ude00y`, want: "x\U0001F600y"},
		// A lone low surrogate is treated as the high half of a pair, matching
		// go-jsonnet's parser.StringUnescape: the following \uXXXX cannot form a
		// valid pair, so utf16.DecodeRune yields U+FFFD.
		{name: "low surrogate followed by low surrogate", input: `\ude00\ude00`, want: "�"},
		{name: "truncated backslash", input: `\`, wantErr: "truncated escape sequence"},
		{name: "unknown escape", input: `\x`, wantErr: "unknown escape sequence"},
		{name: "truncated unicode", input: `\u12`, wantErr: "truncated unicode escape sequence"},
		{name: "malformed unicode hex", input: `\uzzzz`, wantErr: "malformed"},
		{name: "lone high surrogate at end", input: `\ud83d`, wantErr: "truncated unicode surrogate pair"},
		{name: "high surrogate followed by text", input: `\ud83dxxxxxx`, wantErr: "missing low surrogate"},
		{name: "high surrogate with truncated low", input: `\ud83d\u12`, wantErr: "surrogate"},
		{name: "high surrogate with malformed low", input: `\ud83d\uzzzz`, wantErr: "malformed"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := jsonnetStringUnescape(tc.input)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("jsonnetStringUnescape(%q) error = %v, want containing %q", tc.input, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("jsonnetStringUnescape(%q) error = %v", tc.input, err)
			}
			if got != tc.want {
				t.Fatalf("jsonnetStringUnescape(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestInsideRoot(t *testing.T) {
	sep := string(filepath.Separator)
	root := filepath.Join(sep+"srv", "repo")
	tests := []struct {
		name      string
		candidate string
		want      bool
	}{
		{name: "root itself", candidate: root, want: true},
		{name: "direct child", candidate: filepath.Join(root, "file.jsonnet"), want: true},
		{name: "nested child", candidate: filepath.Join(root, "a", "b", "c"), want: true},
		{name: "parent", candidate: filepath.Join(sep+"srv", ""), want: false},
		{name: "sibling", candidate: filepath.Join(sep+"srv", "other"), want: false},
		{name: "sibling sharing prefix", candidate: root + "-evil", want: false},
		{name: "sibling sharing prefix with child", candidate: filepath.Join(root+"-evil", "x"), want: false},
		{name: "outside entirely", candidate: filepath.Join(sep+"etc", "passwd"), want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := insideRoot(root, tc.candidate); got != tc.want {
				t.Fatalf("insideRoot(%q, %q) = %v, want %v", root, tc.candidate, got, tc.want)
			}
		})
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
