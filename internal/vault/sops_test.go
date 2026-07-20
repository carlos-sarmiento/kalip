package vault

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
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

func TestFindModuleSecretsPrefersFullFilename(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "app.libsonnet")
	writeFile(t, target, "{}")
	writeFile(t, filepath.Join(root, "app.secrets.sops.json"), `{"value":"stem"}`)
	writeFile(t, filepath.Join(root, "app.libsonnet.secrets.sops.json"), `{"value":"full"}`)

	loader := NewSOPSLoader(nil)
	got, ok, err := loader.findModuleSecrets(target)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("expected module secrets")
	}
	if got != filepath.Join(root, "app.libsonnet.secrets.sops.json") {
		t.Fatalf("module secrets = %q, want full filename secrets", got)
	}
}

func TestFindModuleSecretsFallsBackToStemFilename(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "app.jsonnet")
	writeFile(t, target, "{}")
	writeFile(t, filepath.Join(root, "app.secrets.sops.json"), `{"value":"stem"}`)

	loader := NewSOPSLoader(nil)
	got, ok, err := loader.findModuleSecrets(target)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("expected module secrets")
	}
	if got != filepath.Join(root, "app.secrets.sops.json") {
		t.Fatalf("module secrets = %q, want stem filename secrets", got)
	}
}

func TestFindModuleSecretsRejectsSymlinkedSecrets(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "app.libsonnet")
	writeFile(t, target, "{}")
	outside := filepath.Join(t.TempDir(), "app.libsonnet.secrets.sops.json")
	writeFile(t, outside, `{"value":"secret"}`)
	if err := os.Symlink(outside, filepath.Join(root, "app.libsonnet.secrets.sops.json")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	loader := NewSOPSLoader(nil)
	_, ok, err := loader.findModuleSecrets(target)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("expected symlinked module secrets to be ignored")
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

// TestFindReturnsEmptyPathOnError locks the find -> loadPath invariant: every
// error path of find and findModuleSecrets must return an empty vault path
// (loadPath and callers key logging on a non-empty path meaning success).
func TestFindReturnsEmptyPathOnError(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "app.jsonnet")
	writeFile(t, target, "{}")

	loader := NewSOPSLoader([]string{"../vault.sops.yaml"})
	path, ok, err := loader.find(target)
	if err == nil {
		t.Fatal("expected error")
	}
	if path != "" || ok {
		t.Fatalf("find error must return empty path, got (%q, %v)", path, ok)
	}

	missingDir := filepath.Join(root, "does-not-exist", "app.jsonnet")
	path, ok, err = loader.findModuleSecrets(missingDir)
	if err == nil {
		t.Fatal("expected error for missing target directory")
	}
	if path != "" || ok {
		t.Fatalf("findModuleSecrets error must return empty path, got (%q, %v)", path, ok)
	}
}

// TestLoadPathReturnsEmptyPathOnFindError asserts loadPath discards any vault
// path it is handed alongside a find error, even a non-empty one.
func TestLoadPathReturnsEmptyPathOnFindError(t *testing.T) {
	loader := NewSOPSLoader(nil)
	findErr := errors.New("boom")
	value, path, err := loader.loadPath(context.Background(), "/leaked/partial/path", true, findErr)
	if !errors.Is(err, findErr) {
		t.Fatalf("err = %v, want find error", err)
	}
	if path != "" {
		t.Fatalf("path = %q, want empty on find error", path)
	}
	if value != nil {
		t.Fatalf("value = %v, want nil on find error", value)
	}
}

// stubSops writes a fake sops shell script into a fresh temp dir and prepends
// it to PATH. Call before NewSOPSLoader (the loader resolves sops from PATH at
// construction). The real sops binary is not required for any of these tests.
func stubSops(t *testing.T, script string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("stub sops shell script requires a POSIX shell")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "sops"), []byte("#!/bin/sh\n"+script+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// vaultFixture creates a target file and an adjacent vault file and returns
// both paths.
func vaultFixture(t *testing.T) (targetPath, vaultPath string) {
	t.Helper()
	root := t.TempDir()
	targetPath = filepath.Join(root, "app.jsonnet")
	writeFile(t, targetPath, "{}")
	vaultPath = filepath.Join(root, "app.sops.json")
	writeFile(t, vaultPath, `{"ciphertext":"irrelevant to the stub"}`)
	return targetPath, vaultPath
}

func TestLoadDecryptsAndParses(t *testing.T) {
	stubSops(t, `printf '%s' '{"username":"admin","nested":{"count":2}}'`)
	target, vaultPath := vaultFixture(t)

	loader := NewSOPSLoader(nil)
	value, gotPath, err := loader.Load(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != vaultPath {
		t.Fatalf("vault path = %q, want %q", gotPath, vaultPath)
	}
	want := map[string]any{"username": "admin", "nested": map[string]any{"count": 2.0}}
	if !reflect.DeepEqual(value, want) {
		t.Fatalf("value = %#v, want %#v", value, want)
	}
}

func TestWithAgeKeyOverridesInheritedSOPSAgeEnvironmentForChildOnly(t *testing.T) {
	const injectedKey = "AGE-SECRET-KEY-1TEST"
	t.Setenv("SOPS_AGE_KEY", "inherited-wrong-key")
	t.Setenv("SOPS_AGE_KEY_FILE", "/inherited/wrong/key-file")
	t.Setenv("SOPS_AGE_KEY_CMD", "inherited-wrong-command")
	t.Setenv("EXPECTED_SOPS_AGE_KEY", injectedKey)
	stubSops(t, `
if [ "${SOPS_AGE_KEY:-}" != "${EXPECTED_SOPS_AGE_KEY}" ]; then exit 41; fi
if [ -n "${SOPS_AGE_KEY_FILE:-}" ]; then exit 42; fi
if [ -n "${SOPS_AGE_KEY_CMD:-}" ]; then exit 43; fi
printf '%s' '{"ok":true}'
`)
	target, _ := vaultFixture(t)

	loader := NewSOPSLoader(nil).WithAgeKey(injectedKey)
	value, _, err := loader.Load(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(value, map[string]any{"ok": true}) {
		t.Fatalf("value = %#v, want injected-key response", value)
	}
	if got := os.Getenv("SOPS_AGE_KEY"); got != "inherited-wrong-key" {
		t.Fatalf("parent SOPS_AGE_KEY = %q, want inherited value unchanged", got)
	}
}

// TestLoadErrorNeverLeaksSopsOutput is the regression test for the plaintext
// leak: markers emitted by a failing sops on stdout (partial plaintext) and
// stderr (key material / diagnostics) must never appear in the returned error.
func TestLoadErrorNeverLeaksSopsOutput(t *testing.T) {
	const stdoutMarker = "STDOUT_PLAINTEXT_MARKER"
	const stderrMarker = "STDERR_KEYMATERIAL_MARKER"
	stubSops(t, `printf '%s' '`+stdoutMarker+`'
printf '%s' '`+stderrMarker+`' >&2
exit 3`)
	target, _ := vaultFixture(t)

	loader := NewSOPSLoader(nil)
	_, _, err := loader.Load(context.Background(), target)
	if err == nil {
		t.Fatal("expected decrypt error")
	}
	msg := err.Error()
	if strings.Contains(msg, stdoutMarker) {
		t.Fatalf("error leaks sops stdout: %q", msg)
	}
	if strings.Contains(msg, stderrMarker) {
		t.Fatalf("error leaks sops stderr: %q", msg)
	}
	if !strings.Contains(msg, "status 3") {
		t.Fatalf("error should report exit status, got %q", msg)
	}
}

func TestLoadMalformedJSONFails(t *testing.T) {
	stubSops(t, `printf '%s' '{"unterminated'`)
	target, _ := vaultFixture(t)

	loader := NewSOPSLoader(nil)
	_, gotPath, err := loader.Load(context.Background(), target)
	if err == nil {
		t.Fatal("expected JSON parse error")
	}
	if !strings.Contains(err.Error(), "parse decrypted vault JSON") {
		t.Fatalf("err = %v, want parse error", err)
	}
	if gotPath == "" {
		t.Fatal("expected vault path alongside parse error")
	}
}

func TestLoadNullOutputBecomesEmptyObject(t *testing.T) {
	stubSops(t, `printf '%s' 'null'`)
	target, vaultPath := vaultFixture(t)

	loader := NewSOPSLoader(nil)
	value, gotPath, err := loader.Load(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != vaultPath {
		t.Fatalf("vault path = %q, want %q", gotPath, vaultPath)
	}
	if !reflect.DeepEqual(value, map[string]any{}) {
		t.Fatalf("value = %#v, want empty object for null vault", value)
	}
}

func TestLoadEmptyOutputFails(t *testing.T) {
	stubSops(t, `exit 0`)
	target, _ := vaultFixture(t)

	loader := NewSOPSLoader(nil)
	_, _, err := loader.Load(context.Background(), target)
	if err == nil {
		t.Fatal("expected error for empty decrypt output")
	}
	if !strings.Contains(err.Error(), "produced no output") {
		t.Fatalf("err = %v, want empty-output error", err)
	}
}

func TestLoadWhitespaceOnlyOutputFails(t *testing.T) {
	stubSops(t, `printf '%s' '   '`)
	target, _ := vaultFixture(t)

	loader := NewSOPSLoader(nil)
	_, _, err := loader.Load(context.Background(), target)
	if err == nil {
		t.Fatal("expected error for whitespace-only decrypt output")
	}
}

// TestLoadAllowsNonObjectTopLevel documents that the plain vault path (unlike
// module secrets) accepts any JSON top-level value.
func TestLoadAllowsNonObjectTopLevel(t *testing.T) {
	stubSops(t, `printf '%s' '["a","b"]'`)
	target, _ := vaultFixture(t)

	loader := NewSOPSLoader(nil)
	value, _, err := loader.Load(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(value, []any{"a", "b"}) {
		t.Fatalf("value = %#v, want array", value)
	}
}

func TestLoadModuleSecretsRejectsNonObject(t *testing.T) {
	stubSops(t, `printf '%s' '["not","an","object"]'`)
	root := t.TempDir()
	target := filepath.Join(root, "app.libsonnet")
	writeFile(t, target, "{}")
	writeFile(t, filepath.Join(root, "app.libsonnet.secrets.sops.json"), "ciphertext")

	loader := NewSOPSLoader(nil)
	_, gotPath, err := loader.LoadModuleSecrets(context.Background(), target)
	if err == nil {
		t.Fatal("expected non-object module secrets error")
	}
	if !strings.Contains(err.Error(), "must be a JSON object") {
		t.Fatalf("err = %v, want JSON object shape error", err)
	}
	if !strings.Contains(err.Error(), "array") {
		t.Fatalf("err = %v, want actual type in message", err)
	}
	if gotPath == "" {
		t.Fatal("expected vault path alongside shape error")
	}
}

func TestLoadModuleSecretsAcceptsObject(t *testing.T) {
	stubSops(t, `printf '%s' '{"token":"secret"}'`)
	root := t.TempDir()
	target := filepath.Join(root, "app.libsonnet")
	writeFile(t, target, "{}")
	secretsPath := filepath.Join(root, "app.libsonnet.secrets.sops.json")
	writeFile(t, secretsPath, "ciphertext")

	loader := NewSOPSLoader(nil)
	value, gotPath, err := loader.LoadModuleSecrets(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != secretsPath {
		t.Fatalf("path = %q, want %q", gotPath, secretsPath)
	}
	if !reflect.DeepEqual(value, map[string]any{"token": "secret"}) {
		t.Fatalf("value = %#v", value)
	}
}

// TestLoadMissingVaultReturnsEmptyObject covers the !ok branch of loadPath:
// no vault found is not an error and yields an empty secret set. No sops
// binary is needed (or even resolvable) on this path.
func TestLoadMissingVaultReturnsEmptyObject(t *testing.T) {
	t.Setenv("PATH", t.TempDir()) // no sops anywhere on PATH
	root := t.TempDir()
	target := filepath.Join(root, "app.jsonnet")
	writeFile(t, target, "{}")

	loader := NewSOPSLoader(nil)
	value, gotPath, err := loader.Load(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "" {
		t.Fatalf("vault path = %q, want empty for missing vault", gotPath)
	}
	if !reflect.DeepEqual(value, map[string]any{}) {
		t.Fatalf("value = %#v, want empty object", value)
	}
}

func TestLoadFailsWhenSopsBinaryMissing(t *testing.T) {
	t.Setenv("PATH", t.TempDir()) // no sops anywhere on PATH
	target, _ := vaultFixture(t)

	loader := NewSOPSLoader(nil)
	_, gotPath, err := loader.Load(context.Background(), target)
	if err == nil {
		t.Fatal("expected missing sops binary error")
	}
	if !strings.Contains(err.Error(), "locate sops binary") {
		t.Fatalf("err = %v, want locate error", err)
	}
	if gotPath == "" {
		t.Fatal("expected vault path alongside locate error")
	}
}

func TestLoadEnforcesOutputSizeCap(t *testing.T) {
	// Emit ~200 bytes of valid JSON against a 64-byte cap.
	stubSops(t, `printf '{"key":"'; i=0; while [ $i -lt 200 ]; do printf 'a'; i=$((i+1)); done; printf '"}'`)
	target, _ := vaultFixture(t)

	loader := NewSOPSLoader(nil)
	loader.maxOutput = 64
	_, _, err := loader.Load(context.Background(), target)
	if err == nil {
		t.Fatal("expected output size cap error")
	}
	if !strings.Contains(err.Error(), "exceeds 64 byte limit") {
		t.Fatalf("err = %v, want size cap error", err)
	}
	if strings.Contains(err.Error(), "aaaa") {
		t.Fatalf("size cap error leaks decrypted output: %v", err)
	}
}

// TestLoadContextCancellationDoesNotLeakPartialOutput kills a hung stub sops
// via context timeout and verifies partial plaintext it already wrote is not
// interpolated into the error.
func TestLoadContextCancellationDoesNotLeakPartialOutput(t *testing.T) {
	const partialMarker = "PARTIAL_PLAINTEXT_MARKER"
	stubSops(t, `printf '%s' '`+partialMarker+`'
exec sleep 30`)
	target, _ := vaultFixture(t)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	loader := NewSOPSLoader(nil)
	start := time.Now()
	_, _, err := loader.Load(ctx, target)
	if err == nil {
		t.Fatal("expected context cancellation error")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context deadline error", err)
	}
	if strings.Contains(err.Error(), partialMarker) {
		t.Fatalf("error leaks partial plaintext after cancellation: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("cancelled decrypt took %v, expected prompt kill", elapsed)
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
