package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestRunRenderCommandReadsSOPSAgeKeyFromStdin(t *testing.T) {
	root := renderCommandFixture(t, "stdin-age-key")
	var stdout, stderr bytes.Buffer

	err := runRenderCommand(context.Background(), []string{
		"--repo-root", root,
		"--sops-age-key-file", "-",
		"app.jsonnet",
	}, strings.NewReader("stdin-age-key\n"), &stdout, &stderr)
	if err != nil {
		t.Fatalf("runRenderCommand error: %v; stderr=%s", err, stderr.String())
	}
	assertRenderedCLISecret(t, stdout.Bytes())
}

func TestRunRenderCommandReadsSOPSAgeKeyFromRepoFile(t *testing.T) {
	root := renderCommandFixture(t, "file-age-key")
	keyPath := filepath.Join(root, ".secrets", "sops-age-key.txt")
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("file-age-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer

	err := runRenderCommand(context.Background(), []string{
		"--repo-root", root,
		"--sops-age-key-file", ".secrets/sops-age-key.txt",
		"app.jsonnet",
	}, strings.NewReader("unused"), &stdout, &stderr)
	if err != nil {
		t.Fatalf("runRenderCommand error: %v; stderr=%s", err, stderr.String())
	}
	assertRenderedCLISecret(t, stdout.Bytes())
}

func TestReadSOPSAgeKeyRejectsFileOutsideRepo(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(filepath.Dir(root), "outside-age-key.txt")
	if err := os.WriteFile(outside, []byte("age-key"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, _, err := readSOPSAgeKey(root, "../outside-age-key.txt", strings.NewReader(""))
	if err == nil {
		t.Fatal("expected repo containment error")
	}
}

func TestRunRenderCommandPreventsImportingRepoKeyFile(t *testing.T) {
	root := renderCommandFixture(t, "file-age-key")
	keyPath := filepath.Join(root, ".secrets", "sops-age-key.txt")
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("file-age-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "app.jsonnet"), []byte(`{leaked: importstr '.secrets/sops-age-key.txt'}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer

	err := runRenderCommand(context.Background(), []string{
		"--repo-root", root,
		"--sops-age-key-file", ".secrets/sops-age-key.txt",
		"app.jsonnet",
	}, strings.NewReader("unused"), &stdout, &stderr)
	if err == nil {
		t.Fatal("expected excluded import error")
	}
	if strings.Contains(stdout.String(), "file-age-key") || strings.Contains(err.Error(), "file-age-key") {
		t.Fatal("render leaked the repo-local SOPS age key")
	}
}

func TestRunRenderCommandWithRealSOPS(t *testing.T) {
	ageKeygenPath, err := exec.LookPath("age-keygen")
	if err != nil {
		t.Skip("age-keygen is not installed")
	}
	sopsPath, err := exec.LookPath("sops")
	if err != nil {
		t.Skip("sops is not installed")
	}

	keyOutput, err := exec.Command(ageKeygenPath).Output()
	if err != nil {
		t.Fatalf("generate disposable age identity: %v", err)
	}
	privateKey := ""
	for _, line := range strings.Split(string(keyOutput), "\n") {
		if strings.HasPrefix(line, "AGE-SECRET-KEY-") {
			privateKey = line
			break
		}
	}
	if privateKey == "" {
		t.Fatal("age-keygen output did not contain a private identity")
	}

	recipientCommand := exec.Command(ageKeygenPath, "-y")
	recipientCommand.Stdin = strings.NewReader(privateKey + "\n")
	recipientOutput, err := recipientCommand.Output()
	if err != nil {
		t.Fatalf("derive disposable age recipient: %v", err)
	}
	recipient := strings.TrimSpace(string(recipientOutput))

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "app.jsonnet"), []byte(`{public: true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	plaintextPath := filepath.Join(t.TempDir(), "app.secrets.json")
	if err := os.WriteFile(plaintextPath, []byte(`{"secret":"real-sops-secret"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	encryptCommand := exec.Command(sopsPath,
		"--encrypt",
		"--age", recipient,
		"--input-type", "json",
		"--output-type", "json",
		"--filename-override", "app.secrets.sops.json",
		plaintextPath,
	)
	encrypted, err := encryptCommand.Output()
	if err != nil {
		t.Fatalf("encrypt disposable module secrets: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "app.secrets.sops.json"), encrypted, 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	err = runRenderCommand(context.Background(), []string{
		"--repo-root", root,
		"--sops-age-key-file", "-",
		"app.jsonnet",
	}, strings.NewReader(privateKey+"\n"), &stdout, &stderr)
	if err != nil {
		t.Fatalf("runRenderCommand with real SOPS error: %v; stderr=%s", err, stderr.String())
	}
	var got map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatalf("rendered body is not JSON: %v\n%s", err, stdout.Bytes())
	}
	if got["public"] != true || got["secret"] != "real-sops-secret" {
		t.Fatalf("rendered body = %#v, want real SOPS-decrypted secret", got)
	}
}

func TestRunRenderCommandRendersYAMLWithSiblingOverlayAndStdinAgeKey(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("stub sops shell script requires a POSIX shell")
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "service.yaml"), []byte("database:\n  host: public.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "service.secrets.sops.yaml"), []byte("ciphertext"), 0o600); err != nil {
		t.Fatal(err)
	}
	binDir := t.TempDir()
	script := `#!/bin/sh
if [ "${SOPS_AGE_KEY:-}" != "cli-age-key" ]; then exit 41; fi
if [ -n "${SOPS_AGE_KEY_FILE:-}" ]; then exit 42; fi
printf '%s' '{"database":{"credential":"injected-placeholder"}}'
`
	if err := os.WriteFile(filepath.Join(binDir, "sops"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("SOPS_AGE_KEY", "inherited-wrong-key")
	t.Setenv("SOPS_AGE_KEY_FILE", "/inherited/wrong/key-file")

	var stdout, stderr bytes.Buffer
	err := runRenderCommand(context.Background(), []string{
		"--repo-root", root,
		"--sops-age-key-file", "-",
		"service.yaml",
	}, strings.NewReader("cli-age-key\n"), &stdout, &stderr)
	if err != nil {
		t.Fatalf("runRenderCommand error: %v; stderr=%s", err, stderr.String())
	}
	var got map[string]any
	if err := yaml.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatalf("rendered body is not YAML: %v\n%s", err, stdout.Bytes())
	}
	database := got["database"].(map[string]any)
	if database["host"] != "public.example" || database["credential"] != "injected-placeholder" {
		t.Fatalf("database = %#v", database)
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q, want empty", stderr.String())
	}
}

func TestRunRenderCommandYAMLFailureRedactsSOPSOutput(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("stub sops shell script requires a POSIX shell")
	}
	const stdoutMarker = "CLI_STDOUT_SENSITIVE_MARKER"
	const stderrMarker = "CLI_STDERR_SENSITIVE_MARKER"
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "service.yaml"), []byte("public: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "service.secrets.sops.json"), []byte("ciphertext"), 0o600); err != nil {
		t.Fatal(err)
	}
	binDir := t.TempDir()
	script := "#!/bin/sh\nprintf '%s' '" + stdoutMarker + "'\nprintf '%s' '" + stderrMarker + "' >&2\nexit 9\n"
	if err := os.WriteFile(filepath.Join(binDir, "sops"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	var stdout, stderr bytes.Buffer
	err := runRenderCommand(context.Background(), []string{"--repo-root", root, "service.yaml"}, strings.NewReader(""), &stdout, &stderr)
	if err == nil {
		t.Fatal("expected render error")
	}
	combined := err.Error() + stderr.String() + stdout.String()
	if strings.Contains(combined, stdoutMarker) || strings.Contains(combined, stderrMarker) {
		t.Fatal("CLI render leaked SOPS output")
	}
}

func renderCommandFixture(t *testing.T, expectedAgeKey string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("stub sops shell script requires a POSIX shell")
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "app.jsonnet"), []byte(`{public: true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "app.secrets.sops.json"), []byte("ciphertext"), 0o600); err != nil {
		t.Fatal(err)
	}

	binDir := t.TempDir()
	script := `#!/bin/sh
if [ "${SOPS_AGE_KEY:-}" != "${EXPECTED_SOPS_AGE_KEY:-}" ]; then exit 41; fi
if [ -n "${SOPS_AGE_KEY_FILE:-}" ]; then exit 42; fi
printf '%s' '{"secret":"merged-by-kalip"}'
`
	if err := os.WriteFile(filepath.Join(binDir, "sops"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("EXPECTED_SOPS_AGE_KEY", expectedAgeKey)
	t.Setenv("SOPS_AGE_KEY", "inherited-wrong-key")
	t.Setenv("SOPS_AGE_KEY_FILE", "/inherited/wrong/key-file")
	return root
}

func assertRenderedCLISecret(t *testing.T, body []byte) {
	t.Helper()
	var got map[string]any
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("rendered body is not JSON: %v\n%s", err, body)
	}
	if got["public"] != true || got["secret"] != "merged-by-kalip" {
		t.Fatalf("rendered body = %#v, want public and merged secret fields", got)
	}
	if got := os.Getenv("SOPS_AGE_KEY"); got != "inherited-wrong-key" {
		t.Fatalf("parent SOPS_AGE_KEY = %q, want inherited value unchanged", got)
	}
}
