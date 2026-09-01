package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/carlos-sarmiento/kalip/internal/kalipinit"
)

func TestBinaryFetchesConfiguredFile(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if got, want := request.Header.Get("Authorization"), "Bearer integration-token"; got != want {
			t.Errorf("Authorization = %q, want %q", got, want)
		}
		_, _ = response.Write([]byte("installed: true\n"))
	}))
	defer server.Close()

	root := t.TempDir()
	binary := buildBinary(t, root)

	tokenPath := filepath.Join(root, "token")
	if err := os.WriteFile(tokenPath, []byte("integration-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(root, "rendered", "config.yaml")
	command := exec.Command(binary, "--mode", "0600")
	command.Env = append(withoutInitEnvironment(os.Environ()),
		kalipinit.EnvURL+"="+server.URL+"/configs/service/config.yaml",
		kalipinit.EnvDestination+"="+destination,
		kalipinit.EnvTokenFile+"="+tokenPath,
	)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("run: %v\n%s", err, output)
	}
	if !strings.Contains(string(output), "kalip-init: installed 1 rendered file(s)") {
		t.Fatalf("output = %q", output)
	}
	body, err := os.ReadFile(destination)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(body), "installed: true\n"; got != want {
		t.Fatalf("config = %q, want %q", got, want)
	}
	metadata, err := os.Stat(destination)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := metadata.Mode().Perm(), os.FileMode(0o600); got != want {
		t.Fatalf("mode = %04o, want %04o", got, want)
	}
}

func TestBinaryWithoutConfigurationWarnsAndSucceeds(t *testing.T) {
	binary := buildBinary(t, t.TempDir())
	command := exec.Command(binary)
	command.Env = withoutInitEnvironment(os.Environ())
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("run: %v\n%s", err, output)
	}
	if got, want := string(output), "kalip-init: warning: no KALIP_INIT_* configuration found; no configuration file was downloaded from Kalip. The service may be unconfigured and may fail to start.\n"; got != want {
		t.Fatalf("output = %q, want %q", got, want)
	}
}

func TestBinaryPartialConfigurationStillFailsClosed(t *testing.T) {
	binary := buildBinary(t, t.TempDir())
	command := exec.Command(binary)
	command.Env = append(withoutInitEnvironment(os.Environ()),
		kalipinit.EnvURL+"=https://kalip.example.test/config.yaml",
	)
	output, err := command.CombinedOutput()
	if err == nil {
		t.Fatalf("expected failure, output = %q", output)
	}
	exitError, ok := err.(*exec.ExitError)
	if !ok || exitError.ExitCode() != exitConfig {
		t.Fatalf("error = %v, want exit code %d", err, exitConfig)
	}
	if !strings.Contains(string(output), kalipinit.EnvDestination) || !strings.Contains(string(output), kalipinit.EnvTokenFile) {
		t.Fatalf("output = %q", output)
	}
}

func TestRunRejectsUnsafeMode(t *testing.T) {
	if got, want := run([]string{"--mode", "0644", "fetch"}), exitUsage; got != want {
		t.Fatalf("exit code = %d, want %d", got, want)
	}
}

func TestRunRejectsExec(t *testing.T) {
	if got, want := run([]string{"exec", "--", "/bin/true"}), exitUsage; got != want {
		t.Fatalf("exit code = %d, want %d", got, want)
	}
}

func buildBinary(t *testing.T, root string) string {
	t.Helper()
	binary := filepath.Join(root, "kalip-init")
	build := exec.Command("go", "build", "-o", binary, ".")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, output)
	}
	return binary
}

func withoutInitEnvironment(environment []string) []string {
	filtered := make([]string, 0, len(environment))
	for _, entry := range environment {
		if strings.HasPrefix(entry, "KALIP_INIT_") {
			continue
		}
		filtered = append(filtered, entry)
	}
	return filtered
}
