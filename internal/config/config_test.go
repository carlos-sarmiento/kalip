package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadReadsYAMLAndTokenFromEnv(t *testing.T) {
	t.Setenv("KALIP_TOKEN", "secret-token")
	path := filepath.Join(t.TempDir(), "config.yaml")
	body := []byte(`addr: ":9090"
workDir: /var/lib/kalip
vaultNames:
  - vault.sops.yaml
repositories:
  configs:
    url: ssh://git@example.com/org/configs.git
    ref: main
`)
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Token != "secret-token" {
		t.Fatalf("token = %q", cfg.Token)
	}
	if cfg.Addr != ":9090" {
		t.Fatalf("addr = %q", cfg.Addr)
	}
	if cfg.Repositories["configs"].URL != "ssh://git@example.com/org/configs.git" {
		t.Fatalf("repo url = %q", cfg.Repositories["configs"].URL)
	}
}

func TestLoadRequiresToken(t *testing.T) {
	t.Setenv("KALIP_TOKEN", "")
	path := filepath.Join(t.TempDir(), "config.yaml")
	body := []byte(`repositories:
  configs:
    url: ssh://git@example.com/org/configs.git
`)
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := Load(path); err == nil {
		t.Fatal("expected error")
	}
}

func TestLoadRejectsUnsafeVaultNames(t *testing.T) {
	t.Setenv("KALIP_TOKEN", "secret-token")
	path := filepath.Join(t.TempDir(), "config.yaml")
	body := []byte(`vaultNames:
  - ../vault.sops.yaml
  - /etc/secrets.sops.yaml
repositories:
  configs:
    url: ssh://git@example.com/org/configs.git
`)
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "must not contain ..") || !strings.Contains(err.Error(), "must be relative") {
		t.Fatalf("error = %v, want vault name validation", err)
	}
}
