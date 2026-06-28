package config

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

const (
	defaultAddr    = ":8080"
	defaultWorkDir = "/tmp/kalip"
)

var defaultVaultNames = []string{
	"vault.sops.json",
	"vault.sops.yaml",
	"vault.sops.yml",
	"secrets.sops.json",
	"secrets.sops.yaml",
	"secrets.sops.yml",
}

type Config struct {
	Addr       string
	RepoURL    string
	RepoRef    string
	Token      string
	WorkDir    string
	VaultNames []string
}

func Load() (Config, error) {
	cfg := Config{
		Addr:       getEnv("KALIP_ADDR", defaultAddr),
		RepoURL:    strings.TrimSpace(os.Getenv("KALIP_REPO_URL")),
		RepoRef:    strings.TrimSpace(os.Getenv("KALIP_REPO_REF")),
		Token:      strings.TrimSpace(os.Getenv("KALIP_TOKEN")),
		WorkDir:    getEnv("KALIP_WORKDIR", defaultWorkDir),
		VaultNames: splitCSV(os.Getenv("KALIP_VAULT_NAMES"), defaultVaultNames),
	}

	var errs []error
	if cfg.RepoURL == "" {
		errs = append(errs, errors.New("KALIP_REPO_URL is required"))
	}
	if cfg.Token == "" {
		errs = append(errs, errors.New("KALIP_TOKEN is required"))
	}
	if cfg.WorkDir == "" {
		errs = append(errs, errors.New("KALIP_WORKDIR cannot be empty"))
	}
	if len(cfg.VaultNames) == 0 {
		errs = append(errs, errors.New("KALIP_VAULT_NAMES cannot be empty"))
	}
	if len(errs) > 0 {
		return Config{}, fmt.Errorf("configuration errors: %w", errors.Join(errs...))
	}

	return cfg, nil
}

func getEnv(key, fallback string) string {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	return value
}

func splitCSV(value string, fallback []string) []string {
	if strings.TrimSpace(value) == "" {
		return append([]string(nil), fallback...)
	}

	parts := strings.Split(value, ",")
	items := make([]string, 0, len(parts))
	for _, part := range parts {
		item := strings.TrimSpace(part)
		if item != "" {
			items = append(items, item)
		}
	}
	return items
}
