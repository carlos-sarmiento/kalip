package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	DefaultPath    = "/etc/kalip/config.yaml"
	defaultAddr    = ":8080"
	defaultWorkDir = "/tmp/kalip"
)

var (
	defaultVaultNames = []string{
		"vault.sops.json",
		"vault.sops.yaml",
		"vault.sops.yml",
		"secrets.sops.json",
		"secrets.sops.yaml",
		"secrets.sops.yml",
	}
	repoNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
)

type Config struct {
	Addr         string                      `yaml:"addr"`
	Token        string                      `yaml:"-"`
	WorkDir      string                      `yaml:"workDir"`
	VaultNames   []string                    `yaml:"vaultNames"`
	Repositories map[string]RepositoryConfig `yaml:"repositories"`
}

type RepositoryConfig struct {
	URL string `yaml:"url"`
	Ref string `yaml:"ref"`
}

func Load(path string) (Config, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config file %s: %w", path, err)
	}

	cfg := Config{}
	if err := yaml.Unmarshal(body, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse config file %s: %w", path, err)
	}

	cfg.applyDefaults()
	cfg.Token = strings.TrimSpace(os.Getenv("KALIP_TOKEN"))

	if err := cfg.Validate(); err != nil {
		return Config{}, fmt.Errorf("configuration errors: %w", err)
	}

	return cfg, nil
}

func (cfg *Config) applyDefaults() {
	cfg.Addr = strings.TrimSpace(cfg.Addr)
	if cfg.Addr == "" {
		cfg.Addr = defaultAddr
	}

	cfg.WorkDir = strings.TrimSpace(cfg.WorkDir)
	if cfg.WorkDir == "" {
		cfg.WorkDir = defaultWorkDir
	}

	cfg.VaultNames = cleanList(cfg.VaultNames)
	if len(cfg.VaultNames) == 0 {
		cfg.VaultNames = append([]string(nil), defaultVaultNames...)
	}

	cleanRepos := make(map[string]RepositoryConfig, len(cfg.Repositories))
	for name, repo := range cfg.Repositories {
		cleanRepos[strings.TrimSpace(name)] = RepositoryConfig{
			URL: strings.TrimSpace(repo.URL),
			Ref: strings.TrimSpace(repo.Ref),
		}
	}
	cfg.Repositories = cleanRepos
}

func (cfg Config) Validate() error {
	var errs []error
	if cfg.Token == "" {
		errs = append(errs, errors.New("KALIP_TOKEN is required"))
	}
	if cfg.WorkDir == "" {
		errs = append(errs, errors.New("workDir cannot be empty"))
	}
	if len(cfg.VaultNames) == 0 {
		errs = append(errs, errors.New("vaultNames cannot be empty"))
	}
	for _, name := range cfg.VaultNames {
		if filepath.IsAbs(name) {
			errs = append(errs, fmt.Errorf("vaultNames entry %q must be relative", name))
		}
		for _, part := range strings.Split(filepath.ToSlash(name), "/") {
			if part == ".." {
				errs = append(errs, fmt.Errorf("vaultNames entry %q must not contain ..", name))
				break
			}
		}
	}
	if len(cfg.Repositories) == 0 {
		errs = append(errs, errors.New("at least one repository is required"))
	}
	for name, repo := range cfg.Repositories {
		if !repoNamePattern.MatchString(name) || name == "." || name == ".." {
			errs = append(errs, fmt.Errorf("repository name %q must match %s and cannot be . or ..", name, repoNamePattern.String()))
		}
		if repo.URL == "" {
			errs = append(errs, fmt.Errorf("repositories.%s.url is required", name))
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return nil
}

func cleanList(values []string) []string {
	cleaned := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" {
			cleaned = append(cleaned, value)
		}
	}
	return cleaned
}
