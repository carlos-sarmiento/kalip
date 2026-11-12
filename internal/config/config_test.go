package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The shipped example must stay loadable.
func TestExampleConfigLoads(t *testing.T) {
	t.Setenv("KALIP_DEMO_APP_TOKEN", "demo-app-token")
	t.Setenv("KALIP_EXAMPLE_MCP_TOKEN", "example-token")
	cfg, err := Load(filepath.Join("..", "..", "config.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := cfg.Repositories["agents"]; !ok {
		t.Fatalf("repositories = %v", cfg.Repositories)
	}
}

func TestLoadReadsYAMLAndTokenFromEnv(t *testing.T) {
	t.Setenv("KALIP_TOKEN", "secret-token")
	path := filepath.Join(t.TempDir(), "config.yaml")
	body := []byte(`addr: ":9090"
workDir: /var/lib/kalip
vaultNames:
  - vault.sops.yaml
repositories:
  agents:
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
	if cfg.Repositories["agents"].URL != "ssh://git@example.com/org/configs.git" {
		t.Fatalf("repo url = %q", cfg.Repositories["agents"].URL)
	}
}

func TestLoadRequiresToken(t *testing.T) {
	t.Setenv("KALIP_TOKEN", "")
	path := filepath.Join(t.TempDir(), "config.yaml")
	body := []byte(`repositories:
  agents:
    url: ssh://git@example.com/org/configs.git
`)
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := Load(path); err == nil {
		t.Fatal("expected error")
	}
}

func TestLoadReadsPathScopedCredentialsFromEnvironment(t *testing.T) {
	t.Setenv("KALIP_TOKEN", "")
	t.Setenv("KALIP_EXAMPLE_MCP_TOKEN", "example-config-token")
	path := filepath.Join(t.TempDir(), "config.yaml")
	body := []byte(`credentials:
  example-mcp:
    tokenEnv: KALIP_EXAMPLE_MCP_TOKEN
    paths:
      - /agents/example-mcp/config.yaml
repositories:
  agents:
    url: ssh://git@example.com/org/configs.git
`)
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	credential := cfg.Credentials["example-mcp"]
	if credential.Token != "example-config-token" {
		t.Fatalf("credential token = %q", credential.Token)
	}
	if len(credential.Paths) != 1 || credential.Paths[0] != "/agents/example-mcp/config.yaml" {
		t.Fatalf("credential paths = %#v", credential.Paths)
	}
}

func TestLoadRequiresScopedCredentialEnvironmentVariable(t *testing.T) {
	t.Setenv("KALIP_TOKEN", "legacy-token")
	t.Setenv("KALIP_EXAMPLE_MCP_TOKEN", "")
	path := filepath.Join(t.TempDir(), "config.yaml")
	body := []byte(`credentials:
  example-mcp:
    tokenEnv: KALIP_EXAMPLE_MCP_TOKEN
    paths:
      - /agents/example-mcp/config.yaml
repositories:
  agents:
    url: ssh://git@example.com/org/configs.git
`)
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "KALIP_EXAMPLE_MCP_TOKEN is required") {
		t.Fatalf("error = %v, want missing scoped token error", err)
	}
}

func TestValidateRejectsUnsafeCredentialPaths(t *testing.T) {
	for _, scope := range []string{"", "agents/config.yaml", "/", "/agents/../private", "/agents//config.yaml"} {
		cfg := baseConfig("agents", RepositoryConfig{URL: "ssh://git@example.com/org/repo.git"})
		cfg.Token = ""
		cfg.Credentials = map[string]CredentialConfig{
			"client": {TokenEnv: "KALIP_CLIENT_TOKEN", Token: "secret", Paths: []string{scope}},
		}
		if err := cfg.Validate(); err == nil {
			t.Errorf("Validate with credential path %q = nil, want error", scope)
		}
	}
}

func TestValidateAcceptsExactAndPrefixCredentialPaths(t *testing.T) {
	cfg := baseConfig("agents", RepositoryConfig{URL: "ssh://git@example.com/org/repo.git"})
	cfg.Token = ""
	cfg.Credentials = map[string]CredentialConfig{
		"client": {
			TokenEnv: "KALIP_CLIENT_TOKEN",
			Token:    "secret",
			Paths:    []string{"/agents/service/config.yaml", "/agents/demo-app/"},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate = %v, want nil", err)
	}
}

func TestLoadRejectsUnsafeVaultNames(t *testing.T) {
	t.Setenv("KALIP_TOKEN", "secret-token")
	path := filepath.Join(t.TempDir(), "config.yaml")
	body := []byte(`vaultNames:
  - ../vault.sops.yaml
  - /etc/secrets.sops.yaml
repositories:
  agents:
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

// baseConfig returns a minimal valid config with the given single repository
// substituted in. Used to isolate URL/Ref/name validation.
func baseConfig(name string, repo RepositoryConfig) Config {
	return Config{
		Token:      "secret-token",
		WorkDir:    "/var/lib/kalip",
		VaultNames: []string{"vault.sops.yaml"},
		Repositories: map[string]RepositoryConfig{
			name: repo,
		},
	}
}

func TestValidateGitURLAccepts(t *testing.T) {
	valid := []string{
		"ssh://git@example.com/org/repo.git",
		"https://example.com/org/repo.git",
		"git://example.com/org/repo.git",
		"git@github.com:org/repo.git",
		"user@host.example:path/to/repo",
	}
	for _, u := range valid {
		if err := ValidateGitURL(u); err != nil {
			t.Errorf("ValidateGitURL(%q) = %v, want nil", u, err)
		}
	}
}

func TestValidateGitURLRejects(t *testing.T) {
	// Reject dangerous transports, bare paths, and argument injection.
	invalid := []string{
		"ext::sh -c 'touch /tmp/pwned'",    // arbitrary command execution
		"file:///etc/passwd",               // local disclosure
		"/etc/passwd",                      // bare absolute path
		"./repo",                           // bare relative path
		"repo",                             // bare name
		"--upload-pack=/tmp/evil",          // leading-dash argument injection
		"-oProxyCommand=evil",              // leading-dash argument injection
		"http://example.com/repo.git",      // disallowed scheme (no TLS)
		"ftp://example.com/repo.git",       // disallowed scheme
		"ssh://",                           // missing host
		"ssh://git@example.com/repo\n.git", // whitespace/control
		"",                                 // empty
	}
	for _, u := range invalid {
		err := ValidateGitURL(u)
		if err == nil {
			t.Errorf("ValidateGitURL(%q) = nil, want error", u)
			continue
		}
		if !errors.Is(err, ErrRepoURL) {
			t.Errorf("ValidateGitURL(%q) error = %v, want errors.Is ErrRepoURL", u, err)
		}
	}
}

func TestValidateGitRefAccepts(t *testing.T) {
	valid := []string{
		"main",
		"release/v1.2.3",
		"v1.0.0",
		"feature/some-thing",
		"abc123def456", // commit-ish
	}
	for _, r := range valid {
		if err := ValidateGitRef(r); err != nil {
			t.Errorf("ValidateGitRef(%q) = %v, want nil", r, err)
		}
	}
}

func TestValidateGitRefRejects(t *testing.T) {
	// Reject leading-dash and malformed refnames.
	invalid := []string{
		"--upload-pack=/tmp/evil", // leading-dash argument injection
		"-o",                      // leading-dash
		"main ref",                // whitespace
		"a..b",                    // double dot
		"main/",                   // trailing slash
		"/main",                   // leading slash
		"main.lock",               // .lock suffix
		"ref@{0}",                 // @{
		"ref~1",                   // tilde
		"ref^",                    // caret
		"ref:path",                // colon
		"ref?",                    // glob
		"ref*",                    // glob
		"ref[abc]",                // glob
		"ref\\back",               // backslash
		"foo//bar",                // double slash
		"",                        // empty
	}
	for _, r := range invalid {
		err := ValidateGitRef(r)
		if err == nil {
			t.Errorf("ValidateGitRef(%q) = nil, want error", r)
			continue
		}
		if !errors.Is(err, ErrRepoRef) {
			t.Errorf("ValidateGitRef(%q) error = %v, want errors.Is ErrRepoRef", r, err)
		}
	}
}

func TestValidateRejectsLeadingDashRefAndURL(t *testing.T) {
	// Argument-injection regression: leading-dash ref and URL must be rejected
	// at config load so they never reach the git argv.
	cfg := baseConfig("agents", RepositoryConfig{
		URL: "-oProxyCommand=evil",
		Ref: "--upload-pack=evil",
	})
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected validation error for leading-dash url/ref")
	}
	if !errors.Is(err, ErrRepoURL) {
		t.Errorf("error = %v, want errors.Is ErrRepoURL", err)
	}
	if !errors.Is(err, ErrRepoRef) {
		t.Errorf("error = %v, want errors.Is ErrRepoRef", err)
	}
}

func TestValidateRejectsInvalidRepoNames(t *testing.T) {
	repo := RepositoryConfig{URL: "ssh://git@example.com/org/repo.git"}
	names := []string{
		".",
		"..",
		"has/slash",
		".hidden",
		"",
		strings.Repeat("a", maxRepoNameLength+1),
	}
	for _, name := range names {
		cfg := baseConfig(name, repo)
		err := cfg.Validate()
		if err == nil {
			t.Errorf("Validate with name %q = nil, want error", name)
			continue
		}
		if !errors.Is(err, ErrRepoName) {
			t.Errorf("Validate with name %q error = %v, want errors.Is ErrRepoName", name, err)
		}
	}
}

func TestValidateAcceptsMaxLengthRepoName(t *testing.T) {
	name := strings.Repeat("a", maxRepoNameLength)
	cfg := baseConfig(name, RepositoryConfig{URL: "ssh://git@example.com/org/repo.git"})
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate with %d-char name = %v, want nil", maxRepoNameLength, err)
	}
}

func TestValidateRequiresRepoURL(t *testing.T) {
	cfg := baseConfig("agents", RepositoryConfig{URL: ""})
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected error for missing url")
	}
	if !errors.Is(err, ErrRepoURL) {
		t.Errorf("error = %v, want errors.Is ErrRepoURL", err)
	}
}

func TestValidateRequiresAtLeastOneRepo(t *testing.T) {
	cfg := Config{
		Token:        "secret-token",
		WorkDir:      "/var/lib/kalip",
		VaultNames:   []string{"vault.sops.yaml"},
		Repositories: map[string]RepositoryConfig{},
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for empty repositories")
	}
}

func TestLoadRejectsExtTransportURL(t *testing.T) {
	t.Setenv("KALIP_TOKEN", "secret-token")
	path := filepath.Join(t.TempDir(), "config.yaml")
	body := []byte(`repositories:
  agents:
    url: "ext::sh -c 'touch /tmp/pwned'"
`)
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for ext:: transport")
	}
	if !errors.Is(err, ErrRepoURL) {
		t.Errorf("error = %v, want errors.Is ErrRepoURL", err)
	}
}

func TestApplyDefaults(t *testing.T) {
	cfg := Config{
		Addr:    "  ",
		WorkDir: "",
		Repositories: map[string]RepositoryConfig{
			"  agents  ": {URL: "  ssh://git@example.com/org/repo.git  ", Ref: "  main  "},
		},
	}
	cfg.applyDefaults()

	if cfg.Addr != defaultAddr {
		t.Errorf("Addr = %q, want %q", cfg.Addr, defaultAddr)
	}
	if cfg.WorkDir != defaultWorkDir {
		t.Errorf("WorkDir = %q, want %q", cfg.WorkDir, defaultWorkDir)
	}
	if len(cfg.VaultNames) != len(defaultVaultNames) {
		t.Errorf("VaultNames = %v, want defaults", cfg.VaultNames)
	}
	repo, ok := cfg.Repositories["agents"]
	if !ok {
		t.Fatalf("repository name not trimmed: %v", cfg.Repositories)
	}
	if repo.URL != "ssh://git@example.com/org/repo.git" {
		t.Errorf("URL not trimmed: %q", repo.URL)
	}
	if repo.Ref != "main" {
		t.Errorf("Ref not trimmed: %q", repo.Ref)
	}
}

func TestDefaultVaultNamesReturnsCopy(t *testing.T) {
	got := DefaultVaultNames()
	if len(got) == 0 {
		t.Fatal("DefaultVaultNames returned no names")
	}
	got[0] = "changed"
	if defaultVaultNames[0] == "changed" {
		t.Fatal("DefaultVaultNames exposed mutable package defaults")
	}
}
