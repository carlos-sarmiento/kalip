package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/carlos-sarmiento/nebartva/go/nebartvaresource"
	"gopkg.in/yaml.v3"
)

const (
	DefaultPath    = "/etc/kalip/config.yaml"
	defaultAddr    = ":8080"
	defaultWorkDir = "/tmp/kalip"

	// maxRepoNameLength bounds a repository name. The name is used verbatim as
	// a single on-disk directory component under "<workDir>/repos/<name>", so it
	// must stay within a filesystem path-component limit (255 on common Linux
	// filesystems). See the name-is-a-directory-component contract on
	// RepositoryConfig.
	maxRepoNameLength = 255
)

// Sentinel errors so callers and tests can assert on validation failures
// rather than matching error substrings. Errors returned by Validate wrap the
// relevant sentinel with %w and can be matched with errors.Is.
var (
	// ErrRepoName is returned when a repository name is empty, too long, or
	// contains characters outside the allowed pattern.
	ErrRepoName = errors.New("invalid repository name")
	// ErrRepoURL is returned when a repository URL is missing, unparseable, or
	// uses a disallowed scheme/transport (e.g. ext::, file://, or a bare local
	// path).
	ErrRepoURL = errors.New("invalid repository url")
	// ErrRepoRef is returned when a repository ref is not a well-formed,
	// conservative refname (e.g. it has a leading dash, whitespace, or "..").
	ErrRepoRef = errors.New("invalid repository ref")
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
	envNamePattern  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

	// allowedURLSchemes is the set of Git transports Kalip is willing to hand to
	// `git clone`. Notably excludes ext:: (arbitrary command execution) and
	// file:// / bare local paths (local-repo disclosure). See ValidateGitURL.
	allowedURLSchemes = map[string]struct{}{
		"ssh":   {},
		"https": {},
		"git":   {},
	}

	// scpLikePattern matches the scp-like SSH shorthand `[user@]host:path` that
	// git accepts as a remote (e.g. git@github.com:org/repo.git). It requires a
	// host, a colon, and a non-empty path, and forbids a leading slash on the
	// host part (which would make it a bare local path like "/etc:foo") and any
	// leading dash on the whole string (argument injection).
	scpLikePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(@[A-Za-z0-9._-]+)?:.+$`)
)

// DefaultVaultNames returns a copy of the default adjacent vault filenames.
// The copy lets callers such as the local render command use the same lookup
// behavior as the server without being able to mutate package defaults.
func DefaultVaultNames() []string {
	return append([]string(nil), defaultVaultNames...)
}

type Config struct {
	Addr         string                      `yaml:"addr"`
	Token        string                      `yaml:"-"`
	Credentials  map[string]CredentialConfig `yaml:"credentials"`
	WorkDir      string                      `yaml:"workDir"`
	VaultNames   []string                    `yaml:"vaultNames"`
	Repositories map[string]RepositoryConfig `yaml:"repositories"`
	// SOPSEdit enables the Nebartva-authorized agent SOPS editing endpoints
	// (/mcp and /api/sops-edit/). Absent means disabled.
	SOPSEdit *SOPSEditConfig `yaml:"sopsEdit"`
}

// SOPSEditConfig configures agent SOPS editing.
type SOPSEditConfig struct {
	Nebartva NebartvaConfig `yaml:"nebartva"`
}

// NebartvaConfig is Kalip's Nebartva resource registration. Tokens come from
// the named environment variables, never from the config file.
type NebartvaConfig struct {
	AuthorityURL       string `yaml:"authorityURL"`
	ServiceID          string `yaml:"serviceID"`
	ServiceTokenEnv    string `yaml:"serviceTokenEnv"`
	ValidationTokenEnv string `yaml:"validationTokenEnv"`
	Timeout            string `yaml:"timeout"`
	CAFile             string `yaml:"caFile"`
	// Resolved is the loaded resource configuration.
	Resolved *nebartvaresource.Config `yaml:"-"`
}

// CredentialConfig binds one bearer token, loaded from the named environment
// variable, to one or more canonical request paths. A path ending in "/"
// authorizes that subtree; all other paths are exact matches.
type CredentialConfig struct {
	TokenEnv string   `yaml:"tokenEnv"`
	Token    string   `yaml:"-"`
	Paths    []string `yaml:"paths"`
}

// RepositoryConfig describes a single mapped Git repository.
//
// The map key that selects a RepositoryConfig (the repository name) is used
// verbatim as a single on-disk directory component under
// "<workDir>/repos/<name>". It is validated to contain no path separators, no
// leading dot, and to stay within maxRepoNameLength so it can never traverse
// outside the repos directory or overflow a filesystem path component.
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
	for name, credential := range cfg.Credentials {
		credential.Token = strings.TrimSpace(os.Getenv(credential.TokenEnv))
		cfg.Credentials[name] = credential
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, fmt.Errorf("configuration errors: %w", err)
	}
	if cfg.SOPSEdit != nil {
		resolved, err := cfg.SOPSEdit.Nebartva.resolve()
		if err != nil {
			return Config{}, fmt.Errorf("configuration errors: sopsEdit.nebartva: %w", err)
		}
		cfg.SOPSEdit.Nebartva.Resolved = resolved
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

	cleanCredentials := make(map[string]CredentialConfig, len(cfg.Credentials))
	for name, credential := range cfg.Credentials {
		credential.TokenEnv = strings.TrimSpace(credential.TokenEnv)
		credential.Paths = cleanList(credential.Paths)
		cleanCredentials[strings.TrimSpace(name)] = credential
	}
	cfg.Credentials = cleanCredentials
}

func (cfg Config) Validate() error {
	var errs []error
	if len(cfg.Credentials) == 0 && cfg.Token == "" {
		errs = append(errs, errors.New("KALIP_TOKEN is required"))
	}
	for name, credential := range cfg.Credentials {
		if err := validateCredentialName(name); err != nil {
			errs = append(errs, err)
		}
		if credential.TokenEnv == "" {
			errs = append(errs, fmt.Errorf("credentials.%s.tokenEnv is required", name))
		} else if !envNamePattern.MatchString(credential.TokenEnv) {
			errs = append(errs, fmt.Errorf("credentials.%s.tokenEnv %q must match %s", name, credential.TokenEnv, envNamePattern.String()))
		}
		if credential.Token == "" {
			errs = append(errs, fmt.Errorf("credentials.%s token environment variable %s is required", name, credential.TokenEnv))
		}
		if len(credential.Paths) == 0 {
			errs = append(errs, fmt.Errorf("credentials.%s.paths must contain at least one path", name))
		}
		for _, scope := range credential.Paths {
			if err := validateCredentialPath(scope); err != nil {
				errs = append(errs, fmt.Errorf("credentials.%s.paths entry %q: %w", name, scope, err))
			}
		}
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
		if err := validateRepoName(name); err != nil {
			errs = append(errs, err)
		}
		if repo.URL == "" {
			errs = append(errs, fmt.Errorf("repositories.%s.url is required: %w", name, ErrRepoURL))
		} else if err := ValidateGitURL(repo.URL); err != nil {
			errs = append(errs, fmt.Errorf("repositories.%s.url %q: %w", name, repo.URL, err))
		}
		if repo.Ref != "" {
			if err := ValidateGitRef(repo.Ref); err != nil {
				errs = append(errs, fmt.Errorf("repositories.%s.ref %q: %w", name, repo.Ref, err))
			}
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return nil
}

// resolve reads the token environment variables and loads the resource
// configuration, failing on anything missing or malformed.
func (n NebartvaConfig) resolve() (*nebartvaresource.Config, error) {
	raw := map[string]any{
		"authority_url": strings.TrimSpace(n.AuthorityURL),
		"service_id":    strings.TrimSpace(n.ServiceID),
	}
	for key, env := range map[string]string{"service_token": n.ServiceTokenEnv, "validation_token": n.ValidationTokenEnv} {
		env = strings.TrimSpace(env)
		if !envNamePattern.MatchString(env) {
			return nil, fmt.Errorf("%sEnv must name an environment variable", map[string]string{"service_token": "serviceToken", "validation_token": "validationToken"}[key])
		}
		value := strings.TrimSpace(os.Getenv(env))
		if value == "" {
			return nil, fmt.Errorf("environment variable %s is required", env)
		}
		raw[key] = value
	}
	if timeout := strings.TrimSpace(n.Timeout); timeout != "" {
		raw["timeout"] = timeout
	}
	if caFile := strings.TrimSpace(n.CAFile); caFile != "" {
		raw["ca_file"] = caFile
	}
	return nebartvaresource.LoadConfig(raw)
}

func validateCredentialName(name string) error {
	if name == "" || len(name) > maxRepoNameLength || !repoNamePattern.MatchString(name) || name == "." || name == ".." {
		return fmt.Errorf("credential name %q must match %s and cannot be . or ..", name, repoNamePattern.String())
	}
	return nil
}

func validateCredentialPath(scope string) error {
	if scope == "" {
		return errors.New("path must not be empty")
	}
	if !strings.HasPrefix(scope, "/") {
		return errors.New("path must begin with /")
	}
	if strings.Contains(scope, "\x00") {
		return errors.New("path must not contain NUL")
	}
	prefix := strings.HasSuffix(scope, "/")
	canonical := path.Clean(scope)
	if canonical == "/" {
		return errors.New("root scope is not allowed")
	}
	if prefix {
		canonical += "/"
	}
	if scope != canonical {
		return fmt.Errorf("path must be canonical; use %q", canonical)
	}
	// Scopes name /<repository>/<path>. Requests to /configs/<repository>/...
	// are matched after the prefix is removed, so a /configs scope could never
	// match anything; refuse it instead of silently authorizing nothing.
	if first, rest, _ := strings.Cut(strings.TrimPrefix(canonical, "/"), "/"); strings.EqualFold(first, "configs") {
		return fmt.Errorf("path must name /<repository>/<path> without the /configs prefix (use %q); it authorizes both URL forms", "/"+rest)
	}
	return nil
}

// validateRepoName enforces the name-is-a-directory-component contract: the
// name must match repoNamePattern (no separators, no leading dot), must not be
// "." or "..", and must be within maxRepoNameLength.
func validateRepoName(name string) error {
	if name == "" {
		return fmt.Errorf("repository name must not be empty: %w", ErrRepoName)
	}
	if len(name) > maxRepoNameLength {
		return fmt.Errorf("repository name %q exceeds %d characters: %w", name, maxRepoNameLength, ErrRepoName)
	}
	if !repoNamePattern.MatchString(name) || name == "." || name == ".." {
		return fmt.Errorf("repository name %q must match %s and cannot be . or ..: %w", name, repoNamePattern.String(), ErrRepoName)
	}
	if reservedRepoNames[strings.ToLower(name)] {
		return fmt.Errorf("repository name %q is reserved for Kalip's own routes (/%s): %w", name, strings.ToLower(name), ErrRepoName)
	}
	return nil
}

// reservedRepoNames are first URL segments Kalip routes itself: /configs
// (the canonical file root), /mcp, and /api. Compared case-insensitively so
// no near-duplicate can confuse a reader of the URL.
var reservedRepoNames = map[string]bool{"configs": true, "mcp": true, "api": true}

// ValidateGitURL parses a Git remote URL and enforces an allowlist of safe
// transports. It accepts:
//
//   - explicit-scheme URLs using ssh://, https://, or git:// (with a host), and
//   - the scp-like SSH shorthand "[user@]host:path" (e.g. git@host:org/repo.git).
//
// It rejects everything else, in particular:
//
//   - a leading "-" (would be parsed by git as an option: argument injection),
//   - the ext:: transport (arbitrary command execution),
//   - file:// URLs and bare local paths (local-repository disclosure), and
//   - any other scheme (http-less git, custom transports, etc.).
//
// Validating the URL at config load makes the `repo` package's `git clone`
// safe by construction; the clone invocation still adds a "--" guard and
// disables the ext/file protocols as defense in depth.
func ValidateGitURL(raw string) error {
	if raw == "" {
		return fmt.Errorf("must not be empty: %w", ErrRepoURL)
	}
	if strings.HasPrefix(raw, "-") {
		return fmt.Errorf("must not begin with '-': %w", ErrRepoURL)
	}
	if strings.ContainsAny(raw, " \t\r\n") {
		return fmt.Errorf("must not contain whitespace: %w", ErrRepoURL)
	}

	// git treats a "transport::address" prefix (ext::, file:: via remote
	// helpers) specially. url.Parse would read "ext" as the scheme, but be
	// explicit and reject the "::" remote-helper form outright.
	if idx := strings.Index(raw, "::"); idx != -1 {
		transport := raw[:idx]
		return fmt.Errorf("remote-helper transport %q is not allowed: %w", transport, ErrRepoURL)
	}

	// Detect an explicit scheme by looking for "://". A URL without one may be
	// the scp-like shorthand, which url.Parse does not understand.
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil {
			return fmt.Errorf("could not be parsed: %w", ErrRepoURL)
		}
		scheme := strings.ToLower(u.Scheme)
		if _, ok := allowedURLSchemes[scheme]; !ok {
			return fmt.Errorf("scheme %q is not allowed (use ssh://, https://, git://, or scp-like user@host:path): %w", u.Scheme, ErrRepoURL)
		}
		if u.Host == "" {
			return fmt.Errorf("scheme %q requires a host: %w", u.Scheme, ErrRepoURL)
		}
		return nil
	}

	// No explicit scheme: accept only the scp-like SSH shorthand. This rejects
	// bare local paths ("/etc/passwd", "./repo", "repo") because they either
	// start with a separator/dot or lack the "host:path" colon form.
	if scpLikePattern.MatchString(raw) {
		return nil
	}
	return fmt.Errorf("must use an allowed scheme (ssh://, https://, git://) or scp-like user@host:path; bare local paths are rejected: %w", ErrRepoURL)
}

// ValidateGitRef enforces a conservative refname format inspired by
// git-check-ref-format. It rejects refs that would be dangerous or malformed as
// a `git fetch` positional argument, in particular a leading "-" (argument
// injection). The rules: non-empty, no leading "-", no ASCII control/space, no
// "..", no "@{", no trailing "/" or ".lock", and none of the characters
// ~ ^ : ? * [ \ (which git also forbids in refnames).
//
// This is intentionally stricter than git in some respects; refs used by Kalip
// are operator-chosen branches, tags, or commit-ishes, none of which need the
// rejected constructs. The fetch invocation additionally adds a "--" guard.
func ValidateGitRef(ref string) error {
	if ref == "" {
		return fmt.Errorf("must not be empty: %w", ErrRepoRef)
	}
	if strings.HasPrefix(ref, "-") {
		return fmt.Errorf("must not begin with '-': %w", ErrRepoRef)
	}
	if strings.HasPrefix(ref, "/") || strings.HasSuffix(ref, "/") {
		return fmt.Errorf("must not begin or end with '/': %w", ErrRepoRef)
	}
	if strings.HasSuffix(ref, ".lock") {
		return fmt.Errorf("must not end with '.lock': %w", ErrRepoRef)
	}
	if strings.Contains(ref, "..") {
		return fmt.Errorf("must not contain '..': %w", ErrRepoRef)
	}
	if strings.Contains(ref, "@{") {
		return fmt.Errorf("must not contain '@{': %w", ErrRepoRef)
	}
	if strings.Contains(ref, "//") {
		return fmt.Errorf("must not contain '//': %w", ErrRepoRef)
	}
	for _, r := range ref {
		if r <= ' ' || r == 0x7f {
			return fmt.Errorf("must not contain control characters or whitespace: %w", ErrRepoRef)
		}
		switch r {
		case '~', '^', ':', '?', '*', '[', '\\':
			return fmt.Errorf("must not contain %q: %w", string(r), ErrRepoRef)
		}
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
