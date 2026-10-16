package kalipinit

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"path"
	"path/filepath"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"
)

const (
	EnvURL         = "KALIP_INIT_URL"
	EnvDestination = "KALIP_INIT_DESTINATION"
	EnvTokenFile   = "KALIP_INIT_TOKEN_FILE"
	EnvConfigFile  = "KALIP_INIT_CONFIG_FILE"

	maxManifestBytes = 1024 * 1024
)

// Config is the validated set of rendered files kalip-init will install.
type Config struct {
	Files []File
	// Warnings, when set, receives a line for each file Kalip served from a
	// stale checkout because its Git server was unreachable.
	Warnings io.Writer
}

// File describes one rendered Kalip file and its local destination.
type File struct {
	URL         string
	Destination string
	TokenFile   string
}

type manifest struct {
	Version         int                           `yaml:"version"`
	BaseURL         string                        `yaml:"baseURL"`
	DestinationRoot string                        `yaml:"destinationRoot"`
	Credentials     map[string]manifestCredential `yaml:"credentials"`
	Files           []manifestFile                `yaml:"files"`
}

type manifestCredential struct {
	TokenFile string `yaml:"tokenFile"`
}

type manifestFile struct {
	Path        string `yaml:"path"`
	Destination string `yaml:"destination"`
	Credential  string `yaml:"credential"`
}

// EnvironmentTriggered reports whether any kalip-init configuration variable
// is present. Empty values still count as a trigger so LoadEnvironment can
// reject incomplete configuration instead of silently skipping it.
func EnvironmentTriggered(lookup func(string) (string, bool)) bool {
	for _, name := range []string{EnvConfigFile, EnvURL, EnvDestination, EnvTokenFile} {
		if _, set := lookup(name); set {
			return true
		}
	}
	return false
}

// LoadEnvironment selects either the three-variable simple form or the
// mutually exclusive manifest-file form.
func LoadEnvironment(lookup func(string) (string, bool)) (Config, error) {
	configPath, configSet := lookup(EnvConfigFile)
	urlValue, urlSet := lookup(EnvURL)
	destination, destinationSet := lookup(EnvDestination)
	tokenFile, tokenSet := lookup(EnvTokenFile)

	if configSet {
		if urlSet || destinationSet || tokenSet {
			return Config{}, fmt.Errorf("%s cannot be combined with %s, %s, or %s", EnvConfigFile, EnvURL, EnvDestination, EnvTokenFile)
		}
		if err := validateUntrimmed(configPath, EnvConfigFile); err != nil {
			return Config{}, err
		}
		if !filepath.IsAbs(configPath) {
			return Config{}, fmt.Errorf("%s must be an absolute path", EnvConfigFile)
		}
		return loadManifest(configPath)
	}

	missing := make([]string, 0, 3)
	for _, value := range []struct {
		name  string
		value string
		set   bool
	}{
		{EnvURL, urlValue, urlSet},
		{EnvDestination, destination, destinationSet},
		{EnvTokenFile, tokenFile, tokenSet},
	} {
		if !value.set || value.value == "" {
			missing = append(missing, value.name)
		}
	}
	if len(missing) != 0 {
		return Config{}, fmt.Errorf("simple mode requires %s", strings.Join(missing, ", "))
	}

	file := File{URL: urlValue, Destination: destination, TokenFile: tokenFile}
	if err := validateFile(file); err != nil {
		return Config{}, err
	}
	if file.Destination == file.TokenFile {
		return Config{}, errors.New("destination must not overwrite the token file")
	}
	return Config{Files: []File{file}}, nil
}

func loadManifest(configPath string) (Config, error) {
	configFile, err := openRegularFileNoSymlinks(configPath)
	if err != nil {
		return Config{}, fmt.Errorf("read manifest without following symlinks: %w", err)
	}
	defer configFile.Close()

	body, err := io.ReadAll(io.LimitReader(configFile, maxManifestBytes+1))
	if err != nil {
		return Config{}, fmt.Errorf("read manifest: %w", err)
	}
	if len(body) > maxManifestBytes {
		return Config{}, fmt.Errorf("manifest exceeds the 1 MiB limit")
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return Config{}, errors.New("manifest is empty")
	}

	var raw manifest
	decoder := yaml.NewDecoder(bytes.NewReader(body))
	decoder.KnownFields(true)
	if err := decoder.Decode(&raw); err != nil {
		return Config{}, fmt.Errorf("parse manifest: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return Config{}, errors.New("manifest must contain exactly one YAML document")
		}
		return Config{}, fmt.Errorf("parse manifest: %w", err)
	}
	cfg, err := raw.validate()
	if err != nil {
		return Config{}, err
	}
	for _, file := range cfg.Files {
		if file.Destination == configPath {
			return Config{}, errors.New("manifest destination must not overwrite the manifest file")
		}
	}
	return cfg, nil
}

func (raw manifest) validate() (Config, error) {
	if raw.Version != 1 {
		return Config{}, fmt.Errorf("manifest version must be 1")
	}
	if err := validateSourceURL(raw.BaseURL, true); err != nil {
		return Config{}, fmt.Errorf("baseURL: %w", err)
	}
	if err := validateUntrimmed(raw.DestinationRoot, "destinationRoot"); err != nil {
		return Config{}, err
	}
	if !filepath.IsAbs(raw.DestinationRoot) || filepath.Clean(raw.DestinationRoot) != raw.DestinationRoot || raw.DestinationRoot == string(filepath.Separator) {
		return Config{}, errors.New("destinationRoot must be a clean absolute path other than /")
	}
	if len(raw.Credentials) == 0 {
		return Config{}, errors.New("credentials must contain at least one entry")
	}
	if len(raw.Files) == 0 {
		return Config{}, errors.New("files must contain at least one entry")
	}

	for name, credential := range raw.Credentials {
		if name == "" || name != strings.TrimSpace(name) || strings.ContainsAny(name, "/\\") {
			return Config{}, fmt.Errorf("credential name %q is invalid", name)
		}
		if err := validateTokenFile(credential.TokenFile); err != nil {
			return Config{}, fmt.Errorf("credential %q: %w", name, err)
		}
	}

	baseURL := strings.TrimSuffix(raw.BaseURL, "/")
	files := make([]File, 0, len(raw.Files))
	destinations := make(map[string]struct{}, len(raw.Files))
	tokenFiles := make(map[string]struct{}, len(raw.Credentials))
	for _, credential := range raw.Credentials {
		tokenFiles[credential.TokenFile] = struct{}{}
	}
	for index, entry := range raw.Files {
		if err := validateManifestPath(entry.Path); err != nil {
			return Config{}, fmt.Errorf("files[%d].path: %w", index, err)
		}
		if entry.Destination == "" || filepath.IsAbs(entry.Destination) || filepath.Clean(entry.Destination) != entry.Destination || entry.Destination == "." {
			return Config{}, fmt.Errorf("files[%d].destination must be a clean relative path", index)
		}
		if strings.HasPrefix(entry.Destination, ".."+string(filepath.Separator)) || entry.Destination == ".." {
			return Config{}, fmt.Errorf("files[%d].destination escapes destinationRoot", index)
		}
		credential, ok := raw.Credentials[entry.Credential]
		if !ok {
			return Config{}, fmt.Errorf("files[%d] references unknown credential %q", index, entry.Credential)
		}

		destination := filepath.Join(raw.DestinationRoot, entry.Destination)
		if _, overwritesToken := tokenFiles[destination]; overwritesToken {
			return Config{}, fmt.Errorf("files[%d].destination must not overwrite a token file", index)
		}
		if _, duplicate := destinations[destination]; duplicate {
			return Config{}, fmt.Errorf("files[%d] duplicates destination %s", index, destination)
		}
		destinations[destination] = struct{}{}

		file := File{
			URL:         baseURL + entry.Path,
			Destination: destination,
			TokenFile:   credential.TokenFile,
		}
		if err := validateFile(file); err != nil {
			return Config{}, fmt.Errorf("files[%d]: %w", index, err)
		}
		files = append(files, file)
	}
	return Config{Files: files}, nil
}

func validateFile(file File) error {
	if err := validateSourceURL(file.URL, false); err != nil {
		return fmt.Errorf("source URL: %w", err)
	}
	if err := validateUntrimmed(file.Destination, EnvDestination); err != nil {
		return err
	}
	if !filepath.IsAbs(file.Destination) || filepath.Clean(file.Destination) != file.Destination || file.Destination == string(filepath.Separator) {
		return errors.New("destination must be a clean absolute file path")
	}
	if err := validateTokenFile(file.TokenFile); err != nil {
		return err
	}
	return nil
}

func validateTokenFile(value string) error {
	if err := validateUntrimmed(value, "token file"); err != nil {
		return err
	}
	if !filepath.IsAbs(value) || filepath.Clean(value) != value || value == string(filepath.Separator) {
		return errors.New("token file must be a clean absolute file path")
	}
	return nil
}

func validateManifestPath(value string) error {
	if err := validateUntrimmed(value, "path"); err != nil {
		return err
	}
	if !strings.HasPrefix(value, "/") || value == "/" || path.Clean(value) != value || strings.HasSuffix(value, "/") || strings.Contains(value, "%") {
		return errors.New("must be a canonical absolute Kalip file path")
	}
	return nil
}

func validateSourceURL(value string, allowRoot bool) error {
	if err := validateUntrimmed(value, "URL"); err != nil {
		return err
	}
	parsed, err := url.Parse(value)
	if err != nil {
		return errors.New("is invalid")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return errors.New("must use HTTP or HTTPS")
	}
	if parsed.Hostname() == "" {
		return errors.New("must include a host")
	}
	if parsed.User != nil {
		return errors.New("must not contain credentials")
	}
	if parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return errors.New("must not contain a query or fragment")
	}
	canonicalPath := parsed.Path == "" && allowRoot || parsed.Path == path.Clean(parsed.Path)
	if parsed.RawPath != "" || !canonicalPath || strings.Contains(parsed.Path, "//") {
		return errors.New("path must be canonical and unescaped")
	}
	if !allowRoot && (parsed.Path == "" || parsed.Path == "/" || strings.HasSuffix(parsed.Path, "/")) {
		return errors.New("must identify a file")
	}
	if parsed.Scheme == "http" && !isLoopback(parsed.Hostname()) {
		return errors.New("must use HTTPS outside loopback")
	}
	return nil
}

func validateUntrimmed(value, field string) error {
	if value == "" {
		return fmt.Errorf("%s is required", field)
	}
	if value != strings.TrimSpace(value) {
		return fmt.Errorf("%s must not contain surrounding whitespace", field)
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return fmt.Errorf("%s must not contain control characters", field)
		}
	}
	return nil
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	address := net.ParseIP(host)
	return address != nil && address.IsLoopback()
}
