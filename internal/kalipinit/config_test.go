package kalipinit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadEnvironmentSimpleMode(t *testing.T) {
	environment := map[string]string{
		EnvURL:         "https://kalip.example.test/configs/service/config.yaml",
		EnvDestination: "/run/service/config.yaml",
		EnvTokenFile:   "/run/secrets/kalip-token",
	}

	cfg, err := LoadEnvironment(mapLookup(environment))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Files) != 1 {
		t.Fatalf("len(Files) = %d, want 1", len(cfg.Files))
	}
	if got := cfg.Files[0]; got.URL != environment[EnvURL] || got.Destination != environment[EnvDestination] || got.TokenFile != environment[EnvTokenFile] {
		t.Fatalf("file = %#v", got)
	}
}

func TestEnvironmentTriggered(t *testing.T) {
	tests := []struct {
		name        string
		environment map[string]string
		want        bool
	}{
		{name: "absent", environment: map[string]string{}, want: false},
		{name: "simple", environment: map[string]string{EnvURL: "https://kalip.example.test/config.yaml"}, want: true},
		{name: "empty simple", environment: map[string]string{EnvURL: ""}, want: true},
		{name: "manifest", environment: map[string]string{EnvConfigFile: "/run/kalip-init.yaml"}, want: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := EnvironmentTriggered(mapLookup(test.environment)); got != test.want {
				t.Fatalf("EnvironmentTriggered() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestLoadEnvironmentSimpleModeRequiresAllVariables(t *testing.T) {
	_, err := LoadEnvironment(mapLookup(map[string]string{EnvURL: "https://kalip.example.test/configs/service/config.yaml"}))
	if err == nil || !strings.Contains(err.Error(), EnvDestination) || !strings.Contains(err.Error(), EnvTokenFile) {
		t.Fatalf("error = %v", err)
	}
}

func TestLoadEnvironmentRejectsMixedModes(t *testing.T) {
	_, err := LoadEnvironment(mapLookup(map[string]string{
		EnvConfigFile: "/etc/kalip-init.yaml",
		EnvURL:        "https://kalip.example.test/configs/service/config.yaml",
	}))
	if err == nil || !strings.Contains(err.Error(), "cannot be combined") {
		t.Fatalf("error = %v", err)
	}
}

func TestLoadEnvironmentRejectsTokenAsDestination(t *testing.T) {
	_, err := LoadEnvironment(mapLookup(map[string]string{
		EnvURL:         "https://kalip.example.test/configs/service/config.yaml",
		EnvDestination: "/run/secrets/kalip-token",
		EnvTokenFile:   "/run/secrets/kalip-token",
	}))
	if err == nil || !strings.Contains(err.Error(), "must not overwrite the token file") {
		t.Fatalf("error = %v", err)
	}
}

func TestLoadEnvironmentRejectsUnsafeURLs(t *testing.T) {
	tests := []string{
		"http://kalip.example.test/config.yaml",
		"https://user:secret@kalip.example.test/config.yaml",
		"https://kalip.example.test/config.yaml?token=secret",
		"https://kalip.example.test/config.yaml#fragment",
		"https://kalip.example.test/a/../config.yaml",
		"https://kalip.example.test/config%2eyaml",
		"https://kalip.example.test/",
	}
	for _, source := range tests {
		t.Run(source, func(t *testing.T) {
			_, err := LoadEnvironment(mapLookup(map[string]string{
				EnvURL:         source,
				EnvDestination: "/run/service/config.yaml",
				EnvTokenFile:   "/run/secrets/kalip-token",
			}))
			if err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestLoadEnvironmentAllowsLoopbackHTTP(t *testing.T) {
	_, err := LoadEnvironment(mapLookup(map[string]string{
		EnvURL:         "http://127.0.0.1:8080/configs/service/config.yaml",
		EnvDestination: "/run/service/config.yaml",
		EnvTokenFile:   "/run/secrets/kalip-token",
	}))
	if err != nil {
		t.Fatal(err)
	}
}

func TestLoadEnvironmentManifestMode(t *testing.T) {
	root := t.TempDir()
	manifestPath := filepath.Join(root, "kalip-init.yaml")
	destinationRoot := filepath.Join(root, "rendered")
	body := `version: 1
baseURL: https://kalip.example.test
destinationRoot: ` + destinationRoot + `
credentials:
  primary:
    tokenFile: /run/secrets/primary-token
  secondary:
    tokenFile: /run/secrets/secondary-token
files:
  - path: /configs/service/config.yaml
    destination: config.yaml
    credential: primary
  - path: /configs/service/policy.json
    destination: nested/policy.json
    credential: secondary
`
	if err := os.WriteFile(manifestPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadEnvironment(mapLookup(map[string]string{EnvConfigFile: manifestPath}))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Files) != 2 {
		t.Fatalf("len(Files) = %d, want 2", len(cfg.Files))
	}
	if got, want := cfg.Files[0].Destination, filepath.Join(destinationRoot, "config.yaml"); got != want {
		t.Fatalf("destination = %q, want %q", got, want)
	}
	if got, want := cfg.Files[1].URL, "https://kalip.example.test/configs/service/policy.json"; got != want {
		t.Fatalf("URL = %q, want %q", got, want)
	}
}

func TestLoadEnvironmentManifestRejectsUnknownField(t *testing.T) {
	path := writeManifest(t, `version: 1
baseURL: https://kalip.example.test
destinationRoot: /run/service
unknown: true
credentials:
  default:
    tokenFile: /run/secrets/token
files:
  - path: /configs/service/config.yaml
    destination: config.yaml
    credential: default
`)
	_, err := LoadEnvironment(mapLookup(map[string]string{EnvConfigFile: path}))
	if err == nil || !strings.Contains(err.Error(), "field unknown not found") {
		t.Fatalf("error = %v", err)
	}
}

func TestLoadEnvironmentManifestRejectsDuplicateDestination(t *testing.T) {
	root := t.TempDir()
	path := writeManifest(t, `version: 1
baseURL: https://kalip.example.test
destinationRoot: `+filepath.Join(root, "rendered")+`
credentials:
  default:
    tokenFile: /run/secrets/token
files:
  - path: /configs/service/config.yaml
    destination: config.yaml
    credential: default
  - path: /configs/service/other.yaml
    destination: config.yaml
    credential: default
`)
	_, err := LoadEnvironment(mapLookup(map[string]string{EnvConfigFile: path}))
	if err == nil || !strings.Contains(err.Error(), "duplicates destination") {
		t.Fatalf("error = %v", err)
	}
}

func TestLoadEnvironmentManifestRequiresKnownCredential(t *testing.T) {
	path := writeManifest(t, `version: 1
baseURL: https://kalip.example.test
destinationRoot: /run/service
credentials:
  default:
    tokenFile: /run/secrets/token
files:
  - path: /configs/service/config.yaml
    destination: config.yaml
    credential: missing
`)
	_, err := LoadEnvironment(mapLookup(map[string]string{EnvConfigFile: path}))
	if err == nil || !strings.Contains(err.Error(), "unknown credential") {
		t.Fatalf("error = %v", err)
	}
}

func TestLoadEnvironmentManifestRejectsCredentialDestination(t *testing.T) {
	root := t.TempDir()
	tokenPath := filepath.Join(root, "rendered", "token")
	path := writeManifest(t, `version: 1
baseURL: https://kalip.example.test
destinationRoot: `+filepath.Join(root, "rendered")+`
credentials:
  default:
    tokenFile: `+tokenPath+`
files:
  - path: /configs/service/config.yaml
    destination: token
    credential: default
`)
	_, err := LoadEnvironment(mapLookup(map[string]string{EnvConfigFile: path}))
	if err == nil || !strings.Contains(err.Error(), "must not overwrite a token file") {
		t.Fatalf("error = %v", err)
	}
}

func TestLoadEnvironmentManifestRejectsManifestDestination(t *testing.T) {
	root := t.TempDir()
	manifestPath := filepath.Join(root, "kalip-init.yaml")
	body := `version: 1
baseURL: https://kalip.example.test
destinationRoot: ` + root + `
credentials:
  default:
    tokenFile: /run/secrets/token
files:
  - path: /configs/service/config.yaml
    destination: kalip-init.yaml
    credential: default
`
	if err := os.WriteFile(manifestPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadEnvironment(mapLookup(map[string]string{EnvConfigFile: manifestPath}))
	if err == nil || !strings.Contains(err.Error(), "must not overwrite the manifest file") {
		t.Fatalf("error = %v", err)
	}
}

func TestLoadEnvironmentRejectsAliasedManifestParent(t *testing.T) {
	root := t.TempDir()
	protected := filepath.Join(root, "protected")
	if err := os.Mkdir(protected, 0o770); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(protected, "kalip-init.yaml")
	body := `version: 1
baseURL: https://kalip.example.test
destinationRoot: ` + protected + `
credentials:
  default:
    tokenFile: /run/secrets/token
files:
  - path: /configs/service/config.yaml
    destination: kalip-init.yaml
    credential: default
`
	if err := os.WriteFile(manifestPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(root, "alias")
	if err := os.Symlink(protected, alias); err != nil {
		t.Fatal(err)
	}

	_, err := LoadEnvironment(mapLookup(map[string]string{EnvConfigFile: filepath.Join(alias, "kalip-init.yaml")}))
	if err == nil || !strings.Contains(err.Error(), "without following symlinks") {
		t.Fatalf("error = %v", err)
	}
	contents, readErr := os.ReadFile(manifestPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if got := string(contents); got != body {
		t.Fatalf("manifest changed to %q", got)
	}
}

func writeManifest(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "kalip-init.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func mapLookup(values map[string]string) func(string) (string, bool) {
	return func(name string) (string, bool) {
		value, ok := values[name]
		return value, ok
	}
}
