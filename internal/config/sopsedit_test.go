package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeConfig(t *testing.T, extra string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	body := "repositories:\n  agents:\n    url: ssh://git@example.com/a.git\n" + extra
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const sopsEditBlock = `sopsEdit:
  nebartva:
    authorityURL: https://nebartva.example
    serviceID: kalip
    serviceTokenEnv: KALIP_NEBARTVA_SERVICE_TOKEN
    validationTokenEnv: KALIP_NEBARTVA_VALIDATION_TOKEN
    timeout: 5s
`

func TestLoadSOPSEditDisabledByDefault(t *testing.T) {
	t.Setenv("KALIP_TOKEN", "token")
	cfg, err := Load(writeConfig(t, ""))
	if err != nil || cfg.SOPSEdit != nil {
		t.Fatalf("cfg.SOPSEdit = %+v, err = %v", cfg.SOPSEdit, err)
	}
}

func TestLoadSOPSEditReadsTokensFromEnvironment(t *testing.T) {
	t.Setenv("KALIP_TOKEN", "token")
	t.Setenv("KALIP_NEBARTVA_SERVICE_TOKEN", strings.Repeat("s", 32))
	t.Setenv("KALIP_NEBARTVA_VALIDATION_TOKEN", strings.Repeat("v", 32))
	cfg, err := Load(writeConfig(t, sopsEditBlock))
	if err != nil {
		t.Fatal(err)
	}
	resolved := cfg.SOPSEdit.Nebartva.Resolved
	if resolved == nil || resolved.ServiceID != "kalip" {
		t.Fatalf("resolved = %+v", resolved)
	}
}

func TestCredentialPathRejectsConfigsPrefix(t *testing.T) {
	for _, scope := range []string{"/configs/agents/svc/config.yaml", "/configs/agents/", "/Configs/agents/x"} {
		err := validateCredentialPath(scope)
		if err == nil || !strings.Contains(err.Error(), "without the /configs prefix") {
			t.Errorf("%q: %v", scope, err)
		}
	}
	for _, scope := range []string{"/agents/svc/config.yaml", "/agents/", "/configs-old/x"} {
		if err := validateCredentialPath(scope); err != nil {
			t.Errorf("%q rejected: %v", scope, err)
		}
	}
}

func TestLoadReservesMCPAndAPIRepositoryNames(t *testing.T) {
	t.Setenv("KALIP_TOKEN", "token")
	for _, name := range []string{"configs", "mcp", "api", "MCP", "Api", "Configs"} {
		path := writeConfig(t, "  "+name+":\n    url: ssh://git@example.com/m.git\n")
		if _, err := Load(path); !errors.Is(err, ErrRepoName) {
			t.Errorf("repository %q accepted: %v", name, err)
		}
	}
	if _, err := Load(writeConfig(t, "  mcp-tools:\n    url: ssh://git@example.com/m.git\n")); err != nil {
		t.Fatalf("mcp-tools rejected: %v", err)
	}
}

func TestLoadSOPSEditFailsFast(t *testing.T) {
	t.Setenv("KALIP_TOKEN", "token")
	t.Setenv("KALIP_NEBARTVA_VALIDATION_TOKEN", strings.Repeat("v", 32))
	_, err := Load(writeConfig(t, sopsEditBlock))
	if err == nil || !strings.Contains(err.Error(), "KALIP_NEBARTVA_SERVICE_TOKEN is required") {
		t.Fatalf("missing token: %v", err)
	}
	t.Setenv("KALIP_NEBARTVA_SERVICE_TOKEN", "short")
	_, err = Load(writeConfig(t, sopsEditBlock))
	if err == nil || strings.Contains(err.Error(), "short") {
		t.Fatalf("short token: %v", err)
	}
	t.Setenv("KALIP_NEBARTVA_SERVICE_TOKEN", strings.Repeat("s", 32))
	_, err = Load(writeConfig(t, strings.Replace(sopsEditBlock, "https://", "http://", 1)))
	if err == nil {
		t.Fatal("http authority accepted")
	}
	_, err = Load(writeConfig(t, "sopsEdit: {}\n"))
	if err == nil {
		t.Fatal("empty sopsEdit accepted")
	}
}
