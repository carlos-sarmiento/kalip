package vault

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

type Loader interface {
	Load(context.Context, string) (any, string, error)
}

type SOPSLoader struct {
	names []string
}

func NewSOPSLoader(names []string) SOPSLoader {
	return SOPSLoader{names: append([]string(nil), names...)}
}

func (l SOPSLoader) Load(ctx context.Context, targetPath string) (any, string, error) {
	vaultPath, ok, err := l.find(targetPath)
	if err != nil {
		return nil, "", err
	}
	if !ok {
		return map[string]any{}, "", nil
	}

	cmd := exec.CommandContext(ctx, "sops", "--decrypt", "--output-type", "json", vaultPath)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return nil, vaultPath, fmt.Errorf("decrypt vault %s: %w: %s", vaultPath, err, string(output))
	}

	var value any
	if err := json.Unmarshal(output, &value); err != nil {
		return nil, vaultPath, fmt.Errorf("parse decrypted vault JSON %s: %w", vaultPath, err)
	}
	if value == nil {
		value = map[string]any{}
	}

	return value, vaultPath, nil
}

func (l SOPSLoader) find(targetPath string) (string, bool, error) {
	dir := filepath.Dir(targetPath)
	base := strings.TrimSuffix(filepath.Base(targetPath), filepath.Ext(targetPath))

	candidates := make([]string, 0, len(l.names)+6)
	for _, ext := range []string{"json", "yaml", "yml"} {
		candidates = append(candidates,
			filepath.Join(dir, base+".sops."+ext),
			filepath.Join(dir, base+".vault.sops."+ext),
		)
	}
	for _, name := range l.names {
		candidates = append(candidates, filepath.Join(dir, name))
	}

	seen := map[string]struct{}{}
	for _, candidate := range candidates {
		if _, exists := seen[candidate]; exists {
			continue
		}
		seen[candidate] = struct{}{}

		info, err := os.Stat(candidate)
		switch {
		case err == nil && !info.IsDir():
			return candidate, true, nil
		case err == nil && info.IsDir():
			continue
		case os.IsNotExist(err):
			continue
		case err != nil:
			return "", false, fmt.Errorf("inspect vault candidate %s: %w", candidate, err)
		}
	}

	return "", false, nil
}
