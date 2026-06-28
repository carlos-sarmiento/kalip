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
	return l.loadPath(ctx, vaultPath, ok, err)
}

func (l SOPSLoader) LoadModuleSecrets(ctx context.Context, targetPath string) (any, string, error) {
	vaultPath, ok, err := l.findModuleSecrets(targetPath)
	return l.loadPath(ctx, vaultPath, ok, err)
}

func (l SOPSLoader) loadPath(ctx context.Context, vaultPath string, ok bool, findErr error) (any, string, error) {
	if findErr != nil {
		return nil, "", findErr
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
	dir, base, _, err := vaultTarget(targetPath)
	if err != nil {
		return "", false, err
	}

	candidates := make([]string, 0, len(l.names)+6)
	for _, ext := range []string{"json", "yaml", "yml"} {
		candidates = append(candidates,
			filepath.Join(dir, base+".sops."+ext),
			filepath.Join(dir, base+".vault.sops."+ext),
		)
	}
	for _, name := range l.names {
		if err := validateVaultName(name); err != nil {
			return "", false, err
		}
		candidates = append(candidates, filepath.Join(dir, name))
	}
	return findVaultCandidate(dir, candidates)
}

func (l SOPSLoader) findModuleSecrets(targetPath string) (string, bool, error) {
	dir, base, filename, err := vaultTarget(targetPath)
	if err != nil {
		return "", false, err
	}

	candidates := []string{
		filepath.Join(dir, filename+".secrets.sops.json"),
		filepath.Join(dir, base+".secrets.sops.json"),
	}
	return findVaultCandidate(dir, candidates)
}

func vaultTarget(targetPath string) (dir string, base string, filename string, err error) {
	dir, err = filepath.Abs(filepath.Dir(targetPath))
	if err != nil {
		return "", "", "", fmt.Errorf("resolve vault target directory: %w", err)
	}
	dir, err = filepath.EvalSymlinks(dir)
	if err != nil {
		return "", "", "", fmt.Errorf("resolve vault target directory symlinks: %w", err)
	}
	filename = filepath.Base(targetPath)
	base = strings.TrimSuffix(filename, filepath.Ext(filename))
	return dir, base, filename, nil
}

func findVaultCandidate(dir string, candidates []string) (string, bool, error) {
	seen := map[string]struct{}{}
	for _, candidate := range candidates {
		if _, exists := seen[candidate]; exists {
			continue
		}
		seen[candidate] = struct{}{}

		candidate, err := filepath.Abs(candidate)
		if err != nil {
			return "", false, fmt.Errorf("resolve vault candidate %s: %w", candidate, err)
		}
		if !isWithin(candidate, dir) {
			continue
		}

		info, err := os.Lstat(candidate)
		switch {
		case err == nil && info.Mode()&os.ModeSymlink != 0:
			continue
		case err == nil && !info.IsDir():
			resolved, err := filepath.EvalSymlinks(candidate)
			if err != nil {
				return "", false, fmt.Errorf("resolve vault candidate symlinks %s: %w", candidate, err)
			}
			if !isWithin(resolved, dir) {
				continue
			}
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

func validateVaultName(name string) error {
	if filepath.IsAbs(name) {
		return fmt.Errorf("vault name %q must be relative", name)
	}
	for _, part := range strings.Split(filepath.ToSlash(name), "/") {
		if part == ".." {
			return fmt.Errorf("vault name %q must not contain ..", name)
		}
	}
	return nil
}

func isWithin(path, root string) bool {
	return path == root || strings.HasPrefix(path, root+string(filepath.Separator))
}
