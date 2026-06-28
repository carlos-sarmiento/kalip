package render

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	jsonnet "github.com/google/go-jsonnet"
)

type JsonnetRenderer struct{}

func NewJsonnetRenderer() JsonnetRenderer {
	return JsonnetRenderer{}
}

func (JsonnetRenderer) Name() string {
	return "jsonnet"
}

func (JsonnetRenderer) Matches(relPath string) bool {
	return strings.EqualFold(filepath.Ext(relPath), ".jsonnet")
}

func (JsonnetRenderer) NeedsVault() bool {
	return true
}

func (JsonnetRenderer) Render(ctx context.Context, req Request) (Response, error) {
	select {
	case <-ctx.Done():
		return Response{}, ctx.Err()
	default:
	}

	vaultJSON, err := json.Marshal(req.Vault)
	if err != nil {
		return Response{}, fmt.Errorf("marshal vault for jsonnet: %w", err)
	}

	absPath := req.AbsPath
	if absPath == "" {
		absPath = filepath.Join(req.RepoRoot, filepath.FromSlash(req.RelPath))
	}

	importer, err := newSafeImporter(ctx, req.RepoRoot, req.ModuleSecrets)
	if err != nil {
		return Response{}, err
	}

	vm := jsonnet.MakeVM()
	vm.Importer(importer)
	vm.ExtCode("vault", string(vaultJSON))

	output, err := vm.EvaluateFile(absPath)
	if err != nil {
		return Response{}, fmt.Errorf("evaluate jsonnet: %w", err)
	}

	return Response{Body: []byte(output), ContentType: "application/json"}, nil
}

type safeImporter struct {
	ctx           context.Context
	root          string
	moduleSecrets ModuleSecretsLoader
	cache         map[string]jsonnet.Contents
}

func newSafeImporter(ctx context.Context, root string, moduleSecrets ModuleSecretsLoader) (*safeImporter, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("resolve jsonnet import root: %w", err)
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return nil, fmt.Errorf("resolve jsonnet import root symlinks: %w", err)
	}
	return &safeImporter{ctx: ctx, root: realRoot, moduleSecrets: moduleSecrets, cache: map[string]jsonnet.Contents{}}, nil
}

func (i *safeImporter) Import(importedFrom, importedPath string) (jsonnet.Contents, string, error) {
	if strings.Contains(importedPath, "\x00") {
		return jsonnet.Contents{}, "", fmt.Errorf("jsonnet import path escapes repo root: %q", importedPath)
	}
	if filepath.IsAbs(importedPath) {
		if importedFrom != "" {
			return jsonnet.Contents{}, "", fmt.Errorf("jsonnet import path escapes repo root: %q", importedPath)
		}
		return i.importCandidate(importedPath)
	}

	base := i.root
	if importedFrom != "" {
		base = filepath.Dir(importedFrom)
	}

	candidates := []string{filepath.Join(base, filepath.FromSlash(importedPath))}
	rootCandidate := filepath.Join(i.root, filepath.FromSlash(importedPath))
	if rootCandidate != candidates[0] {
		candidates = append(candidates, rootCandidate)
	}

	var missing []string
	for _, candidate := range candidates {
		contents, foundAt, err := i.importCandidate(candidate)
		if err == nil {
			return contents, foundAt, nil
		}
		if errorsIsNotExist(err) {
			missing = append(missing, candidate)
			continue
		}
		return jsonnet.Contents{}, "", err
	}
	return jsonnet.Contents{}, "", fmt.Errorf("couldn't open import %q inside repo root; tried %s", importedPath, strings.Join(missing, ", "))
}

func (i *safeImporter) importCandidate(candidate string) (jsonnet.Contents, string, error) {
	absCandidate, err := filepath.Abs(candidate)
	if err != nil {
		return jsonnet.Contents{}, "", fmt.Errorf("resolve jsonnet import: %w", err)
	}
	if !insideRoot(i.root, absCandidate) {
		return jsonnet.Contents{}, "", fmt.Errorf("jsonnet import path escapes repo root: %q", candidate)
	}

	realCandidate, err := filepath.EvalSymlinks(absCandidate)
	if err != nil {
		return jsonnet.Contents{}, "", err
	}
	if !insideRoot(i.root, realCandidate) {
		return jsonnet.Contents{}, "", fmt.Errorf("jsonnet import path escapes repo root: %q", candidate)
	}

	if contents, ok := i.cache[realCandidate]; ok {
		return contents, realCandidate, nil
	}
	body, err := os.ReadFile(realCandidate)
	if err != nil {
		return jsonnet.Contents{}, "", err
	}
	body, err = i.withModuleSecrets(realCandidate, body)
	if err != nil {
		return jsonnet.Contents{}, "", err
	}
	contents := jsonnet.MakeContentsRaw(body)
	i.cache[realCandidate] = contents
	return contents, realCandidate, nil
}

func (i *safeImporter) withModuleSecrets(path string, body []byte) ([]byte, error) {
	if i.moduleSecrets == nil || !isJsonnetModule(path) {
		return body, nil
	}

	secrets, secretsPath, err := i.moduleSecrets.LoadModuleSecrets(i.ctx, path)
	if err != nil {
		return nil, fmt.Errorf("load module secrets %s: %w", path, err)
	}
	if secrets == nil {
		secrets = map[string]any{}
	}
	secretsJSON, err := json.Marshal(secrets)
	if err != nil {
		return nil, fmt.Errorf("marshal module secrets %s: %w", path, err)
	}
	applySecrets := "false"
	if secretsPath != "" {
		applySecrets = "true"
	}

	wrapped := fmt.Sprintf(`local mergeSecrets(base, patch) =
  if std.type(base) == "object" && std.type(patch) == "object" then
    base + {
      [key]:
        if std.objectHasAll(base, key)
        then mergeSecrets(base[key], patch[key])
        else patch[key]
      for key in std.objectFields(patch)
    }
  else if std.type(base) == "array" && std.type(patch) == "array" then
    local maxLength = if std.length(base) > std.length(patch) then std.length(base) else std.length(patch);
    [
      if index < std.length(patch) then
        if index < std.length(base)
        then mergeSecrets(base[index], patch[index])
        else patch[index]
      else base[index]
      for index in std.range(0, maxLength - 1)
    ]
  else patch;
local kalip = {
  secrets: %s,
  mergeSecrets(base, patch):: mergeSecrets(base, patch),
  withSecrets(output)::
    if %s && std.type(output) == "object" && std.type(self.secrets) == "object"
    then mergeSecrets(output, self.secrets)
    else output,
};
kalip.withSecrets(
%s
)
`, secretsJSON, applySecrets, body)
	return []byte(wrapped), nil
}

func isJsonnetModule(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	return ext == ".jsonnet" || ext == ".libsonnet"
}

func insideRoot(root, candidate string) bool {
	return candidate == root || strings.HasPrefix(candidate, root+string(filepath.Separator))
}

func errorsIsNotExist(err error) bool {
	return os.IsNotExist(err)
}
