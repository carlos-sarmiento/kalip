package render

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	jsonnet "github.com/google/go-jsonnet"
	"github.com/google/go-jsonnet/ast"
	"github.com/google/go-jsonnet/formatter"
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

	output, err := vm.EvaluateFile(wrappedImportPath(absPath))
	if err != nil {
		return Response{}, fmt.Errorf("evaluate jsonnet: %w", err)
	}

	return Response{Body: []byte(output), ContentType: "application/json"}, nil
}

const wrappedImportPrefix = "\x00kalip-wrap\x00"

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
	wrappedImport := isWrappedImportPath(importedPath)
	if wrappedImport {
		importedPath = unwrapImportPath(importedPath)
	} else if strings.Contains(importedPath, "\x00") {
		return jsonnet.Contents{}, "", fmt.Errorf("jsonnet import path escapes repo root: %q", importedPath)
	}

	if isWrappedImportPath(importedFrom) {
		importedFrom = unwrapImportPath(importedFrom)
	}

	if filepath.IsAbs(importedPath) {
		if importedFrom != "" {
			return jsonnet.Contents{}, "", fmt.Errorf("jsonnet import path escapes repo root: %q", importedPath)
		}
		return i.importCandidate(importedPath, wrappedImport)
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
		contents, foundAt, err := i.importCandidate(candidate, wrappedImport)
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

func (i *safeImporter) importCandidate(candidate string, wrappedImport bool) (jsonnet.Contents, string, error) {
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

	cacheKey := realCandidate
	foundAt := realCandidate
	if wrappedImport {
		cacheKey = wrappedImportPath(realCandidate)
		foundAt = cacheKey
	}
	if contents, ok := i.cache[cacheKey]; ok {
		return contents, foundAt, nil
	}
	body, err := os.ReadFile(realCandidate)
	if err != nil {
		return jsonnet.Contents{}, "", err
	}
	if wrappedImport {
		body, err = rewriteEvaluatedImports(realCandidate, body)
		if err != nil {
			return jsonnet.Contents{}, "", err
		}
		body, err = i.withModuleSecrets(realCandidate, body)
		if err != nil {
			return jsonnet.Contents{}, "", err
		}
	}
	contents := jsonnet.MakeContentsRaw(body)
	i.cache[cacheKey] = contents
	return contents, foundAt, nil
}

func wrappedImportPath(path string) string {
	return wrappedImportPrefix + path
}

func isWrappedImportPath(path string) bool {
	return strings.HasPrefix(path, wrappedImportPrefix)
}

func unwrapImportPath(path string) string {
	return strings.TrimPrefix(path, wrappedImportPrefix)
}

func rewriteEvaluatedImports(path string, body []byte) ([]byte, error) {
	if !isJsonnetModule(path) {
		return body, nil
	}

	node, finalFodder, err := formatter.SnippetToRawAST(path, string(body))
	if err != nil {
		return nil, err
	}
	rewriteImportNodes(node)

	formatted, err := formatter.FormatNode(node, finalFodder, formatter.DefaultOptions())
	if err != nil {
		return nil, err
	}
	return []byte(formatted), nil
}

func rewriteImportNodes(node ast.Node) {
	visited := map[uintptr]bool{}
	var walk func(reflect.Value)
	walk = func(value reflect.Value) {
		if !value.IsValid() {
			return
		}
		if value.Kind() == reflect.Interface {
			if value.IsNil() {
				return
			}
			walk(value.Elem())
			return
		}
		if value.Kind() == reflect.Pointer {
			if value.IsNil() {
				return
			}
			ptr := value.Pointer()
			if visited[ptr] {
				return
			}
			visited[ptr] = true

			if value.Type() == reflect.TypeOf((*ast.Import)(nil)) {
				imp := value.Interface().(*ast.Import)
				if !isWrappedImportPath(imp.File.Value) {
					imp.File.Value = wrappedImportPath(imp.File.Value)
				}
				return
			}
			walk(value.Elem())
			return
		}

		switch value.Kind() {
		case reflect.Struct:
			for index := range value.NumField() {
				walk(value.Field(index))
			}
		case reflect.Slice, reflect.Array:
			for index := range value.Len() {
				walk(value.Index(index))
			}
		case reflect.Map:
			for _, key := range value.MapKeys() {
				walk(value.MapIndex(key))
			}
		}
	}
	walk(reflect.ValueOf(node))
}

func (i *safeImporter) withModuleSecrets(path string, body []byte) ([]byte, error) {
	if i.moduleSecrets == nil || !isJsonnetModule(path) {
		return body, nil
	}

	secrets, secretsPath, err := i.moduleSecrets.LoadModuleSecrets(i.ctx, path)
	if err != nil {
		return nil, fmt.Errorf("load module secrets %s: %w", path, err)
	}
	if secretsPath == "" {
		return body, nil
	}
	if secrets == nil {
		secrets = map[string]any{}
	}
	secretsJSON, err := json.Marshal(secrets)
	if err != nil {
		return nil, fmt.Errorf("marshal module secrets %s: %w", path, err)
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
    if std.type(output) == "object" && std.type(self.secrets) == "object"
    then mergeSecrets(output, self.secrets)
    else output,
};
kalip.withSecrets(
%s
)
`, secretsJSON, body)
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
