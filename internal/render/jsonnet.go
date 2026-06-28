package render

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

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

	output, err := vm.EvaluateFile(importer.wrapImportPath(absPath))
	if err != nil {
		return Response{}, fmt.Errorf("evaluate jsonnet: %w", err)
	}

	return Response{Body: []byte(output), ContentType: "application/json"}, nil
}

const wrappedImportPrefix = "\x00kalip-wrap\x00"

type safeImporter struct {
	ctx                 context.Context
	root                string
	moduleSecrets       ModuleSecretsLoader
	cache               map[string]jsonnet.Contents
	wrappedImportPrefix string
	wrappedImports      map[string]string
}

func newSafeImporter(ctx context.Context, root string, moduleSecrets ModuleSecretsLoader) (*safeImporter, error) {
	wrappedPrefix, err := newWrappedImportPrefix()
	if err != nil {
		return nil, err
	}

	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("resolve jsonnet import root: %w", err)
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return nil, fmt.Errorf("resolve jsonnet import root symlinks: %w", err)
	}
	return &safeImporter{
		ctx:                 ctx,
		root:                realRoot,
		moduleSecrets:       moduleSecrets,
		cache:               map[string]jsonnet.Contents{},
		wrappedImportPrefix: wrappedPrefix,
		wrappedImports:      map[string]string{},
	}, nil
}

func newWrappedImportPrefix() (string, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("create jsonnet import wrapper nonce: %w", err)
	}
	return wrappedImportPrefix + hex.EncodeToString(nonce) + "\x00", nil
}

func (i *safeImporter) Import(importedFrom, importedPath string) (jsonnet.Contents, string, error) {
	wrappedImportID := ""
	if isWrappedImportPath(importedPath) {
		unwrappedPath, ok := i.wrappedImports[importedPath]
		if !ok {
			return jsonnet.Contents{}, "", fmt.Errorf("jsonnet import path uses reserved internal wrapper prefix: %q", importedPath)
		}
		wrappedImportID = importedPath
		importedPath = unwrappedPath
	} else if strings.Contains(importedPath, "\x00") {
		return jsonnet.Contents{}, "", fmt.Errorf("jsonnet import path escapes repo root: %q", importedPath)
	}

	if isWrappedImportPath(importedFrom) {
		unwrappedFrom, ok := i.wrappedImports[importedFrom]
		if !ok {
			return jsonnet.Contents{}, "", fmt.Errorf("jsonnet import path uses reserved internal wrapper prefix: %q", importedFrom)
		}
		importedFrom = unwrappedFrom
	}

	if filepath.IsAbs(importedPath) {
		if importedFrom != "" {
			return jsonnet.Contents{}, "", fmt.Errorf("jsonnet import path escapes repo root: %q", importedPath)
		}
		return i.importCandidate(importedPath, wrappedImportID)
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
		contents, foundAt, err := i.importCandidate(candidate, wrappedImportID)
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

func (i *safeImporter) importCandidate(candidate string, wrappedImportID string) (jsonnet.Contents, string, error) {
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
	wrappedImport := wrappedImportID != ""
	if wrappedImport {
		i.wrappedImports[wrappedImportID] = realCandidate
	} else if isJsonnetModule(realCandidate) {
		cacheKey = i.rawImportPath(realCandidate)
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
		body, err = i.rewriteEvaluatedImports(realCandidate, body)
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

func (i *safeImporter) wrapImportPath(path string) string {
	wrappedPath := fmt.Sprintf("%s%d", i.wrappedImportPrefix, len(i.wrappedImports))
	i.wrappedImports[wrappedPath] = path
	return wrappedPath
}

func (i *safeImporter) rawImportPath(path string) string {
	return i.wrappedImportPrefix + "raw\x00" + path
}

func isWrappedImportPath(path string) bool {
	return strings.HasPrefix(path, wrappedImportPrefix)
}

func (i *safeImporter) rewriteEvaluatedImports(path string, body []byte) ([]byte, error) {
	if !isJsonnetModule(path) {
		return body, nil
	}

	node, finalFodder, err := formatter.SnippetToRawAST(path, string(body))
	if err != nil {
		return nil, err
	}
	if err := rewriteImportNodes(node, i.wrapImportPath); err != nil {
		return nil, err
	}

	formatted, err := formatter.FormatNode(node, finalFodder, formatter.DefaultOptions())
	if err != nil {
		return nil, err
	}
	return []byte(formatted), nil
}

func rewriteImportNodes(node ast.Node, wrapImportPath func(string) string) error {
	visited := map[uintptr]bool{}
	var walk func(reflect.Value) error
	walk = func(value reflect.Value) error {
		if !value.IsValid() {
			return nil
		}
		if value.Kind() == reflect.Interface {
			if value.IsNil() {
				return nil
			}
			return walk(value.Elem())
		}
		if value.Kind() == reflect.Pointer {
			if value.IsNil() {
				return nil
			}
			ptr := value.Pointer()
			if visited[ptr] {
				return nil
			}
			visited[ptr] = true

			if value.Type() == reflect.TypeOf((*ast.Import)(nil)) {
				imp := value.Interface().(*ast.Import)
				path, err := jsonnetLiteralStringValue(imp.File)
				if err != nil {
					return err
				}
				if !strings.Contains(path, "\x00") {
					imp.File.Value = wrapImportPath(path)
				}
				return nil
			}
			return walk(value.Elem())
		}

		switch value.Kind() {
		case reflect.Struct:
			for index := range value.NumField() {
				if err := walk(value.Field(index)); err != nil {
					return err
				}
			}
		case reflect.Slice, reflect.Array:
			for index := range value.Len() {
				if err := walk(value.Index(index)); err != nil {
					return err
				}
			}
		case reflect.Map:
			for _, key := range value.MapKeys() {
				if err := walk(value.MapIndex(key)); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk(reflect.ValueOf(node))
}

func jsonnetLiteralStringValue(lit *ast.LiteralString) (string, error) {
	if !lit.Kind.FullyEscaped() {
		return lit.Value, nil
	}
	return jsonnetStringUnescape(lit.Value)
}

func jsonnetStringUnescape(s string) (string, error) {
	var buf bytes.Buffer
	for index := 0; index < len(s); {
		r, width := utf8.DecodeRuneInString(s[index:])
		index += width
		switch r {
		case '\\':
			if index >= len(s) {
				return "", fmt.Errorf("truncated escape sequence in string literal")
			}
			escaped, escapedWidth := utf8.DecodeRuneInString(s[index:])
			index += escapedWidth
			switch escaped {
			case '"':
				buf.WriteRune('"')
			case '\'':
				buf.WriteRune('\'')
			case '\\':
				buf.WriteRune('\\')
			case '/':
				buf.WriteRune('/')
			case 'b':
				buf.WriteRune('\b')
			case 'f':
				buf.WriteRune('\f')
			case 'n':
				buf.WriteRune('\n')
			case 'r':
				buf.WriteRune('\r')
			case 't':
				buf.WriteRune('\t')
			case 'u':
				decoded, nextIndex, err := decodeJsonnetUnicodeEscape(s, index)
				if err != nil {
					return "", err
				}
				index = nextIndex
				buf.WriteRune(decoded)
			default:
				return "", fmt.Errorf("unknown escape sequence in string literal: \\%c", escaped)
			}
		default:
			buf.WriteRune(r)
		}
	}
	return buf.String(), nil
}

func decodeJsonnetUnicodeEscape(s string, index int) (rune, int, error) {
	if index+4 > len(s) {
		return 0, index, fmt.Errorf("truncated unicode escape sequence in string literal")
	}
	codeBytes, err := hex.DecodeString(s[index : index+4])
	if err != nil {
		return 0, index, fmt.Errorf("unicode escape sequence was malformed: %s", s[index:index+4])
	}
	index += 4
	code := rune(int(codeBytes[0])*256 + int(codeBytes[1]))
	if !utf16.IsSurrogate(code) {
		return code, index, nil
	}

	highSurrogate := code
	if index+6 > len(s) {
		return 0, index, fmt.Errorf("truncated unicode surrogate pair escape sequence in string literal")
	}
	if s[index:index+2] != "\\u" {
		return 0, index, fmt.Errorf("unicode surrogate pair escape sequence missing low surrogate in string literal")
	}
	index += 2
	codeBytes, err = hex.DecodeString(s[index : index+4])
	if err != nil {
		return 0, index, fmt.Errorf("unicode low surrogate escape sequence was malformed: %s", s[index:index+4])
	}
	index += 4
	lowSurrogate := rune(int(codeBytes[0])*256 + int(codeBytes[1]))
	return utf16.DecodeRune(highSurrogate, lowSurrogate), index, nil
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
        if std.objectHasAll(base, key) && (std.type(patch[key]) == "object" || std.type(patch[key]) == "array")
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
