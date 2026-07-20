package render

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	jsonnet "github.com/google/go-jsonnet"
	"github.com/google/go-jsonnet/ast"
	"github.com/google/go-jsonnet/formatter"

	"github.com/carlos-sarmiento/kalip/internal/pathsafe"
)

// jsonnetMaxStack bounds recursion depth in the Jsonnet VM. It matches
// go-jsonnet's default, but is set explicitly so the limit is intentional
// rather than inherited.
const jsonnetMaxStack = 500

// Size limits for Jsonnet rendering. Declared as variables so tests can
// lower them; production code must treat them as constants.
var (
	// maxJsonnetImportBytes caps the size of any single file read by the
	// Jsonnet importer, including the entry file.
	maxJsonnetImportBytes int64 = 8 << 20
	// maxJsonnetOutputBytes caps the size of the rendered JSON output.
	maxJsonnetOutputBytes int64 = 16 << 20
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

// Render evaluates the requested Jsonnet file.
//
// go-jsonnet's evaluator accepts no context and cannot be hard-interrupted,
// so evaluation runs in a dedicated goroutine raced against ctx.Done(). When
// the context fires first, Render returns the context error promptly and the
// VM is abandoned: the goroutine may keep computing in the background until
// it finishes on its own (the importer aborts it at its next import). That
// residual CPU/memory use is an accepted limitation of go-jsonnet; the
// request itself must never hang.
func (JsonnetRenderer) Render(ctx context.Context, req Request) (Response, error) {
	if err := ctx.Err(); err != nil {
		return Response{}, err
	}

	vaultJSON, err := json.Marshal(req.Vault)
	if err != nil {
		// Marshal errors can embed the offending value (e.g.
		// json.UnsupportedValueError), which may be decrypted vault data.
		return Response{}, &redactedError{
			display: "marshal vault for jsonnet (error redacted: may contain secret values)",
			cause:   err,
		}
	}

	absPath := req.AbsPath
	if absPath == "" {
		absPath = filepath.Join(req.RepoRoot, filepath.FromSlash(req.RelPath))
	}

	importer, err := newSafeImporter(ctx, req.RepoRoot, req.ModuleSecrets, req.ExcludedImportPaths)
	if err != nil {
		return Response{}, err
	}

	vm := jsonnet.MakeVM()
	vm.MaxStack = jsonnetMaxStack
	vm.Importer(importer)
	vm.ExtCode("vault", string(vaultJSON))

	entry := importer.wrapImportPath(absPath)

	type evalResult struct {
		output string
		err    error
	}
	// Buffered so the evaluation goroutine can always deliver its result and
	// exit, even after the context path below has abandoned it.
	resultCh := make(chan evalResult, 1)
	go func() {
		output, err := evaluateJsonnetFile(vm, entry)
		resultCh <- evalResult{output: output, err: err}
	}()

	var output string
	select {
	case <-ctx.Done():
		return Response{}, fmt.Errorf("jsonnet evaluation aborted: %w", ctx.Err())
	case result := <-resultCh:
		if result.err != nil {
			return Response{}, importer.redactEvaluationError(result.err)
		}
		output = result.output
	}
	if err := ctx.Err(); err != nil {
		return Response{}, err
	}

	if int64(len(output)) > maxJsonnetOutputBytes {
		return Response{}, fmt.Errorf("jsonnet output is %d bytes, exceeding the maximum output size of %d bytes", len(output), maxJsonnetOutputBytes)
	}

	return Response{Body: []byte(output), ContentType: "application/json"}, nil
}

// evaluateJsonnetFile mirrors vm.EvaluateFile, but returns the raw typed
// errors (jsonnet.RuntimeError, static errors) instead of a message
// pre-flattened by vm.ErrorFormatter — the formatter quotes evaluated values
// and source lines, both of which can carry decrypted secrets.
func evaluateJsonnetFile(vm *jsonnet.VM, path string) (string, error) {
	node, _, err := vm.ImportAST("", path)
	if err != nil {
		return "", err
	}
	return vm.Evaluate(node)
}

// redactedError replaces an error whose message may embed decrypted secret
// values: Jsonnet runtime errors echo evaluated values (`error expr`,
// `assert ... : expr`), and static errors quote source lines of wrapped
// modules that have decrypted module secrets inlined. Error() returns only a
// safe, redacted summary.
type redactedError struct {
	display string
	cause   error
}

func (e *redactedError) Error() string { return e.display }

// Cause returns the unredacted underlying error. It is deliberately not
// exposed via Unwrap so that %w formatting and error-chain printers cannot
// resurface the secret-bearing message; only callers that guarantee a
// secret-safe sink should use it.
func (e *redactedError) Cause() error { return e.cause }

// staticErrorLike matches go-jsonnet's static (parse/analysis) errors, whose
// concrete type lives in an internal package.
type staticErrorLike interface {
	error
	Loc() ast.LocationRange
}

// redactEvaluationError converts a raw go-jsonnet evaluation error into one
// that is safe to log. Errors produced by the importer itself are our own
// messages (paths only, no secret values) and are preserved verbatim; all
// other evaluation errors keep only a category and source location.
func (i *safeImporter) redactEvaluationError(err error) error {
	if i.importErr != nil {
		return fmt.Errorf("evaluate jsonnet: %w", i.importErr)
	}

	var runtimeErr jsonnet.RuntimeError
	if errors.As(err, &runtimeErr) {
		return &redactedError{
			display: "evaluate jsonnet: runtime error" + redactedErrorLocation(runtimeErr.StackTrace) + " (message redacted: may contain secret values)",
			cause:   err,
		}
	}

	var staticErr staticErrorLike
	if errors.As(err, &staticErr) {
		loc := ""
		if l := staticErr.Loc(); l.IsSet() {
			loc = " at " + l.String()
		}
		return &redactedError{
			display: "evaluate jsonnet: static error" + loc + " (message redacted: may contain secret values)",
			cause:   err,
		}
	}

	return &redactedError{
		display: "evaluate jsonnet: evaluation failed (message redacted: may contain secret values)",
		cause:   err,
	}
}

func redactedErrorLocation(trace []jsonnet.TraceFrame) string {
	for index := len(trace) - 1; index >= 0; index-- {
		if loc := trace[index].Loc; loc.IsSet() {
			return " at " + loc.String()
		}
	}
	return ""
}

const wrappedImportPrefix = "\x00kalip-wrap\x00"

type safeImporter struct {
	ctx                 context.Context
	root                string
	moduleSecrets       ModuleSecretsLoader
	excludedPaths       map[string]struct{}
	cache               map[string]jsonnet.Contents
	wrappedImportPrefix string
	wrappedImports      map[string]string
	// importErr records the most recent error returned to the VM. Jsonnet has
	// no error recovery, so when evaluation fails after an import error, that
	// import error is the cause and its message (written by us, containing
	// paths but never secret values) is safe to surface.
	importErr error
}

func newSafeImporter(ctx context.Context, root string, moduleSecrets ModuleSecretsLoader, excludedPaths []string) (*safeImporter, error) {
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
	realExcludedPaths := make(map[string]struct{}, len(excludedPaths))
	for _, excludedPath := range excludedPaths {
		if excludedPath == "" {
			continue
		}
		absExcludedPath, err := filepath.Abs(excludedPath)
		if err != nil {
			return nil, fmt.Errorf("resolve excluded jsonnet import path: %w", err)
		}
		realExcludedPath, err := filepath.EvalSymlinks(absExcludedPath)
		if err != nil {
			return nil, fmt.Errorf("resolve excluded jsonnet import path symlinks: %w", err)
		}
		if !pathsafe.Within(realRoot, realExcludedPath) {
			return nil, errors.New("excluded jsonnet import path is outside repo root")
		}
		realExcludedPaths[realExcludedPath] = struct{}{}
	}
	return &safeImporter{
		ctx:                 ctx,
		root:                realRoot,
		moduleSecrets:       moduleSecrets,
		excludedPaths:       realExcludedPaths,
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
	contents, foundAt, err := i.doImport(importedFrom, importedPath)
	if err != nil {
		i.importErr = err
	}
	return contents, foundAt, err
}

func (i *safeImporter) doImport(importedFrom, importedPath string) (jsonnet.Contents, string, error) {
	// An evaluation abandoned by Render (context expired) stops at its next
	// import instead of running fully to completion.
	if err := i.ctx.Err(); err != nil {
		return jsonnet.Contents{}, "", err
	}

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
	if !pathsafe.Within(i.root, absCandidate) {
		return jsonnet.Contents{}, "", fmt.Errorf("jsonnet import path escapes repo root: %q", candidate)
	}

	realCandidate, err := filepath.EvalSymlinks(absCandidate)
	if err != nil {
		return jsonnet.Contents{}, "", err
	}
	if !pathsafe.Within(i.root, realCandidate) {
		return jsonnet.Contents{}, "", fmt.Errorf("jsonnet import path escapes repo root: %q", candidate)
	}
	if _, excluded := i.excludedPaths[realCandidate]; excluded {
		return jsonnet.Contents{}, "", errors.New("jsonnet import path is excluded")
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
	body, err := readImportFile(realCandidate)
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

// readImportFile reads a resolved import path, narrowing the TOCTOU window
// between the EvalSymlinks containment check and the read: it opens the file,
// then verifies via Lstat+SameFile that the opened handle is the same
// regular, non-symlink file the path names — a final path component swapped
// for a symlink after resolution is rejected rather than followed.
//
// The final path component is guarded here. Intermediate directory components
// can still in principle be re-pointed between resolution and open, but the
// checkout is not expected to be concurrently mutated during a render (per-repo
// sync is serialized elsewhere).
func readImportFile(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	openedInfo, err := file.Stat()
	if err != nil {
		return nil, err
	}
	pathInfo, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if pathInfo.Mode()&os.ModeSymlink != 0 || !os.SameFile(openedInfo, pathInfo) {
		return nil, fmt.Errorf("jsonnet import changed during read: %q", path)
	}
	if !openedInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("jsonnet import is not a regular file: %q", path)
	}
	if openedInfo.Size() > maxJsonnetImportBytes {
		return nil, fmt.Errorf("jsonnet import %q is %d bytes, exceeding the maximum import size of %d bytes", path, openedInfo.Size(), maxJsonnetImportBytes)
	}

	body, err := io.ReadAll(io.LimitReader(file, maxJsonnetImportBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > maxJsonnetImportBytes {
		return nil, fmt.Errorf("jsonnet import %q exceeds the maximum import size of %d bytes", path, maxJsonnetImportBytes)
	}
	return body, nil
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

// jsonnetStringUnescape mirrors go-jsonnet's parser.StringUnescape, which
// lives in an internal package and cannot be imported. Its behavior is locked
// to the parser's by table-driven tests (TestJsonnetStringUnescape).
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
		// The loader shells out to the decryption tool; its errors may carry
		// partially decrypted output or secret-bearing diagnostics.
		return nil, &redactedError{
			display: fmt.Sprintf("load module secrets %s (error redacted: may contain secret values)", path),
			cause:   err,
		}
	}
	if secretsPath == "" {
		return body, nil
	}
	if secrets == nil {
		secrets = map[string]any{}
	}
	secretsJSON, err := json.Marshal(secrets)
	if err != nil {
		// Marshal errors can embed the offending decrypted value.
		return nil, &redactedError{
			display: fmt.Sprintf("marshal module secrets %s (error redacted: may contain secret values)", path),
			cause:   err,
		}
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

func errorsIsNotExist(err error) bool {
	return errors.Is(err, fs.ErrNotExist)
}
