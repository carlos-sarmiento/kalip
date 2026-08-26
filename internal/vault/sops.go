// Package vault locates and decrypts SOPS-encrypted vault files that sit
// alongside render targets.
//
// Trust model and caveats:
//
//   - Decrypted secrets exist as plaintext in process memory: the raw sops
//     stdout buffer, the parsed value returned to callers, and any
//     re-marshalled copies made downstream (e.g. by the jsonnet renderer).
//     No scrubbing is attempted; Go's garbage collector and string
//     immutability make reliable zeroing impractical. Callers must treat
//     process memory (and core dumps) as containing plaintext secrets.
//
//   - Candidate vault files are validated (symlink rejection, containment
//     within the target directory) before decryption, but the file is
//     re-opened by path inside the sops child process afterwards. This
//     leaves an unavoidable TOCTOU window: the repo checkout is assumed not
//     to be concurrently mutated by an untrusted party between candidate
//     validation and the sops open. Repo sync should be serialized per repo.
//
//   - PATH (consulted once, at loader construction) and the process
//     environment are trusted. The sops child inherits the full environment,
//     which is required for its key material (SOPS_AGE_KEY, cloud
//     credentials, ...).
//
//   - sops output is never included in returned errors: stderr can carry key
//     material or plaintext fragments in some failure modes, and stdout can
//     hold partially decrypted plaintext. Errors report only the exit
//     condition.
package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/carlos-sarmiento/kalip/internal/pathsafe"
	"gopkg.in/yaml.v3"
)

type Loader interface {
	Load(context.Context, string) (any, string, error)
}

// defaultMaxDecryptedOutput caps how many bytes of decrypted sops output are
// buffered per request, bounding memory use for attacker-influenceable repos.
const defaultMaxDecryptedOutput int64 = 8 << 20 // 8 MiB

// Secret-overlay JSON is decoded recursively into a YAML node tree. These
// bounds mirror the YAML renderer so hostile decrypted input cannot exhaust
// the stack or allocate an unbounded number of nodes before rendering starts.
const (
	maxSecretOverlayDepth = 500
	maxSecretOverlayNodes = 100_000
)

// sopsWaitDelay bounds how long we wait for the stdout/stderr pipes to drain
// after the context is cancelled and sops is killed, so a wedged child can
// never hang the request beyond its deadline.
const sopsWaitDelay = 5 * time.Second

type SOPSLoader struct {
	names []string
	// sopsPath is the absolute path of the sops binary, resolved from PATH
	// once at construction so later requests cannot be redirected by PATH
	// changes. sopsErr records a failed lookup; it is surfaced only when a
	// vault actually needs decrypting.
	sopsPath  string
	sopsErr   error
	maxOutput int64
	ageKey    string
	hasAgeKey bool
}

func NewSOPSLoader(names []string) SOPSLoader {
	sopsPath, sopsErr := exec.LookPath("sops")
	if sopsErr != nil {
		sopsPath = ""
	}
	return SOPSLoader{
		names:     append([]string(nil), names...),
		sopsPath:  sopsPath,
		sopsErr:   sopsErr,
		maxOutput: defaultMaxDecryptedOutput,
	}
}

// WithAgeKey returns a copy of the loader that injects age identity text into
// the sops child process through SOPS_AGE_KEY. The parent process environment
// is not modified, and the key is never placed in command-line arguments.
func (l SOPSLoader) WithAgeKey(ageKey string) SOPSLoader {
	l.ageKey = ageKey
	l.hasAgeKey = true
	return l
}

func (l SOPSLoader) Load(ctx context.Context, targetPath string) (any, string, error) {
	vaultPath, ok, err := l.find(targetPath)
	return l.loadPath(ctx, vaultPath, ok, err)
}

func (l SOPSLoader) LoadModuleSecrets(ctx context.Context, targetPath string) (any, string, error) {
	vaultPath, ok, err := l.findModuleSecrets(targetPath)
	value, loadedPath, err := l.loadPath(ctx, vaultPath, ok, err)
	if err != nil || loadedPath == "" {
		return value, loadedPath, err
	}
	// Module secrets are merged into module output downstream, which requires
	// an object; fail loudly here instead of silently skipping the merge.
	if _, isObject := value.(map[string]any); !isObject {
		return nil, loadedPath, fmt.Errorf(
			"module secrets %s: decrypted top-level value must be a JSON object, got %s",
			loadedPath, jsonTypeName(value))
	}
	return value, loadedPath, nil
}

// LoadSecretOverlay loads the optional file-specific sibling overlay for a
// YAML render target. Unlike Load, it never considers configured directory
// vault names, and unlike LoadModuleSecrets it accepts the YAML, YML, and JSON
// SOPS sibling spellings defined by the YAML renderer contract.
func (l SOPSLoader) LoadSecretOverlay(ctx context.Context, targetPath string) (*yaml.Node, string, error) {
	overlayPath, ok, err := l.findSecretOverlay(targetPath)
	if err != nil {
		return nil, "", err
	}
	if !ok {
		return nil, "", nil
	}
	if l.sopsErr != nil {
		return nil, overlayPath, fmt.Errorf("locate sops binary: %w", l.sopsErr)
	}

	output, err := l.decrypt(ctx, overlayPath)
	if err != nil {
		return nil, overlayPath, err
	}
	if len(bytes.TrimSpace(output)) == 0 {
		return nil, overlayPath, fmt.Errorf("decrypt secret overlay %s: sops succeeded but produced no output", overlayPath)
	}

	node, err := decodeSecretOverlayJSON(output)
	if err != nil {
		// JSON decoder errors can quote input fragments. The decrypted document
		// is secret-bearing, so only surface a fixed redacted category.
		return nil, overlayPath, fmt.Errorf("parse decrypted secret overlay JSON %s: invalid JSON data (details withheld)", overlayPath)
	}
	return node, overlayPath, nil
}

func (l SOPSLoader) loadPath(ctx context.Context, vaultPath string, ok bool, findErr error) (any, string, error) {
	if findErr != nil {
		return nil, "", findErr
	}
	if !ok {
		return map[string]any{}, "", nil
	}
	if l.sopsErr != nil {
		return nil, vaultPath, fmt.Errorf("locate sops binary: %w", l.sopsErr)
	}

	output, err := l.decrypt(ctx, vaultPath)
	if err != nil {
		return nil, vaultPath, err
	}
	if len(bytes.TrimSpace(output)) == 0 {
		// A successful decrypt that produces nothing indicates a truncated or
		// misconfigured vault; surfacing it beats silently shipping a config
		// with no secrets.
		return nil, vaultPath, fmt.Errorf("decrypt vault %s: sops succeeded but produced no output", vaultPath)
	}

	var value any
	if err := json.Unmarshal(output, &value); err != nil {
		return nil, vaultPath, fmt.Errorf("parse decrypted vault JSON %s: %w", vaultPath, err)
	}
	if value == nil {
		// A vault that decrypts to literal JSON null is deliberately treated
		// as an empty secret set.
		value = map[string]any{}
	}

	return value, vaultPath, nil
}

// decrypt runs sops on vaultPath and returns its stdout. Stdout and stderr
// are kept strictly separate; stderr is discarded and neither stream is ever
// interpolated into a returned error (see the package comment).
func (l SOPSLoader) decrypt(ctx context.Context, vaultPath string) ([]byte, error) {
	// "--" guarantees the path is never parsed as an option, regardless of
	// future path-construction changes.
	cmd := exec.CommandContext(ctx, l.sopsPath, "--decrypt", "--output-type", "json", "--", vaultPath)
	if l.hasAgeKey {
		cmd.Env = environmentWithAgeKey(l.ageKey)
	}
	stdout := &boundedBuffer{max: l.maxOutput}
	cmd.Stdout = stdout
	cmd.Stderr = io.Discard
	// On ctx cancellation CommandContext kills sops outright (no graceful
	// signal that could flush more plaintext); WaitDelay bounds the pipe
	// drain so Wait cannot hang afterwards.
	cmd.WaitDelay = sopsWaitDelay

	err := cmd.Run()
	if stdout.truncated {
		return nil, fmt.Errorf("decrypt vault %s: decrypted output exceeds %d byte limit", vaultPath, l.maxOutput)
	}
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("decrypt vault %s: %w", vaultPath, ctxErr)
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return nil, fmt.Errorf("decrypt vault %s: sops exited with status %d (output withheld)", vaultPath, exitErr.ExitCode())
		}
		return nil, fmt.Errorf("decrypt vault %s: run sops: %w", vaultPath, err)
	}
	return stdout.buf.Bytes(), nil
}

func environmentWithAgeKey(ageKey string) []string {
	env := os.Environ()
	filtered := make([]string, 0, len(env)+1)
	for _, entry := range env {
		name, _, _ := strings.Cut(entry, "=")
		switch name {
		case "SOPS_AGE_KEY", "SOPS_AGE_KEY_FILE", "SOPS_AGE_KEY_CMD":
			continue
		default:
			filtered = append(filtered, entry)
		}
	}
	return append(filtered, "SOPS_AGE_KEY="+ageKey)
}

var errOutputLimitExceeded = errors.New("decrypted output limit exceeded")

// boundedBuffer is an io.Writer that refuses to grow past max. The truncated
// flag must be consulted after cmd.Run: depending on timing the child may die
// from EPIPE (yielding an ExitError) instead of surfacing the write error.
type boundedBuffer struct {
	buf       bytes.Buffer
	max       int64
	truncated bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if int64(b.buf.Len())+int64(len(p)) > b.max {
		b.truncated = true
		return 0, errOutputLimitExceeded
	}
	return b.buf.Write(p)
}

func jsonTypeName(value any) string {
	switch value.(type) {
	case map[string]any:
		return "object"
	case []any:
		return "array"
	case string:
		return "string"
	case float64:
		return "number"
	case bool:
		return "boolean"
	case nil:
		return "null"
	default:
		return fmt.Sprintf("%T", value)
	}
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

func (l SOPSLoader) findSecretOverlay(targetPath string) (string, bool, error) {
	dir, base, _, err := vaultTarget(targetPath)
	if err != nil {
		return "", false, err
	}

	candidates := []string{
		filepath.Join(dir, base+".secrets.sops.yaml"),
		filepath.Join(dir, base+".secrets.sops.yml"),
		filepath.Join(dir, base+".secrets.sops.json"),
	}
	return findUniqueVaultCandidate(dir, candidates)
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

// findVaultCandidate validates each candidate and returns the first regular,
// non-symlinked file contained in dir. Every error path must return an empty
// path: loadPath and its callers rely on the invariant that a non-empty vault
// path is only produced alongside a nil error.
func findVaultCandidate(dir string, candidates []string) (string, bool, error) {
	seen := map[string]struct{}{}
	for _, candidate := range candidates {
		if _, exists := seen[candidate]; exists {
			continue
		}
		seen[candidate] = struct{}{}

		validated, ok, err := validateVaultCandidate(dir, candidate)
		if err != nil {
			return "", false, err
		}
		if ok {
			return validated, true, nil
		}
	}

	return "", false, nil
}

// findUniqueVaultCandidate checks every distinct candidate and rejects
// ambiguity. It is intentionally separate from findVaultCandidate: generic
// vault and Jsonnet module-secret lookup retain their established ordered
// first-match behavior, while YAML overlays fail closed when multiple sibling
// formats coexist.
func findUniqueVaultCandidate(dir string, candidates []string) (string, bool, error) {
	seen := map[string]struct{}{}
	found := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		if _, exists := seen[candidate]; exists {
			continue
		}
		seen[candidate] = struct{}{}

		validated, ok, err := validateVaultCandidate(dir, candidate)
		if err != nil {
			return "", false, err
		}
		if ok {
			found = append(found, validated)
		}
	}

	switch len(found) {
	case 0:
		return "", false, nil
	case 1:
		return found[0], true, nil
	default:
		return "", false, fmt.Errorf("ambiguous secret overlay: found %d sibling candidates", len(found))
	}
}

func validateVaultCandidate(dir, candidate string) (string, bool, error) {
	absCandidate, err := filepath.Abs(candidate)
	if err != nil {
		return "", false, fmt.Errorf("resolve vault candidate %s: %w", candidate, err)
	}
	if !pathsafe.Within(dir, absCandidate) {
		return "", false, nil
	}

	info, err := os.Lstat(absCandidate)
	switch {
	case err == nil && info.Mode()&os.ModeSymlink != 0:
		return "", false, nil
	case err == nil && !info.IsDir():
		resolved, err := filepath.EvalSymlinks(absCandidate)
		if err != nil {
			return "", false, fmt.Errorf("resolve vault candidate symlinks %s: %w", absCandidate, err)
		}
		if !pathsafe.Within(dir, resolved) {
			return "", false, nil
		}
		return absCandidate, true, nil
	case err == nil && info.IsDir():
		return "", false, nil
	case os.IsNotExist(err):
		return "", false, nil
	default:
		return "", false, fmt.Errorf("inspect vault candidate %s: %w", absCandidate, err)
	}
}

func decodeSecretOverlayJSON(body []byte) (*yaml.Node, error) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	nodeCount := 0
	content, err := decodeSecretOverlayValue(decoder, 0, &nodeCount)
	if err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, errors.New("multiple JSON values")
		}
		return nil, err
	}
	return &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{content}}, nil
}

func decodeSecretOverlayValue(decoder *json.Decoder, depth int, nodeCount *int) (*yaml.Node, error) {
	if depth > maxSecretOverlayDepth {
		return nil, errors.New("secret overlay nesting depth exceeded")
	}
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	(*nodeCount)++
	if *nodeCount > maxSecretOverlayNodes {
		return nil, errors.New("secret overlay node count exceeded")
	}

	switch value := token.(type) {
	case json.Delim:
		switch value {
		case '{':
			node := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			seen := map[string]struct{}{}
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return nil, err
				}
				key, ok := keyToken.(string)
				if !ok {
					return nil, errors.New("JSON object key is not a string")
				}
				if _, duplicate := seen[key]; duplicate {
					return nil, errors.New("duplicate JSON object key")
				}
				seen[key] = struct{}{}
				(*nodeCount)++
				if *nodeCount > maxSecretOverlayNodes {
					return nil, errors.New("secret overlay node count exceeded")
				}
				child, err := decodeSecretOverlayValue(decoder, depth+1, nodeCount)
				if err != nil {
					return nil, err
				}
				node.Content = append(node.Content,
					&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
					child,
				)
			}
			closing, err := decoder.Token()
			if err != nil || closing != json.Delim('}') {
				return nil, errors.New("unterminated JSON object")
			}
			return node, nil
		case '[':
			node := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
			for decoder.More() {
				child, err := decodeSecretOverlayValue(decoder, depth+1, nodeCount)
				if err != nil {
					return nil, err
				}
				node.Content = append(node.Content, child)
			}
			closing, err := decoder.Token()
			if err != nil || closing != json.Delim(']') {
				return nil, errors.New("unterminated JSON array")
			}
			return node, nil
		default:
			return nil, errors.New("unexpected JSON delimiter")
		}
	case string:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value}, nil
	case json.Number:
		tag := "!!int"
		if strings.ContainsAny(value.String(), ".eE") {
			tag = "!!float"
		}
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: value.String()}, nil
	case bool:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: strconv.FormatBool(value)}, nil
	case nil:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!null", Value: "null"}, nil
	default:
		return nil, fmt.Errorf("unsupported JSON token type %T", token)
	}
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
