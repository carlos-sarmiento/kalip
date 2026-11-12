// Package sopsedit applies an agent patch, written in the Kalip YAML merge
// language, to an existing SOPS document and returns the re-encrypted file.
//
// The edit never re-encrypts the whole document: the patch is merged over the
// decrypted tree, the difference becomes a minimal list of "sops set" and
// "sops unset" operations, and those run against a private temporary copy.
// Untouched values keep their exact ciphertext; SOPS updates the MAC and
// lastmodified. The temporary copy is removed before returning, and nothing
// is written anywhere else.
package sopsedit

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/carlos-sarmiento/kalip/internal/render"
	"gopkg.in/yaml.v3"
)

// MaxOperations bounds the sops processes one edit may start.
var MaxOperations = 128

// Editor is the SOPS surface sopsedit needs; vault.Editor implements it.
type Editor interface {
	Decrypt(ctx context.Context, path string) (*yaml.Node, error)
	Set(ctx context.Context, path, index, jsonValue string) error
	Unset(ctx context.Context, path, index string) error
}

// Error is a failure whose message is safe to show the caller: it never
// contains decrypted values.
type Error struct{ Message string }

func (e *Error) Error() string { return e.Message }

func userError(format string, args ...any) error {
	return &Error{Message: fmt.Sprintf(format, args...)}
}

// Change is one applied operation, by key path. Values are never reported.
type Change struct {
	Action string `json:"action"` // "set" or "delete"
	Path   string `json:"path"`
}

// Result is a completed edit.
type Result struct {
	Content []byte
	Changed bool
	Changes []Change
}

type segment struct {
	key   string
	index int
	isKey bool
}

type operation struct {
	unset bool
	path  []segment
	value string // strict canonical JSON for set
}

// Apply merges patch over the decrypted document in original (a SOPS file
// named name, whose extension selects the format) and returns the
// re-encrypted result. A patch that changes nothing returns original as is.
func Apply(ctx context.Context, editor Editor, name string, original, patch []byte) (Result, error) {
	ext := strings.ToLower(filepath.Ext(name))
	if ext != ".yaml" && ext != ".yml" && ext != ".json" {
		return Result{}, userError("only .yaml, .yml, and .json SOPS files can be edited")
	}
	patchRoot, err := render.ParsePatch(patch)
	if err != nil {
		return Result{}, userError("%s", err.Error())
	}
	for index := 0; index < len(patchRoot.Content); index += 2 {
		if patchRoot.Content[index].Value == "sops" {
			return Result{}, userError("the top-level sops key holds SOPS metadata and cannot be patched")
		}
	}

	dir, err := os.MkdirTemp("", "kalip-sops-edit-")
	if err != nil {
		return Result{}, fmt.Errorf("create private work directory: %w", err)
	}
	defer os.RemoveAll(dir)
	// The basename keeps the extension; sops picks the format from it.
	work := filepath.Join(dir, "document"+ext)
	if err := os.WriteFile(work, original, 0o600); err != nil {
		return Result{}, fmt.Errorf("write private work copy: %w", err)
	}

	base, err := editor.Decrypt(ctx, work)
	if err != nil {
		return Result{}, userError("the file is not a SOPS document Kalip can decrypt")
	}
	// Merge into a copy whose nodes are recorded: untouched nodes keep their
	// identity, and every value the patch supplies is a new node. A supplied
	// scalar is always written, even when it equals the current value, so the
	// result (changed, changes, ciphertext) never reveals whether a guessed
	// secret was right.
	working := cloneNode(base)
	fromBase := map[*yaml.Node]bool{}
	recordNodes(working, fromBase)
	merged, err := render.ApplyPatchInPlace(working, patchRoot)
	if err != nil {
		return Result{}, userError("%s", err.Error())
	}

	var ops []operation
	if err := diff(base, merged, nil, fromBase, &ops); err != nil {
		return Result{}, err
	}
	if len(ops) == 0 {
		return Result{Content: original, Changed: false, Changes: []Change{}}, nil
	}
	if len(ops) > MaxOperations {
		return Result{}, userError("the patch needs %d SOPS operations; the limit is %d, so split it into smaller patches", len(ops), MaxOperations)
	}

	changes := make([]Change, 0, len(ops))
	for _, op := range ops {
		index, err := sopsIndex(op.path)
		if err != nil {
			return Result{}, err
		}
		if op.unset {
			err = editor.Unset(ctx, work, index)
			changes = append(changes, Change{Action: "delete", Path: displayPath(op.path)})
		} else {
			// sops set leaves the file untouched when the value is already
			// equal, which would reveal a correct guess through the returned
			// bytes. Writing a placeholder of another value first forces a
			// fresh ciphertext (new IV) and MAC for every set, equal or not.
			err = editor.Set(ctx, work, index, placeholderFor(op.value))
			if err == nil {
				err = editor.Set(ctx, work, index, op.value)
			}
			changes = append(changes, Change{Action: "set", Path: displayPath(op.path)})
		}
		if err != nil {
			return Result{}, fmt.Errorf("apply %s: %w", displayPath(op.path), err)
		}
	}

	// Never return a file that does not decrypt to exactly the merged tree.
	result, err := editor.Decrypt(ctx, work)
	if err != nil {
		return Result{}, fmt.Errorf("verify edited document: %w", err)
	}
	want, err := canon(merged, false)
	if err != nil {
		return Result{}, err
	}
	got, err := canon(result, false)
	if err != nil {
		return Result{}, err
	}
	if want != got {
		return Result{}, errors.New("verify edited document: decrypted result does not match the patch (details withheld)")
	}
	content, err := os.ReadFile(work)
	if err != nil {
		return Result{}, fmt.Errorf("read edited document: %w", err)
	}
	return Result{Content: content, Changed: true, Changes: changes}, nil
}

func extend(path []segment, next segment) []segment {
	out := make([]segment, len(path), len(path)+1)
	copy(out, path)
	return append(out, next)
}

// placeholderFor returns a JSON value that never equals value.
func placeholderFor(value string) string {
	if value == "false" {
		return "true"
	}
	return "false"
}

func cloneNode(node *yaml.Node) *yaml.Node {
	clone := *node
	clone.Content = make([]*yaml.Node, len(node.Content))
	for i, child := range node.Content {
		clone.Content[i] = cloneNode(child)
	}
	return &clone
}

func recordNodes(node *yaml.Node, seen map[*yaml.Node]bool) {
	seen[node] = true
	for _, child := range node.Content {
		recordNodes(child, seen)
	}
}

// diff compares base with merged. fromBase holds the merged tree's nodes that
// the patch left untouched; every other scalar was supplied by the patch and
// is set unconditionally.
func diff(base, merged *yaml.Node, path []segment, fromBase map[*yaml.Node]bool, ops *[]operation) error {
	switch {
	case base.Kind == yaml.MappingNode && merged.Kind == yaml.MappingNode:
		mergedKeys := map[string]*yaml.Node{}
		for i := 0; i < len(merged.Content); i += 2 {
			mergedKeys[merged.Content[i].Value] = merged.Content[i+1]
		}
		baseKeys := map[string]*yaml.Node{}
		for i := 0; i < len(base.Content); i += 2 {
			key, value := base.Content[i].Value, base.Content[i+1]
			baseKeys[key] = value
			child := extend(path, segment{key: key, isKey: true})
			next, ok := mergedKeys[key]
			if !ok {
				*ops = append(*ops, operation{unset: true, path: child})
				continue
			}
			if err := diff(value, next, child, fromBase, ops); err != nil {
				return err
			}
		}
		for i := 0; i < len(merged.Content); i += 2 {
			key := merged.Content[i].Value
			if _, ok := baseKeys[key]; ok {
				continue
			}
			if err := add(merged.Content[i+1], extend(path, segment{key: key, isKey: true}), ops); err != nil {
				return err
			}
		}
		return nil
	case base.Kind == yaml.SequenceNode && merged.Kind == yaml.SequenceNode:
		shared := min(len(base.Content), len(merged.Content))
		for i := 0; i < shared; i++ {
			if err := diff(base.Content[i], merged.Content[i], extend(path, segment{index: i}), fromBase, ops); err != nil {
				return err
			}
		}
		for i := shared; i < len(merged.Content); i++ {
			if err := add(merged.Content[i], extend(path, segment{index: i}), ops); err != nil {
				return err
			}
		}
		// Remove trailing elements from the end so indices stay valid.
		for i := len(base.Content) - 1; i >= len(merged.Content); i-- {
			*ops = append(*ops, operation{unset: true, path: extend(path, segment{index: i})})
		}
		return nil
	case base.Kind == yaml.ScalarNode && merged.Kind == yaml.ScalarNode:
		if !fromBase[merged] {
			return add(merged, path, ops)
		}
		before, err := canon(base, false)
		if err != nil {
			return err
		}
		after, err := canon(merged, false)
		if err != nil {
			return err
		}
		if before == after {
			return nil
		}
		return add(merged, path, ops)
	default:
		// Kind change. "sops set" replaces any value with a non-array value in
		// place, which also keeps array indices stable. An array value is
		// built element by element, which needs the old value gone first; that
		// only happens at a mapping key (a direct array element has no
		// following siblings to shift when it is replaced by a non-array).
		if merged.Kind == yaml.SequenceNode {
			if len(path) > 0 && !path[len(path)-1].isKey {
				return userError("%s: replacing an array element with an array is not supported by SOPS; replace the parent array instead", displayPath(path))
			}
			*ops = append(*ops, operation{unset: true, path: path})
		}
		return add(merged, path, ops)
	}
}

// add sets a new value. sops set cannot take an array as the value, so an
// array is built element by element; setting index 0 under a missing key
// creates the list.
func add(value *yaml.Node, path []segment, ops *[]operation) error {
	if value.Kind == yaml.SequenceNode {
		if len(value.Content) == 0 {
			return userError("%s: SOPS cannot create an empty array; omit the key or add at least one element", displayPath(path))
		}
		for i, child := range value.Content {
			if err := add(child, extend(path, segment{index: i}), ops); err != nil {
				return err
			}
		}
		return nil
	}
	encoded, err := canon(value, true)
	if err != nil {
		return userError("%s: %s", displayPath(path), err.Error())
	}
	*ops = append(*ops, operation{path: path, value: encoded})
	return nil
}

// canon encodes a node as JSON. strict output is what sops receives and
// rejects values SOPS cannot store exactly; lenient output is only compared
// and treats every number as float64, as SOPS stores numbers.
func canon(node *yaml.Node, strict bool) (string, error) {
	var builder strings.Builder
	if err := writeCanon(&builder, node, strict); err != nil {
		return "", err
	}
	return builder.String(), nil
}

func writeCanon(b *strings.Builder, node *yaml.Node, strict bool) error {
	switch node.Kind {
	case yaml.MappingNode:
		type pair struct {
			key   string
			value *yaml.Node
		}
		pairs := make([]pair, 0, len(node.Content)/2)
		for i := 0; i < len(node.Content); i += 2 {
			pairs = append(pairs, pair{node.Content[i].Value, node.Content[i+1]})
		}
		if !strict {
			sort.Slice(pairs, func(i, j int) bool { return pairs[i].key < pairs[j].key })
		}
		b.WriteByte('{')
		for i, p := range pairs {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(strconv.Quote(p.key))
			b.WriteByte(':')
			if err := writeCanon(b, p.value, strict); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	case yaml.SequenceNode:
		b.WriteByte('[')
		for i, child := range node.Content {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeCanon(b, child, strict); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case yaml.ScalarNode:
		if strict {
			text, err := render.PatchScalarJSON(node)
			if err != nil {
				return err
			}
			b.WriteString(text)
			return nil
		}
		b.WriteString(lenientScalar(node))
	default:
		return errors.New("unsupported node in SOPS document")
	}
	return nil
}

func lenientScalar(node *yaml.Node) string {
	switch node.ShortTag() {
	case "!!int", "!!float":
		value, _, err := big.ParseFloat(strings.ReplaceAll(node.Value, "_", ""), 0, 53, big.ToNearestEven)
		if err == nil {
			f, _ := value.Float64()
			return "n:" + strconv.FormatFloat(f, 'g', -1, 64)
		}
		if text, err := render.PatchScalarJSON(node); err == nil {
			return "n:" + text
		}
		return "n?" + node.Value
	case "!!bool":
		return "b:" + strings.ToLower(node.Value)
	case "!!null":
		return "null"
	default:
		var value string
		if err := node.Decode(&value); err != nil {
			value = node.Value
		}
		return strconv.Quote(value)
	}
}

// sopsIndex renders a path in sops' index syntax, for example
// ["db"]["hosts"][0]. sops does not unescape keys, so keys it cannot address
// are refused.
func sopsIndex(path []segment) (string, error) {
	if len(path) == 0 {
		return "", userError("the document root cannot be replaced")
	}
	var b strings.Builder
	for _, s := range path {
		if !s.isKey {
			b.WriteString("[" + strconv.Itoa(s.index) + "]")
			continue
		}
		if s.key == "" || strings.ContainsAny(s.key, "\"\\") || strings.IndexFunc(s.key, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
			return "", userError("%s: keys that are empty or contain quotes, backslashes, or control characters cannot be edited through SOPS", displayPath(path))
		}
		b.WriteString("[\"" + s.key + "\"]")
	}
	return b.String(), nil
}

func displayPath(path []segment) string {
	if len(path) == 0 {
		return "/"
	}
	var b strings.Builder
	for _, s := range path {
		b.WriteByte('/')
		if s.isKey {
			token := strings.ReplaceAll(s.key, "~", "~0")
			b.WriteString(strings.ReplaceAll(token, "/", "~1"))
		} else {
			b.WriteString(strconv.Itoa(s.index))
		}
	}
	return b.String()
}
