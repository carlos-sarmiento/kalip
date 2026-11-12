package render

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// MaxPatchBytes bounds an agent-supplied patch document.
var MaxPatchBytes int64 = 256 << 10

// ParsePatch parses an agent patch: one YAML mapping written in the Kalip
// merge language. Mappings merge recursively, scalars replace scalars, an
// array collision needs !kalip/append-array, !kalip/merge-positional-array, or
// !kalip/overwrite-array on the patch array, !kalip/overwrite-map replaces a
// mapping, and !kalip/delete removes an existing key. Values must be
// JSON-compatible: no anchors, aliases, merge keys, includes, timestamps, or
// custom tags.
func ParsePatch(body []byte) (*yaml.Node, error) {
	if int64(len(body)) > MaxPatchBytes {
		return nil, fmt.Errorf("patch exceeds maximum size of %d bytes", MaxPatchBytes)
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return nil, errors.New("patch is empty")
	}
	decoder := yaml.NewDecoder(bytes.NewReader(body))
	var document yaml.Node
	if err := decoder.Decode(&document); err != nil {
		return nil, fmt.Errorf("parse patch: %w", err)
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("parse patch: exactly one YAML document is required")
	}
	if document.Kind != yaml.DocumentNode || len(document.Content) != 1 || document.Content[0] == nil {
		return nil, errors.New("parse patch: exactly one YAML document is required")
	}
	root := document.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil, errors.New("parse patch: the patch root must be a mapping")
	}
	nodes := 0
	if err := validatePatchNode(root, 0, "", &nodes); err != nil {
		return nil, err
	}
	return root, nil
}

func validatePatchNode(node *yaml.Node, depth int, path string, nodes *int) error {
	if depth > maxYAMLDepth {
		return fmt.Errorf("patch at %s: nesting depth exceeds %d", displayYAMLPath(path), maxYAMLDepth)
	}
	*nodes++
	if *nodes > maxYAMLNodes {
		return fmt.Errorf("patch: node count exceeds %d", maxYAMLNodes)
	}
	if node.Anchor != "" || node.Kind == yaml.AliasNode || node.Alias != nil {
		return fmt.Errorf("patch at %s: anchors and aliases are not allowed", displayYAMLPath(path))
	}
	if strings.HasPrefix(node.Tag, "!kalip/") {
		switch node.Tag {
		case deleteDirective:
			if node.Kind != yaml.ScalarNode || node.Value != "" {
				return fmt.Errorf("patch at %s: %s takes no value", displayYAMLPath(path), deleteDirective)
			}
			return nil
		case appendArrayDirective, mergePositionalArrayDirective, overwriteArrayDirective:
			if node.Kind != yaml.SequenceNode {
				return fmt.Errorf("patch at %s: %s is valid only on an array", displayYAMLPath(path), node.Tag)
			}
		case overwriteMapDirective:
			if node.Kind != yaml.MappingNode {
				return fmt.Errorf("patch at %s: %s is valid only on a mapping", displayYAMLPath(path), node.Tag)
			}
		default:
			return fmt.Errorf("patch at %s: %s is not allowed in a patch", displayYAMLPath(path), node.Tag)
		}
	} else {
		switch node.Kind {
		case yaml.MappingNode:
			if node.ShortTag() != "!!map" {
				return fmt.Errorf("patch at %s: custom mapping tags are not allowed", displayYAMLPath(path))
			}
		case yaml.SequenceNode:
			if node.ShortTag() != "!!seq" {
				return fmt.Errorf("patch at %s: custom array tags are not allowed", displayYAMLPath(path))
			}
		case yaml.ScalarNode:
			if _, err := PatchScalarJSON(node); err != nil {
				return fmt.Errorf("patch at %s: %w", displayYAMLPath(path), err)
			}
		default:
			return fmt.Errorf("patch at %s: unsupported node", displayYAMLPath(path))
		}
	}
	switch node.Kind {
	case yaml.MappingNode:
		seen := map[string]bool{}
		for index := 0; index < len(node.Content); index += 2 {
			key, value := node.Content[index], node.Content[index+1]
			if key.Kind != yaml.ScalarNode || key.ShortTag() != "!!str" {
				return fmt.Errorf("patch at %s: mapping keys must be strings (merge keys are not allowed)", displayYAMLPath(path))
			}
			if seen[key.Value] {
				return fmt.Errorf("patch at %s: duplicate mapping key", displayYAMLPath(path))
			}
			seen[key.Value] = true
			if err := validatePatchNode(value, depth+1, appendYAMLPath(path, key.Value), nodes); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		for index, child := range node.Content {
			if child.Tag == deleteDirective {
				return fmt.Errorf("patch at %s: %s is valid only as a mapping value", displayYAMLPath(path), deleteDirective)
			}
			if err := validatePatchNode(child, depth+1, appendYAMLPath(path, strconv.Itoa(index)), nodes); err != nil {
				return err
			}
		}
	}
	return nil
}

// maxExactJSONInteger is the largest integer SOPS stores without rounding: it
// encrypts numbers through float64.
var maxExactJSONInteger = big.NewInt(1 << 53)

// PatchScalarJSON returns the canonical JSON encoding of a JSON-compatible
// YAML scalar: string, integer within +/-2^53, finite float, bool, or null.
func PatchScalarJSON(node *yaml.Node) (string, error) {
	switch node.ShortTag() {
	case "!!str":
		var value string
		if err := node.Decode(&value); err != nil {
			return "", errors.New("invalid string")
		}
		return strconv.Quote(value), nil
	case "!!bool":
		var value bool
		if err := node.Decode(&value); err != nil {
			return "", errors.New("invalid boolean")
		}
		return strconv.FormatBool(value), nil
	case "!!null":
		return "null", nil
	case "!!int":
		value, ok := parseYAMLInt(node.Value)
		if !ok {
			return "", errors.New("invalid integer")
		}
		if new(big.Int).Abs(value).Cmp(maxExactJSONInteger) > 0 {
			return "", errors.New("integer exceeds +/-2^53, which SOPS cannot store exactly; quote it as a string")
		}
		return value.String(), nil
	case "!!float":
		var value float64
		if err := node.Decode(&value); err != nil {
			return "", errors.New("invalid number")
		}
		if math.IsNaN(value) || math.IsInf(value, 0) {
			return "", errors.New("NaN and infinity are not JSON numbers")
		}
		return strconv.FormatFloat(value, 'g', -1, 64), nil
	default:
		return "", errors.New("scalar is not JSON-compatible (timestamps, binary, and custom tags are not allowed; quote the value as a string)")
	}
}

func parseYAMLInt(text string) (*big.Int, bool) {
	clean := strings.ReplaceAll(text, "_", "")
	sign := ""
	if strings.HasPrefix(clean, "-") || strings.HasPrefix(clean, "+") {
		sign, clean = clean[:1], clean[1:]
	}
	base := 10
	switch {
	case strings.HasPrefix(clean, "0x"):
		base, clean = 16, clean[2:]
	case strings.HasPrefix(clean, "0o"):
		base, clean = 8, clean[2:]
	case strings.HasPrefix(clean, "0b"):
		base, clean = 2, clean[2:]
	}
	value, ok := new(big.Int).SetString(clean, base)
	if !ok {
		return nil, false
	}
	if sign == "-" {
		value.Neg(value)
	}
	return value, true
}

// ApplyPatch merges patch over a copy of base, a decrypted SOPS document, in
// patch mode and returns the merged mapping with directives removed. base is
// not modified.
func ApplyPatch(base, patch *yaml.Node) (*yaml.Node, error) {
	if base == nil {
		return nil, errors.New("the decrypted document root must be a mapping")
	}
	return ApplyPatchInPlace(deepCopyYAMLNode(base), patch)
}

// ApplyPatchInPlace is ApplyPatch merging into base itself. Nodes of base the
// patch does not touch keep their identity in the result; every value the
// patch supplies is a fresh node, so callers can tell the two apart.
func ApplyPatchInPlace(base, patch *yaml.Node) (*yaml.Node, error) {
	if base == nil || base.Kind != yaml.MappingNode {
		return nil, errors.New("the decrypted document root must be a mapping")
	}
	if patch == nil || patch.Kind != yaml.MappingNode {
		return nil, errors.New("the patch root must be a mapping")
	}
	merged, err := mergeYAMLNodes(base, patch, "", map[*yaml.Node]bool{}, mergeOptions{patch: true})
	if err != nil {
		return nil, err
	}
	stripKalipDirectives(merged, map[*yaml.Node]struct{}{})
	return merged, nil
}
