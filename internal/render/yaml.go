package render

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/carlos-sarmiento/kalip/internal/pathsafe"
	"gopkg.in/yaml.v3"
)

const (
	includeDirective              = "!kalip/include"
	appendArrayDirective          = "!kalip/append-array"
	mergePositionalArrayDirective = "!kalip/merge-positional-array"
	overwriteArrayDirective       = "!kalip/overwrite-array"
	overwriteMapDirective         = "!kalip/overwrite-map"
	deleteDirective               = "!kalip/delete"
)

// mergeOptions selects the merge mode. The zero value is render mode: public
// include merging and secret overlays, where an array collision takes its
// policy from the inherited (base) array. Patch mode merges an agent patch
// over a decrypted SOPS document; that base is plain JSON data and cannot
// carry directives, so the patch array selects the policy instead.
type mergeOptions struct {
	patch bool
}

// YAML limits are variables so focused tests can lower them. Production code
// treats them as constants. Input and output limits align with the existing
// JSON and Jsonnet renderers; traversal depth aligns with Jsonnet's stack cap.
var (
	maxYAMLInputBytes  int64 = 4 << 20
	maxYAMLOutputBytes int64 = 16 << 20
	maxYAMLNodes             = 100_000
	maxYAMLDepth             = 500
)

type YAMLRenderer struct{}

func NewYAMLRenderer() YAMLRenderer {
	return YAMLRenderer{}
}

func (YAMLRenderer) Name() string {
	return "yaml"
}

func (YAMLRenderer) Matches(relPath string) bool {
	ext := filepath.Ext(relPath)
	return strings.EqualFold(ext, ".yaml") || strings.EqualFold(ext, ".yml")
}

func (YAMLRenderer) Extensions() []string {
	return []string{".yaml", ".yml"}
}

func (YAMLRenderer) NeedsVault() bool {
	return false
}

func (YAMLRenderer) Render(ctx context.Context, req Request) (Response, error) {
	if err := ctx.Err(); err != nil {
		return Response{}, err
	}
	if req.AbsPath == "" {
		return Response{}, errors.New("render yaml: AbsPath is required (RelPath is untrusted; resolve and validate before calling Render)")
	}
	if req.SecretOverlays == nil {
		return Response{}, errors.New("render yaml: secret overlay loader is required")
	}

	document, err := readYAMLDocument(req.AbsPath)
	if err != nil {
		return Response{}, err
	}
	if err := expandYAMLIncludes(ctx, document, req.AbsPath, req.RepoRoot, map[string]bool{}); err != nil {
		return Response{}, err
	}
	publicRoot := document.Content[0]
	aliasProtected, err := validatePublicYAML(publicRoot)
	if err != nil {
		return Response{}, err
	}

	overlayDocument, _, err := req.SecretOverlays.LoadSecretOverlay(ctx, req.AbsPath)
	if err != nil {
		return Response{}, err
	}
	if overlayDocument != nil {
		overlayRoot, err := validateSecretOverlayYAML(overlayDocument)
		if err != nil {
			return Response{}, err
		}
		merged, err := mergeYAMLNodes(publicRoot, overlayRoot, "", aliasProtected, mergeOptions{})
		if err != nil {
			return Response{}, err
		}
		document.Content[0] = merged
	}

	stripKalipDirectives(document.Content[0], map[*yaml.Node]struct{}{})
	if err := applyYAMLSubstitutions(document.Content[0]); err != nil {
		return Response{}, err
	}
	if err := ctx.Err(); err != nil {
		return Response{}, err
	}
	body, err := encodeYAMLDocument(document)
	if err != nil {
		return Response{}, err
	}
	return Response{Body: body, ContentType: "application/yaml; charset=utf-8"}, nil
}

func readYAMLDocument(path string) (*yaml.Node, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read yaml file: %w", err)
	}
	defer file.Close()

	body, err := io.ReadAll(io.LimitReader(file, maxYAMLInputBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read yaml file: %w", err)
	}
	if int64(len(body)) > maxYAMLInputBytes {
		return nil, fmt.Errorf("read yaml file: file exceeds maximum size of %d bytes", maxYAMLInputBytes)
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return nil, errors.New("read yaml file: file is empty")
	}

	decoder := yaml.NewDecoder(bytes.NewReader(body))
	var document yaml.Node
	if err := decoder.Decode(&document); err != nil {
		return nil, fmt.Errorf("parse yaml file: %w", err)
	}
	if document.Kind != yaml.DocumentNode || len(document.Content) != 1 || document.Content[0] == nil {
		return nil, errors.New("parse yaml file: expected exactly one non-empty document")
	}
	if root := document.Content[0]; root.Kind == yaml.ScalarNode && root.ShortTag() == "!!null" && root.Value == "" {
		return nil, errors.New("parse yaml file: expected exactly one non-empty document")
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err != nil {
			return nil, fmt.Errorf("parse yaml file: %w", err)
		}
		return nil, errors.New("parse yaml file: multiple YAML documents are not supported")
	}
	return &document, nil
}

func expandYAMLIncludes(ctx context.Context, document *yaml.Node, sourcePath, repoRoot string, stack map[string]bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if document.Kind != yaml.DocumentNode || len(document.Content) != 1 || document.Content[0] == nil {
		return errors.New("yaml include: included file must contain exactly one non-empty document")
	}

	realSource, err := filepath.EvalSymlinks(sourcePath)
	if err != nil {
		return fmt.Errorf("yaml include: resolve source path: %w", err)
	}
	if stack[realSource] {
		return fmt.Errorf("yaml include cycle involving %s", realSource)
	}
	stack[realSource] = true
	defer delete(stack, realSource)

	return expandYAMLIncludesInNode(ctx, document.Content[0], realSource, repoRoot, stack, "")
}

func expandYAMLIncludesInNode(ctx context.Context, node *yaml.Node, sourcePath, repoRoot string, stack map[string]bool, path string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if node == nil {
		return fmt.Errorf("yaml include at %s: nil node", displayYAMLPath(path))
	}

	if node.Tag == includeDirective {
		return fmt.Errorf("yaml include at %s: %s is valid only as a YAML merge value", displayYAMLPath(path), includeDirective)
	}

	if node.Kind == yaml.MappingNode {
		includeIndex := -1
		for index := 0; index < len(node.Content); index += 2 {
			key := node.Content[index]
			value := node.Content[index+1]
			if key.Value != "<<" || value.Tag != includeDirective {
				continue
			}
			if includeIndex >= 0 {
				return fmt.Errorf("yaml include at %s: only one %s merge is allowed per mapping", displayYAMLPath(path), includeDirective)
			}
			includeIndex = index
		}

		if includeIndex >= 0 {
			includeNode := node.Content[includeIndex+1]
			if includeNode.Kind != yaml.ScalarNode || includeNode.ShortTag() != includeDirective || strings.TrimSpace(includeNode.Value) == "" {
				return fmt.Errorf("yaml include at %s: %s requires a non-empty scalar path", displayYAMLPath(path), includeDirective)
			}
			includePath, err := resolveYAMLInclude(repoRoot, sourcePath, includeNode.Value)
			if err != nil {
				return fmt.Errorf("yaml include at %s: %w", displayYAMLPath(path), err)
			}
			includedDocument, err := readYAMLDocument(includePath)
			if err != nil {
				return fmt.Errorf("yaml include %s: %w", includePath, err)
			}
			if err := expandYAMLIncludes(ctx, includedDocument, includePath, repoRoot, stack); err != nil {
				return err
			}
			includedRoot := includedDocument.Content[0]
			if includedRoot.Kind != yaml.MappingNode {
				return fmt.Errorf("yaml include at %s: included document root must be a mapping", displayYAMLPath(path))
			}

			node.Content = append(node.Content[:includeIndex], node.Content[includeIndex+2:]...)
			aliasProtected, err := validatePublicYAML(includedRoot)
			if err != nil {
				return fmt.Errorf("yaml include %s: %w", includePath, err)
			}
			merged, err := mergeYAMLNodes(includedRoot, node, path, aliasProtected, mergeOptions{})
			if err != nil {
				return fmt.Errorf("yaml include %s: %w", includePath, err)
			}
			*node = *merged
		}
	}

	switch node.Kind {
	case yaml.MappingNode:
		for index := 0; index < len(node.Content); index += 2 {
			key := node.Content[index]
			if err := expandYAMLIncludesInNode(ctx, node.Content[index+1], sourcePath, repoRoot, stack, appendYAMLPath(path, key.Value)); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		for index, child := range node.Content {
			if err := expandYAMLIncludesInNode(ctx, child, sourcePath, repoRoot, stack, appendYAMLPath(path, fmt.Sprintf("%d", index))); err != nil {
				return err
			}
		}
	}
	return nil
}

func resolveYAMLInclude(repoRoot, sourcePath, includePath string) (string, error) {
	if repoRoot == "" {
		return "", errors.New("RepoRoot is required")
	}
	if filepath.IsAbs(includePath) {
		return "", errors.New("include path must be relative")
	}
	root, err := filepath.Abs(repoRoot)
	if err != nil {
		return "", fmt.Errorf("resolve repo root: %w", err)
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return "", fmt.Errorf("resolve repo root symlinks: %w", err)
	}
	candidate, err := filepath.Abs(filepath.Join(filepath.Dir(sourcePath), filepath.FromSlash(includePath)))
	if err != nil {
		return "", fmt.Errorf("resolve include path: %w", err)
	}
	if !pathsafe.Within(root, candidate) {
		return "", errors.New("include path escapes repo root")
	}
	candidate, err = filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", fmt.Errorf("resolve include path symlinks: %w", err)
	}
	if !pathsafe.Within(root, candidate) {
		return "", errors.New("include path escapes repo root")
	}
	ext := filepath.Ext(candidate)
	if !strings.EqualFold(ext, ".yaml") && !strings.EqualFold(ext, ".yml") {
		return "", errors.New("included file must use a .yaml or .yml extension")
	}
	info, err := os.Stat(candidate)
	if err != nil {
		return "", fmt.Errorf("inspect include path: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("include path is not a regular file")
	}
	return candidate, nil
}

func validatePublicYAML(root *yaml.Node) (map[*yaml.Node]bool, error) {
	state := yamlValidationState{public: true}
	if err := state.walk(root, 0, ""); err != nil {
		return nil, err
	}
	if err := validateYAMLAliasGraph(root); err != nil {
		return nil, err
	}
	return aliasProtectedNodes(root), nil
}

func validateSecretOverlayYAML(document *yaml.Node) (*yaml.Node, error) {
	if document.Kind != yaml.DocumentNode || len(document.Content) != 1 || document.Content[0] == nil {
		return nil, errors.New("secret overlay must contain exactly one non-empty JSON document")
	}
	state := yamlValidationState{overlay: true}
	if err := state.walk(document.Content[0], 0, ""); err != nil {
		return nil, err
	}
	return document.Content[0], nil
}

type yamlValidationState struct {
	nodes   int
	public  bool
	overlay bool
	stack   map[*yaml.Node]bool
}

func (s *yamlValidationState) walk(node *yaml.Node, depth int, path string) error {
	if node == nil {
		return fmt.Errorf("yaml validation at %s: nil node", displayYAMLPath(path))
	}
	if depth > maxYAMLDepth {
		return fmt.Errorf("yaml validation at %s: nesting depth exceeds %d", displayYAMLPath(path), maxYAMLDepth)
	}
	s.nodes++
	if s.nodes > maxYAMLNodes {
		return fmt.Errorf("yaml validation: node count exceeds %d", maxYAMLNodes)
	}
	if s.stack == nil {
		s.stack = map[*yaml.Node]bool{}
	}
	if s.stack[node] {
		return fmt.Errorf("yaml validation at %s: cyclic node graph", displayYAMLPath(path))
	}
	s.stack[node] = true
	defer delete(s.stack, node)

	if s.public {
		if err := validateKalipDirective(node, path); err != nil {
			return err
		}
	}
	if s.overlay {
		if node.Anchor != "" || node.Kind == yaml.AliasNode || node.Alias != nil {
			return fmt.Errorf("secret overlay at %s: aliases and anchors are not allowed", displayYAMLPath(path))
		}
		if err := validateOverlayNodeTag(node, path); err != nil {
			return err
		}
	}

	switch node.Kind {
	case yaml.MappingNode:
		if len(node.Content)%2 != 0 {
			return fmt.Errorf("yaml validation at %s: malformed mapping node", displayYAMLPath(path))
		}
		seen := map[string]struct{}{}
		for index := 0; index < len(node.Content); index += 2 {
			key := node.Content[index]
			value := node.Content[index+1]
			if s.overlay && (key.Kind != yaml.ScalarNode || key.ShortTag() != "!!str") {
				return fmt.Errorf("secret overlay at %s: mapping keys must be strings", displayYAMLPath(path))
			}
			identity := yamlMappingKeyIdentity(key)
			if _, duplicate := seen[identity]; duplicate {
				return fmt.Errorf("yaml validation at %s: duplicate mapping key", displayYAMLPath(path))
			}
			seen[identity] = struct{}{}
			keyPath := appendYAMLPath(path, key.Value)
			if err := s.walk(key, depth+1, keyPath); err != nil {
				return err
			}
			if err := s.walk(value, depth+1, keyPath); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		for index, child := range node.Content {
			if err := s.walk(child, depth+1, appendYAMLPath(path, fmt.Sprintf("%d", index))); err != nil {
				return err
			}
		}
	case yaml.ScalarNode:
		if len(node.Content) != 0 {
			return fmt.Errorf("yaml validation at %s: malformed scalar node", displayYAMLPath(path))
		}
	case yaml.AliasNode:
		if !s.public {
			return fmt.Errorf("secret overlay at %s: aliases are not allowed", displayYAMLPath(path))
		}
		if node.Alias == nil {
			return fmt.Errorf("yaml validation at %s: alias has no target", displayYAMLPath(path))
		}
	default:
		return fmt.Errorf("yaml validation at %s: unsupported node kind %d", displayYAMLPath(path), node.Kind)
	}
	return nil
}

func validateKalipDirective(node *yaml.Node, path string) error {
	if !strings.HasPrefix(node.Tag, "!kalip/") {
		return nil
	}
	switch node.Tag {
	case includeDirective:
		return fmt.Errorf("yaml directive at %s: %s must be resolved as a YAML merge value", displayYAMLPath(path), node.Tag)
	case overwriteMapDirective:
		if node.Kind != yaml.MappingNode {
			return fmt.Errorf("yaml directive at %s: %s is valid only on a mapping", displayYAMLPath(path), node.Tag)
		}
		return nil
	case appendArrayDirective, mergePositionalArrayDirective, overwriteArrayDirective:
		if node.Kind != yaml.SequenceNode {
			return fmt.Errorf("yaml directive at %s: %s is valid only on an array", displayYAMLPath(path), node.Tag)
		}
		return nil
	case deleteDirective:
		// Merging consumes every delete that matched a key, so one that is
		// still present had nothing to delete.
		return fmt.Errorf("yaml directive at %s: %s is valid only as a mapping value merged over an existing key", displayYAMLPath(path), node.Tag)
	default:
		return fmt.Errorf("yaml directive at %s: unknown directive %s", displayYAMLPath(path), node.Tag)
	}
}

func validateOverlayNodeTag(node *yaml.Node, path string) error {
	if strings.HasPrefix(node.Tag, "!kalip/") {
		return fmt.Errorf("secret overlay at %s: Kalip directives are not allowed", displayYAMLPath(path))
	}
	switch node.Kind {
	case yaml.MappingNode:
		if node.ShortTag() != "!!map" {
			return fmt.Errorf("secret overlay at %s: custom mapping tags are not allowed", displayYAMLPath(path))
		}
	case yaml.SequenceNode:
		if node.ShortTag() != "!!seq" {
			return fmt.Errorf("secret overlay at %s: custom array tags are not allowed", displayYAMLPath(path))
		}
	case yaml.ScalarNode:
		switch node.ShortTag() {
		case "!!str", "!!int", "!!float", "!!bool", "!!null":
		default:
			return fmt.Errorf("secret overlay at %s: scalar is not JSON-compatible", displayYAMLPath(path))
		}
	}
	return nil
}

func validateYAMLAliasGraph(root *yaml.Node) error {
	colors := map[*yaml.Node]uint8{}
	var visit func(*yaml.Node, int) error
	visit = func(node *yaml.Node, depth int) error {
		if node == nil {
			return errors.New("yaml validation: alias has no target")
		}
		if depth > maxYAMLDepth {
			return fmt.Errorf("yaml validation: alias traversal depth exceeds %d", maxYAMLDepth)
		}
		switch colors[node] {
		case 1:
			return errors.New("yaml validation: alias cycle is not supported")
		case 2:
			return nil
		}
		colors[node] = 1
		for _, child := range node.Content {
			if err := visit(child, depth+1); err != nil {
				return err
			}
		}
		if node.Kind == yaml.AliasNode {
			if err := visit(node.Alias, depth+1); err != nil {
				return err
			}
		}
		colors[node] = 2
		return nil
	}
	return visit(root, 0)
}

func aliasProtectedNodes(root *yaml.Node) map[*yaml.Node]bool {
	protected := map[*yaml.Node]bool{}
	var mark func(*yaml.Node)
	mark = func(node *yaml.Node) {
		if node == nil || protected[node] {
			return
		}
		protected[node] = true
		for _, child := range node.Content {
			mark(child)
		}
		if node.Kind == yaml.AliasNode {
			mark(node.Alias)
		}
	}
	var find func(*yaml.Node)
	seen := map[*yaml.Node]bool{}
	find = func(node *yaml.Node) {
		if node == nil || seen[node] {
			return
		}
		seen[node] = true
		if node.Kind == yaml.AliasNode {
			protected[node] = true
			mark(node.Alias)
		}
		for _, child := range node.Content {
			find(child)
		}
	}
	find(root)
	return protected
}

func mergeYAMLNodes(base, overlay *yaml.Node, path string, aliasProtected map[*yaml.Node]bool, options mergeOptions) (*yaml.Node, error) {
	if base.Tag == deleteDirective {
		return nil, fmt.Errorf("yaml merge at %s: %s found no key to delete", displayYAMLPath(path), deleteDirective)
	}
	if base.Kind == yaml.AliasNode || aliasProtected[base] {
		return nil, fmt.Errorf("yaml merge at %s: cannot merge at or beneath an aliased node", displayYAMLPath(path))
	}
	baseKind := yamlStructuralKind(base)
	overlayKind := yamlStructuralKind(overlay)
	if baseKind != overlayKind {
		return nil, fmt.Errorf("yaml merge at %s: structural type mismatch (public %s, overlay %s)", displayYAMLPath(path), baseKind, overlayKind)
	}
	if overlay.Tag == overwriteMapDirective {
		if containsYAMLTag(overlay, deleteDirective) {
			return nil, fmt.Errorf("yaml merge at %s: %s is not allowed inside %s", displayYAMLPath(path), deleteDirective, overwriteMapDirective)
		}
		replacement := deepCopyYAMLNode(overlay)
		preserveYAMLComments(replacement, base)
		return replacement, nil
	}

	switch base.Kind {
	case yaml.MappingNode:
		for index := 0; index < len(overlay.Content); index += 2 {
			overlayKey := overlay.Content[index]
			overlayValue := overlay.Content[index+1]
			childPath := appendYAMLPath(path, overlayKey.Value)
			baseValueIndex := findYAMLMappingValue(base, overlayKey.Value)
			if overlayValue.Tag == deleteDirective {
				if overlayValue.Kind != yaml.ScalarNode || overlayValue.Value != "" {
					return nil, fmt.Errorf("yaml merge at %s: %s takes no value", displayYAMLPath(childPath), deleteDirective)
				}
				if baseValueIndex < 0 {
					return nil, fmt.Errorf("yaml merge at %s: %s found no key to delete", displayYAMLPath(childPath), deleteDirective)
				}
				baseValue := base.Content[baseValueIndex]
				if baseValue.Kind == yaml.AliasNode || aliasProtected[baseValue] || yamlSubtreeHasAnchor(baseValue) {
					return nil, fmt.Errorf("yaml merge at %s: cannot delete an aliased or anchored node", displayYAMLPath(childPath))
				}
				base.Content = append(base.Content[:baseValueIndex-1], base.Content[baseValueIndex+1:]...)
				continue
			}
			if baseValueIndex < 0 {
				if containsYAMLTag(overlayValue, deleteDirective) {
					return nil, fmt.Errorf("yaml merge at %s: %s found no key to delete", displayYAMLPath(childPath), deleteDirective)
				}
				base.Content = append(base.Content, deepCopyYAMLNode(overlayKey), deepCopyYAMLNode(overlayValue))
				continue
			}
			merged, err := mergeYAMLNodes(base.Content[baseValueIndex], overlayValue, childPath, aliasProtected, options)
			if err != nil {
				return nil, err
			}
			base.Content[baseValueIndex] = merged
		}
		return base, nil
	case yaml.SequenceNode:
		policy := base.Tag
		if options.patch {
			// A decrypted SOPS base is plain data; only the patch can choose.
			policy = overlay.Tag
		}
		if containsYAMLTag(overlay, deleteDirective) {
			return nil, fmt.Errorf("yaml merge at %s: %s is valid only as a mapping value", displayYAMLPath(path), deleteDirective)
		}
		switch policy {
		case appendArrayDirective:
			// Inherited elements come first, then the overriding elements, in
			// order and with duplicates kept (Jsonnet `a + b`). The merged array
			// keeps the directive, so a further include level or the secret
			// overlay appends again.
			for _, child := range overlay.Content {
				base.Content = append(base.Content, deepCopyYAMLNode(child))
			}
			return base, nil
		case mergePositionalArrayDirective:
			if len(base.Content) != len(overlay.Content) {
				return nil, fmt.Errorf("yaml merge at %s: positional arrays have different lengths (public %d, overlay %d)", displayYAMLPath(path), len(base.Content), len(overlay.Content))
			}
			for index := range base.Content {
				merged, err := mergeYAMLNodes(base.Content[index], overlay.Content[index], appendYAMLPath(path, fmt.Sprintf("%d", index)), aliasProtected, options)
				if err != nil {
					return nil, err
				}
				base.Content[index] = merged
			}
			return base, nil
		case overwriteArrayDirective:
			if yamlSubtreeContainsAlias(base, map[*yaml.Node]bool{}) {
				return nil, fmt.Errorf("yaml merge at %s: cannot overwrite an array containing aliases", displayYAMLPath(path))
			}
			replacement := deepCopyYAMLNode(overlay)
			preserveYAMLComments(replacement, base)
			return replacement, nil
		default:
			side := "inherited"
			if options.patch {
				side = "patch"
			}
			return nil, fmt.Errorf("yaml merge at %s: array collision requires %s, %s, or %s on the %s array", displayYAMLPath(path), appendArrayDirective, mergePositionalArrayDirective, overwriteArrayDirective, side)
		}
	case yaml.ScalarNode:
		replacement := deepCopyYAMLNode(overlay)
		preserveYAMLComments(replacement, base)
		return replacement, nil
	default:
		return nil, fmt.Errorf("yaml merge at %s: unsupported public node kind", displayYAMLPath(path))
	}
}

func yamlStructuralKind(node *yaml.Node) string {
	switch node.Kind {
	case yaml.MappingNode:
		return "mapping"
	case yaml.SequenceNode:
		return "array"
	case yaml.ScalarNode:
		return "scalar"
	case yaml.AliasNode:
		return "alias"
	default:
		return "unsupported"
	}
}

func findYAMLMappingValue(mapping *yaml.Node, key string) int {
	for index := 0; index < len(mapping.Content); index += 2 {
		candidate := mapping.Content[index]
		if candidate.Kind == yaml.ScalarNode && candidate.ShortTag() == "!!str" && candidate.Value == key {
			return index + 1
		}
	}
	return -1
}

func deepCopyYAMLNode(node *yaml.Node) *yaml.Node {
	if node == nil {
		return nil
	}
	copyNode := *node
	copyNode.Content = make([]*yaml.Node, len(node.Content))
	for index, child := range node.Content {
		copyNode.Content[index] = deepCopyYAMLNode(child)
	}
	if node.Alias != nil {
		copyNode.Alias = deepCopyYAMLNode(node.Alias)
	}
	return &copyNode
}

func preserveYAMLComments(destination, source *yaml.Node) {
	destination.HeadComment = source.HeadComment
	destination.LineComment = source.LineComment
	destination.FootComment = source.FootComment
}

func yamlSubtreeContainsAlias(node *yaml.Node, seen map[*yaml.Node]bool) bool {
	if node == nil || seen[node] {
		return false
	}
	seen[node] = true
	if node.Kind == yaml.AliasNode || node.Alias != nil {
		return true
	}
	for _, child := range node.Content {
		if yamlSubtreeContainsAlias(child, seen) {
			return true
		}
	}
	return false
}

// yamlSubtreeHasAnchor reports whether node or a descendant defines an
// anchor that an alias elsewhere could still reference.
func yamlSubtreeHasAnchor(node *yaml.Node) bool {
	if node == nil {
		return false
	}
	if node.Anchor != "" {
		return true
	}
	for _, child := range node.Content {
		if yamlSubtreeHasAnchor(child) {
			return true
		}
	}
	return false
}

// containsYAMLTag reports whether node or a descendant carries tag. Aliases
// are not followed: delete markers are never valid behind an alias.
func containsYAMLTag(node *yaml.Node, tag string) bool {
	if node == nil {
		return false
	}
	if node.Tag == tag {
		return true
	}
	for _, child := range node.Content {
		if containsYAMLTag(child, tag) {
			return true
		}
	}
	return false
}

func stripKalipDirectives(node *yaml.Node, seen map[*yaml.Node]struct{}) {
	if node == nil {
		return
	}
	if _, ok := seen[node]; ok {
		return
	}
	seen[node] = struct{}{}
	// Clearing TaggedStyle lets the encoder treat the default tag as implicit
	// instead of printing an explicit !!seq or !!map.
	if node.Tag == appendArrayDirective || node.Tag == mergePositionalArrayDirective || node.Tag == overwriteArrayDirective {
		node.Tag = "!!seq"
		node.Style &^= yaml.TaggedStyle
	} else if node.Tag == overwriteMapDirective {
		node.Tag = "!!map"
		node.Style &^= yaml.TaggedStyle
	}
	for _, child := range node.Content {
		stripKalipDirectives(child, seen)
	}
	if node.Kind == yaml.AliasNode {
		stripKalipDirectives(node.Alias, seen)
	}
}

func applyYAMLSubstitutions(root *yaml.Node) error {
	if root == nil || root.Kind != yaml.MappingNode {
		return nil
	}
	substitutionsIndex := findYAMLMappingValue(root, "__substitutions")
	if substitutionsIndex < 0 {
		return nil
	}

	substitutionsNode := root.Content[substitutionsIndex]
	if substitutionsNode.Kind != yaml.MappingNode {
		return errors.New("yaml substitutions: __substitutions must be a mapping")
	}
	substitutions := make(map[string]string, len(substitutionsNode.Content)/2)
	for index := 0; index < len(substitutionsNode.Content); index += 2 {
		key := substitutionsNode.Content[index]
		value := substitutionsNode.Content[index+1]
		if key.Kind != yaml.ScalarNode || key.ShortTag() != "!!str" || key.Value == "" || strings.ContainsAny(key.Value, "{}") {
			return errors.New("yaml substitutions: keys must be non-empty strings without braces")
		}
		if value.Kind != yaml.ScalarNode || value.ShortTag() != "!!str" {
			return errors.New("yaml substitutions: values must be strings")
		}
		substitutions[key.Value] = value.Value
	}

	root.Content = append(root.Content[:substitutionsIndex-1], root.Content[substitutionsIndex+1:]...)
	applyYAMLSubstitutionsToNode(root, substitutions, map[*yaml.Node]struct{}{})
	return nil
}

func applyYAMLSubstitutionsToNode(node *yaml.Node, substitutions map[string]string, seen map[*yaml.Node]struct{}) {
	if node == nil {
		return
	}
	if _, ok := seen[node]; ok {
		return
	}
	seen[node] = struct{}{}

	switch node.Kind {
	case yaml.MappingNode:
		for index := 1; index < len(node.Content); index += 2 {
			applyYAMLSubstitutionsToNode(node.Content[index], substitutions, seen)
		}
	case yaml.SequenceNode:
		for _, child := range node.Content {
			applyYAMLSubstitutionsToNode(child, substitutions, seen)
		}
	case yaml.ScalarNode:
		if node.ShortTag() == "!!str" {
			node.Value = substituteYAMLString(node.Value, substitutions)
		}
	case yaml.AliasNode:
		applyYAMLSubstitutionsToNode(node.Alias, substitutions, seen)
	}
}

func substituteYAMLString(value string, substitutions map[string]string) string {
	var output strings.Builder
	remaining := value
	for {
		start := strings.Index(remaining, "${")
		if start < 0 {
			output.WriteString(remaining)
			return output.String()
		}
		output.WriteString(remaining[:start])
		end := strings.IndexByte(remaining[start+2:], '}')
		if end < 0 {
			output.WriteString(remaining[start:])
			return output.String()
		}
		end += start + 2
		key := remaining[start+2 : end]
		if replacement, ok := substitutions[key]; ok {
			output.WriteString(replacement)
		} else {
			output.WriteString(remaining[start : end+1])
		}
		remaining = remaining[end+1:]
	}
}

func yamlMappingKeyIdentity(node *yaml.Node) string {
	if node.Kind == yaml.ScalarNode {
		var decoded any
		if err := node.Decode(&decoded); err == nil {
			return fmt.Sprintf("scalar:%s:%T:%v", node.ShortTag(), decoded, decoded)
		}
		return fmt.Sprintf("scalar:%s:%s", node.ShortTag(), node.Value)
	}
	var builder strings.Builder
	var appendNode func(*yaml.Node)
	appendNode = func(current *yaml.Node) {
		if current == nil {
			builder.WriteString("nil;")
			return
		}
		fmt.Fprintf(&builder, "%d:%s:%d:%s[", current.Kind, current.ShortTag(), len(current.Value), current.Value)
		for _, child := range current.Content {
			appendNode(child)
		}
		builder.WriteString("]")
		if current.Kind == yaml.AliasNode {
			builder.WriteString("alias:")
			builder.WriteString(current.Value)
		}
	}
	appendNode(node)
	return builder.String()
}

func appendYAMLPath(path, token string) string {
	token = strings.ReplaceAll(token, "~", "~0")
	token = strings.ReplaceAll(token, "/", "~1")
	return path + "/" + token
}

func displayYAMLPath(path string) string {
	if path == "" {
		return "/"
	}
	return path
}

var errYAMLOutputLimit = errors.New("yaml output limit exceeded")

type yamlOutputBuffer struct {
	buffer   bytes.Buffer
	max      int64
	exceeded bool
}

func (b *yamlOutputBuffer) Write(data []byte) (int, error) {
	if int64(b.buffer.Len())+int64(len(data)) > b.max {
		b.exceeded = true
		return 0, errYAMLOutputLimit
	}
	return b.buffer.Write(data)
}

func encodeYAMLDocument(document *yaml.Node) ([]byte, error) {
	output := &yamlOutputBuffer{max: maxYAMLOutputBytes}
	encoder := yaml.NewEncoder(output)
	encoder.SetIndent(2)
	err := encoder.Encode(document)
	closeErr := encoder.Close()
	if output.exceeded {
		return nil, fmt.Errorf("yaml output exceeds maximum size of %d bytes", maxYAMLOutputBytes)
	}
	if err != nil || closeErr != nil {
		// Encoder errors may quote values. Once an overlay has been merged the
		// tree is secret-bearing, so keep the diagnostic deliberately generic.
		return nil, errors.New("encode rendered yaml failed (details withheld)")
	}
	return output.buffer.Bytes(), nil
}
