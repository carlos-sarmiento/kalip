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

	"gopkg.in/yaml.v3"
)

const (
	mergePositionalArrayDirective = "!kalip/merge-positional-array"
	overwriteArrayDirective       = "!kalip/overwrite-array"
)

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
		merged, err := mergeYAMLNodes(publicRoot, overlayRoot, "", aliasProtected)
		if err != nil {
			return Response{}, err
		}
		document.Content[0] = merged
	}

	stripKalipDirectives(document.Content[0], map[*yaml.Node]struct{}{})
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
	case mergePositionalArrayDirective, overwriteArrayDirective:
		if node.Kind != yaml.SequenceNode {
			return fmt.Errorf("yaml directive at %s: %s is valid only on an array", displayYAMLPath(path), node.Tag)
		}
		return nil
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

func mergeYAMLNodes(base, overlay *yaml.Node, path string, aliasProtected map[*yaml.Node]bool) (*yaml.Node, error) {
	if base.Kind == yaml.AliasNode || aliasProtected[base] {
		return nil, fmt.Errorf("yaml merge at %s: cannot merge at or beneath an aliased node", displayYAMLPath(path))
	}
	baseKind := yamlStructuralKind(base)
	overlayKind := yamlStructuralKind(overlay)
	if baseKind != overlayKind {
		return nil, fmt.Errorf("yaml merge at %s: structural type mismatch (public %s, overlay %s)", displayYAMLPath(path), baseKind, overlayKind)
	}

	switch base.Kind {
	case yaml.MappingNode:
		for index := 0; index < len(overlay.Content); index += 2 {
			overlayKey := overlay.Content[index]
			overlayValue := overlay.Content[index+1]
			childPath := appendYAMLPath(path, overlayKey.Value)
			baseValueIndex := findYAMLMappingValue(base, overlayKey.Value)
			if baseValueIndex < 0 {
				base.Content = append(base.Content, deepCopyYAMLNode(overlayKey), deepCopyYAMLNode(overlayValue))
				continue
			}
			merged, err := mergeYAMLNodes(base.Content[baseValueIndex], overlayValue, childPath, aliasProtected)
			if err != nil {
				return nil, err
			}
			base.Content[baseValueIndex] = merged
		}
		return base, nil
	case yaml.SequenceNode:
		switch base.Tag {
		case mergePositionalArrayDirective:
			if len(base.Content) != len(overlay.Content) {
				return nil, fmt.Errorf("yaml merge at %s: positional arrays have different lengths (public %d, overlay %d)", displayYAMLPath(path), len(base.Content), len(overlay.Content))
			}
			for index := range base.Content {
				merged, err := mergeYAMLNodes(base.Content[index], overlay.Content[index], appendYAMLPath(path, fmt.Sprintf("%d", index)), aliasProtected)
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
			return nil, fmt.Errorf("yaml merge at %s: array collision requires %s or %s", displayYAMLPath(path), mergePositionalArrayDirective, overwriteArrayDirective)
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

func stripKalipDirectives(node *yaml.Node, seen map[*yaml.Node]struct{}) {
	if node == nil {
		return
	}
	if _, ok := seen[node]; ok {
		return
	}
	seen[node] = struct{}{}
	if node.Tag == mergePositionalArrayDirective || node.Tag == overwriteArrayDirective {
		node.Tag = "!!seq"
	}
	for _, child := range node.Content {
		stripKalipDirectives(child, seen)
	}
	if node.Kind == yaml.AliasNode {
		stripKalipDirectives(node.Alias, seen)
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
