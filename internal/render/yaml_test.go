package render

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type staticSecretOverlayLoader struct {
	node  *yaml.Node
	err   error
	calls int
}

func (l *staticSecretOverlayLoader) LoadSecretOverlay(context.Context, string) (*yaml.Node, string, error) {
	l.calls++
	return l.node, "fixture.secrets.sops.yaml", l.err
}

func TestYAMLRendererMetadataAndMatching(t *testing.T) {
	renderer := NewYAMLRenderer()
	if renderer.Name() != "yaml" {
		t.Fatalf("Name() = %q", renderer.Name())
	}
	if renderer.NeedsVault() {
		t.Fatal("YAML renderer must not use the generic vault")
	}
	for _, path := range []string{"config.yaml", "config.yml", "config.YAML", "config.YmL"} {
		if !renderer.Matches(path) {
			t.Errorf("Matches(%q) = false", path)
		}
	}
	if renderer.Matches("config.json") {
		t.Fatal("YAML renderer matched JSON")
	}
	if got := strings.Join(renderer.Extensions(), ","); got != ".yaml,.yml" {
		t.Fatalf("Extensions() = %q", got)
	}
}

func TestYAMLRenderWithoutOverlayNormalizesAndStripsDirectives(t *testing.T) {
	response, loader, err := renderYAMLFixture(t, `
public: true
untouched: !kalip/merge-positional-array
  - one
custom: !example/value preserved
`, "")
	if err != nil {
		t.Fatal(err)
	}
	if loader.calls != 1 {
		t.Fatalf("overlay loader calls = %d, want 1", loader.calls)
	}
	if response.ContentType != "application/yaml; charset=utf-8" {
		t.Fatalf("ContentType = %q", response.ContentType)
	}
	body := string(response.Body)
	if strings.Contains(body, "!kalip/") {
		t.Fatalf("rendered directives were not stripped:\n%s", body)
	}
	if !strings.Contains(body, "!example/value preserved") {
		t.Fatalf("unrelated custom tag was not preserved:\n%s", body)
	}
}

func TestYAMLMergeMappingsScalarsAndNewArray(t *testing.T) {
	response, _, err := renderYAMLFixture(t, `
server:
  host: public.example
  port: 80
publicOnly: true
`, `{
  "server": {
    "host": "private.example",
    "port": 8443,
    "enabled": false,
    "ratio": 1.5,
    "optional": null
  },
  "newArray": ["one", 2, true]
}`)
	if err != nil {
		t.Fatal(err)
	}

	var got map[string]any
	if err := yaml.Unmarshal(response.Body, &got); err != nil {
		t.Fatal(err)
	}
	server := got["server"].(map[string]any)
	if server["host"] != "private.example" || server["port"] != 8443 || server["enabled"] != false || server["ratio"] != 1.5 || server["optional"] != nil {
		t.Fatalf("merged server = %#v", server)
	}
	if got["publicOnly"] != true {
		t.Fatalf("public-only key lost: %#v", got)
	}
	array := got["newArray"].([]any)
	if array[0] != "one" || array[1] != 2 || array[2] != true {
		t.Fatalf("new array = %#v", array)
	}

	body := string(response.Body)
	if !(strings.Index(body, "publicOnly:") < strings.Index(body, "newArray")) {
		t.Fatalf("overlay-only key was not appended after public keys:\n%s", body)
	}
}

func TestYAMLScalarOverlayTypesReplacePublicTypes(t *testing.T) {
	response, _, err := renderYAMLFixture(t, `
string: old
integer: 1
float: 2.5
boolean: true
nullValue: null
`, `{
  "string": "new",
  "integer": 42,
  "float": 3.25,
  "boolean": false,
  "nullValue": "present"
}`)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := yaml.Unmarshal(response.Body, &got); err != nil {
		t.Fatal(err)
	}
	if got["string"] != "new" || got["integer"] != 42 || got["float"] != 3.25 || got["boolean"] != false || got["nullValue"] != "present" {
		t.Fatalf("typed scalar replacements = %#v", got)
	}
}

func TestYAMLArrayCollisionRequiresDirective(t *testing.T) {
	_, _, err := renderYAMLFixture(t, "items: [public]\n", `{"items":["overlay"]}`)
	assertYAMLErrorContains(t, err, "array collision requires")
	assertYAMLErrorContains(t, err, "/items")
}

func TestYAMLPositionalArrayMergeRecurses(t *testing.T) {
	response, _, err := renderYAMLFixture(t, `
accounts: !kalip/merge-positional-array
  - name: primary
    nested:
      value: public
  - name: secondary
`, `{
  "accounts": [
    {"password":"first", "nested":{"secret":true}},
    {"password":"second"}
  ]
}`)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := yaml.Unmarshal(response.Body, &got); err != nil {
		t.Fatal(err)
	}
	accounts := got["accounts"].([]any)
	first := accounts[0].(map[string]any)
	nested := first["nested"].(map[string]any)
	if first["name"] != "primary" || first["password"] != "first" || nested["value"] != "public" || nested["secret"] != true {
		t.Fatalf("first account = %#v", first)
	}
	if strings.Contains(string(response.Body), "!kalip/") {
		t.Fatalf("directive leaked into output:\n%s", response.Body)
	}
}

func TestYAMLPositionalArrayLengthMismatch(t *testing.T) {
	_, _, err := renderYAMLFixture(t, "items: !kalip/merge-positional-array [one, two]\n", `{"items":["one"]}`)
	assertYAMLErrorContains(t, err, "different lengths (public 2, overlay 1)")
}

func TestYAMLNestedArrayCollisionRequiresNestedDirective(t *testing.T) {
	_, _, err := renderYAMLFixture(t, `
items: !kalip/merge-positional-array
  - nested: [public]
`, `{"items":[{"nested":["overlay"]}]}`)
	assertYAMLErrorContains(t, err, "/items/0/nested")
	assertYAMLErrorContains(t, err, "array collision requires")
}

func TestYAMLOverwriteArrayAllowsDifferentLength(t *testing.T) {
	response, _, err := renderYAMLFixture(t, "items: !kalip/overwrite-array [public]\n", `{"items":["one","two"]}`)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := yaml.Unmarshal(response.Body, &got); err != nil {
		t.Fatal(err)
	}
	items := got["items"].([]any)
	if len(items) != 2 || items[0] != "one" || items[1] != "two" {
		t.Fatalf("items = %#v", items)
	}
}

func TestYAMLStructuralTypeMismatchesFailClosed(t *testing.T) {
	tests := []struct {
		name    string
		public  string
		overlay string
	}{
		{name: "mapping-array", public: "value: {}\n", overlay: `{"value":[]}`},
		{name: "mapping-scalar", public: "value: {}\n", overlay: `{"value":"secret"}`},
		{name: "array-mapping", public: "value: []\n", overlay: `{"value":{}}`},
		{name: "array-scalar", public: "value: []\n", overlay: `{"value":true}`},
		{name: "scalar-mapping", public: "value: public\n", overlay: `{"value":{}}`},
		{name: "scalar-array", public: "value: public\n", overlay: `{"value":[]}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, _, err := renderYAMLFixture(t, test.public, test.overlay)
			assertYAMLErrorContains(t, err, "structural type mismatch")
		})
	}
}

func TestYAMLDirectiveValidation(t *testing.T) {
	for _, test := range []struct {
		name    string
		public  string
		message string
	}{
		{name: "non-array", public: "value: !kalip/overwrite-array public\n", message: "valid only on an array"},
		{name: "unknown", public: "value: !kalip/merge-array [one]\n", message: "unknown directive !kalip/merge-array"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, _, err := renderYAMLFixture(t, test.public, "")
			assertYAMLErrorContains(t, err, test.message)
		})
	}
}

func TestYAMLRejectsDuplicateKeysAndMultipleDocuments(t *testing.T) {
	_, _, err := renderYAMLFixture(t, "value: one\nvalue: two\n", "")
	assertYAMLErrorContains(t, err, "duplicate mapping key")

	_, _, err = renderYAMLFixture(t, "value: one\n---\nvalue: two\n", "")
	assertYAMLErrorContains(t, err, "multiple YAML documents")

	_, _, err = renderYAMLFixture(t, "---\n", "")
	assertYAMLErrorContains(t, err, "non-empty document")
}

func TestYAMLAliasPreservationAndMergeRejection(t *testing.T) {
	response, _, err := renderYAMLFixture(t, `
defaults: &defaults
  host: public
copy: *defaults
other: value
`, "")
	if err != nil {
		t.Fatal(err)
	}
	body := string(response.Body)
	if !strings.Contains(body, "&defaults") || !strings.Contains(body, "*defaults") {
		t.Fatalf("untouched anchor or alias was not preserved:\n%s", body)
	}

	_, _, err = renderYAMLFixture(t, `
defaults: &defaults
  host: public
copy: *defaults
`, `{"copy":{"secret":"hidden"}}`)
	assertYAMLErrorContains(t, err, "aliased node")

	_, _, err = renderYAMLFixture(t, `
defaults: &defaults
  host: public
copy: *defaults
`, `{"defaults":{"secret":"hidden"}}`)
	assertYAMLErrorContains(t, err, "aliased node")

	_, _, err = renderYAMLFixture(t, "loop: &loop [*loop]\n", "")
	assertYAMLErrorContains(t, err, "alias cycle")
}

func TestYAMLRendererLimits(t *testing.T) {
	t.Run("input", func(t *testing.T) {
		old := maxYAMLInputBytes
		maxYAMLInputBytes = 8
		t.Cleanup(func() { maxYAMLInputBytes = old })
		_, _, err := renderYAMLFixture(t, "value: too-large\n", "")
		assertYAMLErrorContains(t, err, "exceeds maximum size of 8 bytes")
	})

	t.Run("output", func(t *testing.T) {
		old := maxYAMLOutputBytes
		maxYAMLOutputBytes = 8
		t.Cleanup(func() { maxYAMLOutputBytes = old })
		_, _, err := renderYAMLFixture(t, "value: public\n", "")
		assertYAMLErrorContains(t, err, "output exceeds maximum size of 8 bytes")
	})

	t.Run("nodes", func(t *testing.T) {
		old := maxYAMLNodes
		maxYAMLNodes = 2
		t.Cleanup(func() { maxYAMLNodes = old })
		_, _, err := renderYAMLFixture(t, "value: public\n", "")
		assertYAMLErrorContains(t, err, "node count exceeds 2")
	})

	t.Run("depth", func(t *testing.T) {
		old := maxYAMLDepth
		maxYAMLDepth = 1
		t.Cleanup(func() { maxYAMLDepth = old })
		_, _, err := renderYAMLFixture(t, "outer:\n  inner: value\n", "")
		assertYAMLErrorContains(t, err, "nesting depth exceeds 1")
	})
}

func TestYAMLMergeErrorsRedactOverlayValues(t *testing.T) {
	const secret = "SUPER_SECRET_OVERLAY_MARKER"
	_, _, err := renderYAMLFixture(t, "database: {}\n", `{"database":"`+secret+`"}`)
	if err == nil {
		t.Fatal("expected merge error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("merge error leaked overlay value: %v", err)
	}
}

func TestYAMLOverlayRejectsDirectivesAndDuplicateKeys(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "config.yaml")
	if err := os.WriteFile(path, []byte("value: public\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name    string
		overlay string
		message string
	}{
		{name: "directive", overlay: "value: !kalip/overwrite-array [secret]\n", message: "Kalip directives are not allowed"},
		{name: "duplicate", overlay: "value: one\nvalue: two\n", message: "duplicate mapping key"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var node yaml.Node
			if err := yaml.Unmarshal([]byte(test.overlay), &node); err != nil {
				t.Fatal(err)
			}
			loader := &staticSecretOverlayLoader{node: &node}
			_, err := NewYAMLRenderer().Render(context.Background(), Request{AbsPath: path, RelPath: "config.yaml", RepoRoot: root, SecretOverlays: loader})
			assertYAMLErrorContains(t, err, test.message)
		})
	}
}

func renderYAMLFixture(t *testing.T, public, overlay string) (Response, *staticSecretOverlayLoader, error) {
	t.Helper()
	root := t.TempDir()
	path := filepath.Join(root, "config.yaml")
	if err := os.WriteFile(path, []byte(public), 0o600); err != nil {
		t.Fatal(err)
	}
	loader := &staticSecretOverlayLoader{}
	if overlay != "" {
		var node yaml.Node
		if err := yaml.Unmarshal([]byte(overlay), &node); err != nil {
			t.Fatalf("parse test overlay: %v", err)
		}
		loader.node = &node
	}
	response, err := NewYAMLRenderer().Render(context.Background(), Request{
		RepoRoot:       root,
		RelPath:        "config.yaml",
		AbsPath:        path,
		SecretOverlays: loader,
	})
	return response, loader, err
}

func assertYAMLErrorContains(t *testing.T, err error, substring string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error containing %q", substring)
	}
	if !strings.Contains(err.Error(), substring) {
		t.Fatalf("error = %q, want substring %q", err, substring)
	}
}

func TestYAMLRendererPropagatesOverlayLoaderError(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "config.yaml")
	if err := os.WriteFile(path, []byte("value: public\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	want := errors.New("overlay unavailable")
	loader := &staticSecretOverlayLoader{err: want}
	_, err := NewYAMLRenderer().Render(context.Background(), Request{AbsPath: path, SecretOverlays: loader})
	if !errors.Is(err, want) {
		t.Fatalf("error = %v, want %v", err, want)
	}
}
