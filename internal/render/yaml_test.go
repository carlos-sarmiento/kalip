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
	if strings.Contains(body, "!kalip/") || strings.Contains(body, "!!seq") {
		t.Fatalf("rendered directives were not stripped:\n%s", body)
	}
	if !strings.Contains(body, "!example/value preserved") {
		t.Fatalf("unrelated custom tag was not preserved:\n%s", body)
	}
}

func TestYAMLIncludeUsesOverlayMergeLanguage(t *testing.T) {
	root := t.TempDir()
	basePath := filepath.Join(root, "base.yaml")
	configDir := filepath.Join(root, "agent")
	if err := os.Mkdir(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(basePath, []byte(`
version: 1
nested:
  inherited: true
  overridden: base
items: !kalip/overwrite-array [base]
positional: !kalip/merge-positional-array
  - name: inherited
`), 0o600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(configDir, "config.yaml")
	if err := os.WriteFile(configPath, []byte(`
<<: !kalip/include ../base.yaml
nested:
  overridden: agent
items: [agent, replacement]
positional:
  - unique: true
`), 0o600); err != nil {
		t.Fatal(err)
	}
	loader := &staticSecretOverlayLoader{}
	response, err := NewYAMLRenderer().Render(context.Background(), Request{
		RepoRoot:       root,
		RelPath:        "agent/config.yaml",
		AbsPath:        configPath,
		SecretOverlays: loader,
	})
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := yaml.Unmarshal(response.Body, &got); err != nil {
		t.Fatal(err)
	}
	nested := got["nested"].(map[string]any)
	if nested["inherited"] != true || nested["overridden"] != "agent" {
		t.Fatalf("nested = %#v", nested)
	}
	items := got["items"].([]any)
	if len(items) != 2 || items[0] != "agent" || items[1] != "replacement" {
		t.Fatalf("items = %#v", items)
	}
	positional := got["positional"].([]any)[0].(map[string]any)
	if positional["name"] != "inherited" || positional["unique"] != true {
		t.Fatalf("positional = %#v", positional)
	}
	if strings.Contains(string(response.Body), "!kalip/") {
		t.Fatalf("directive leaked into output:\n%s", response.Body)
	}
}

func TestYAMLIncludeArrayCollisionRequiresDirective(t *testing.T) {
	_, _, err := renderYAMLIncludeFixture(t, "items: [base]\n", "items: [agent]\n")
	assertYAMLErrorContains(t, err, "array collision requires")
}

func TestYAMLIncludeOverwriteMapReplacesInheritedMapping(t *testing.T) {
	response, _, err := renderYAMLIncludeFixture(t, `
servers:
  inherited:
    enabled: true
  replaced:
    value: base
`, `
servers: !kalip/overwrite-map
  narrow:
    enabled: true
`)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := yaml.Unmarshal(response.Body, &got); err != nil {
		t.Fatal(err)
	}
	servers := got["servers"].(map[string]any)
	if len(servers) != 1 || servers["narrow"].(map[string]any)["enabled"] != true {
		t.Fatalf("servers = %#v", servers)
	}
	if strings.Contains(string(response.Body), "!kalip/") {
		t.Fatalf("directive leaked into output:\n%s", response.Body)
	}
}

func TestYAMLIncludeRejectsEscapeCycleAndInvalidPosition(t *testing.T) {
	t.Run("absolute-path", func(t *testing.T) {
		root := t.TempDir()
		outside := filepath.Join(t.TempDir(), "outside.yaml")
		if err := os.WriteFile(outside, []byte("value: outside\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		configPath := filepath.Join(root, "config.yaml")
		body := "<<: !kalip/include " + filepath.ToSlash(outside) + "\n"
		if err := os.WriteFile(configPath, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		loader := &staticSecretOverlayLoader{}
		_, err := NewYAMLRenderer().Render(context.Background(), Request{RepoRoot: root, RelPath: "config.yaml", AbsPath: configPath, SecretOverlays: loader})
		assertYAMLErrorContains(t, err, "include path must be relative")
	})

	t.Run("relative-escape", func(t *testing.T) {
		parent := t.TempDir()
		root := filepath.Join(parent, "repo")
		if err := os.Mkdir(root, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(parent, "outside.yaml"), []byte("value: outside\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		configPath := filepath.Join(root, "config.yaml")
		if err := os.WriteFile(configPath, []byte("<<: !kalip/include ../outside.yaml\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		loader := &staticSecretOverlayLoader{}
		_, err := NewYAMLRenderer().Render(context.Background(), Request{RepoRoot: root, RelPath: "config.yaml", AbsPath: configPath, SecretOverlays: loader})
		assertYAMLErrorContains(t, err, "include path escapes repo root")
	})

	t.Run("symlink-escape", func(t *testing.T) {
		root := t.TempDir()
		outside := filepath.Join(t.TempDir(), "outside.yaml")
		if err := os.WriteFile(outside, []byte("value: outside\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(root, "linked.yaml")); err != nil {
			t.Fatal(err)
		}
		configPath := filepath.Join(root, "config.yaml")
		if err := os.WriteFile(configPath, []byte("<<: !kalip/include linked.yaml\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		loader := &staticSecretOverlayLoader{}
		_, err := NewYAMLRenderer().Render(context.Background(), Request{RepoRoot: root, RelPath: "config.yaml", AbsPath: configPath, SecretOverlays: loader})
		assertYAMLErrorContains(t, err, "include path escapes repo root")
	})

	t.Run("cycle", func(t *testing.T) {
		root := t.TempDir()
		first := filepath.Join(root, "first.yaml")
		second := filepath.Join(root, "second.yaml")
		if err := os.WriteFile(first, []byte("<<: !kalip/include second.yaml\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(second, []byte("<<: !kalip/include first.yaml\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		loader := &staticSecretOverlayLoader{}
		_, err := NewYAMLRenderer().Render(context.Background(), Request{RepoRoot: root, RelPath: "first.yaml", AbsPath: first, SecretOverlays: loader})
		assertYAMLErrorContains(t, err, "include cycle")
	})

	t.Run("invalid-position", func(t *testing.T) {
		_, _, err := renderYAMLFixture(t, "value: !kalip/include base.yaml\n", "")
		assertYAMLErrorContains(t, err, "valid only as a YAML merge value")
	})
}

func TestYAMLSubstitutionsRunLastAndAreRemoved(t *testing.T) {
	response, _, err := renderYAMLFixture(t, `
__substitutions:
  agent: base
  nested: ${agent}
  yaml: "true"
message: Hello ${agent}; ${missing} remains.
singlePass: ${nested}
typed: ${yaml}
mapping:
  ${agent}: keys-are-not-substituted
items: ["${agent}", unchanged]
`, `{"__substitutions":{"agent":"overlay"}}`)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := yaml.Unmarshal(response.Body, &got); err != nil {
		t.Fatal(err)
	}
	if _, exists := got["__substitutions"]; exists {
		t.Fatalf("__substitutions leaked into output:\n%s", response.Body)
	}
	if got["message"] != "Hello overlay; ${missing} remains." {
		t.Fatalf("message = %#v", got["message"])
	}
	if got["singlePass"] != "${agent}" {
		t.Fatalf("singlePass = %#v", got["singlePass"])
	}
	if got["typed"] != "true" {
		t.Fatalf("typed = %#v", got["typed"])
	}
	if _, exists := got["mapping"].(map[string]any)["${agent}"]; !exists {
		t.Fatalf("mapping key was substituted: %#v", got["mapping"])
	}
	if got["items"].([]any)[0] != "overlay" {
		t.Fatalf("items = %#v", got["items"])
	}
}

func TestYAMLSubstitutionValidation(t *testing.T) {
	for _, test := range []struct {
		name    string
		public  string
		message string
	}{
		{name: "not-mapping", public: "__substitutions: value\n", message: "must be a mapping"},
		{name: "empty-key", public: "__substitutions: {'': value}\n", message: "keys must be non-empty strings"},
		{name: "brace-key", public: "__substitutions: {'bad}': value}\n", message: "keys must be non-empty strings"},
		{name: "non-string-value", public: "__substitutions: {key: 42}\n", message: "values must be strings"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, _, err := renderYAMLFixture(t, test.public, "")
			assertYAMLErrorContains(t, err, test.message)
		})
	}
}

func TestYAMLSubstitutionErrorsRedactOverlayKeys(t *testing.T) {
	const secret = "SUPER_SECRET_SUBSTITUTION_MARKER"
	_, _, err := renderYAMLFixture(t, "value: public\n", `{"__substitutions":{"`+secret+`":42}}`)
	if err == nil {
		t.Fatal("expected substitution validation error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("substitution error leaked overlay key: %v", err)
	}
}

func renderYAMLIncludeFixture(t *testing.T, base, override string) (Response, *staticSecretOverlayLoader, error) {
	t.Helper()
	root := t.TempDir()
	basePath := filepath.Join(root, "base.yaml")
	if err := os.WriteFile(basePath, []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(root, "config.yaml")
	if err := os.WriteFile(configPath, []byte("<<: !kalip/include base.yaml\n"+override), 0o600); err != nil {
		t.Fatal(err)
	}
	loader := &staticSecretOverlayLoader{}
	response, err := NewYAMLRenderer().Render(context.Background(), Request{RepoRoot: root, RelPath: "config.yaml", AbsPath: configPath, SecretOverlays: loader})
	return response, loader, err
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
		{name: "append-non-array", public: "value: !kalip/append-array {key: public}\n", message: "valid only on an array"},
		{name: "overwrite-map-on-array", public: "value: !kalip/overwrite-map [one]\n", message: "valid only on a mapping"},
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
		{name: "append-directive", overlay: "value: !kalip/append-array [secret]\n", message: "Kalip directives are not allowed"},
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

func decodeYAMLResponse(t *testing.T, response Response) map[string]any {
	t.Helper()
	if strings.Contains(string(response.Body), "!kalip/") {
		t.Fatalf("directive leaked into output:\n%s", response.Body)
	}
	if strings.Contains(string(response.Body), "!!seq") || strings.Contains(string(response.Body), "!!map") {
		t.Fatalf("stripped directive left an explicit tag:\n%s", response.Body)
	}
	var got map[string]any
	if err := yaml.Unmarshal(response.Body, &got); err != nil {
		t.Fatal(err)
	}
	return got
}

func assertYAMLStrings(t *testing.T, value any, want ...string) {
	t.Helper()
	items, ok := value.([]any)
	if !ok || len(items) != len(want) {
		t.Fatalf("items = %#v, want %q", value, want)
	}
	for index := range want {
		if items[index] != want[index] {
			t.Fatalf("items = %#v, want %q", value, want)
		}
	}
}

func TestYAMLIncludeAppendArrayKeepsInheritedFirstAndDuplicates(t *testing.T) {
	response, _, err := renderYAMLIncludeFixture(t, `
homebrew:
  formulae: !kalip/append-array [git, jq]
  taps: [inherited]
`, `
homebrew:
  formulae: [jq, ripgrep]
kit:
  packages: [agent]
`)
	if err != nil {
		t.Fatal(err)
	}
	got := decodeYAMLResponse(t, response)
	homebrew := got["homebrew"].(map[string]any)
	assertYAMLStrings(t, homebrew["formulae"], "git", "jq", "jq", "ripgrep")
	assertYAMLStrings(t, homebrew["taps"], "inherited")
	assertYAMLStrings(t, got["kit"].(map[string]any)["packages"], "agent")
}

func TestYAMLAppendArrayWithoutCollisionIsUnchanged(t *testing.T) {
	response, _, err := renderYAMLIncludeFixture(t, "items: !kalip/append-array [base]\n", "other: true\n")
	if err != nil {
		t.Fatal(err)
	}
	assertYAMLStrings(t, decodeYAMLResponse(t, response)["items"], "base")

	response, _, err = renderYAMLIncludeFixture(t, "items: !kalip/append-array [base]\n", "items: []\n")
	if err != nil {
		t.Fatal(err)
	}
	assertYAMLStrings(t, decodeYAMLResponse(t, response)["items"], "base")
}

func TestYAMLAppendArrayAcrossNestedIncludesAndSecretOverlay(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"base.yaml":         "items: !kalip/append-array [base, shared]\n",
		"mid/mid.yaml":      "<<: !kalip/include ../base.yaml\nitems: [mid, shared]\n",
		"mid/leaf/app.yaml": "<<: !kalip/include ../mid.yaml\nitems: [leaf]\n",
	}
	for name, body := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var overlay yaml.Node
	if err := yaml.Unmarshal([]byte(`{"items":["secret"]}`), &overlay); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name    string
		overlay *yaml.Node
		want    []string
	}{
		{name: "public", want: []string{"base", "shared", "mid", "shared", "leaf"}},
		{name: "overlay", overlay: &overlay, want: []string{"base", "shared", "mid", "shared", "leaf", "secret"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			response, err := NewYAMLRenderer().Render(context.Background(), Request{
				RepoRoot:       root,
				RelPath:        "mid/leaf/app.yaml",
				AbsPath:        filepath.Join(root, "mid", "leaf", "app.yaml"),
				SecretOverlays: &staticSecretOverlayLoader{node: test.overlay},
			})
			if err != nil {
				t.Fatal(err)
			}
			assertYAMLStrings(t, decodeYAMLResponse(t, response)["items"], test.want...)
		})
	}
}

func TestYAMLAppendArrayWithSecretOverlay(t *testing.T) {
	response, _, err := renderYAMLFixture(t, `
accounts: !kalip/append-array
  - name: public
`, `{"accounts":[{"name":"first","token":"one"},{"name":"second","token":"two"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	accounts := decodeYAMLResponse(t, response)["accounts"].([]any)
	if len(accounts) != 3 {
		t.Fatalf("accounts = %#v", accounts)
	}
	for index, want := range []string{"public", "first", "second"} {
		if accounts[index].(map[string]any)["name"] != want {
			t.Fatalf("accounts = %#v", accounts)
		}
	}
	if accounts[2].(map[string]any)["token"] != "two" {
		t.Fatalf("accounts = %#v", accounts)
	}
}

func TestYAMLAppendArrayPolicyBelongsToInheritedArray(t *testing.T) {
	_, _, err := renderYAMLIncludeFixture(t, "items: [base]\n", "items: !kalip/append-array [agent]\n")
	assertYAMLErrorContains(t, err, "array collision requires !kalip/append-array")

	_, _, err = renderYAMLFixture(t, "items: [public]\n", `{"items":["secret"]}`)
	assertYAMLErrorContains(t, err, "array collision requires !kalip/append-array")
}

func TestYAMLAppendArrayRejectsAliasedArray(t *testing.T) {
	_, _, err := renderYAMLFixture(t, `
shared: &shared !kalip/append-array [public]
copy: *shared
`, `{"shared":["secret"]}`)
	assertYAMLErrorContains(t, err, "aliased node")
}
