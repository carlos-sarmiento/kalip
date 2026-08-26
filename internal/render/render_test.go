package render

import (
	"context"
	"strings"
	"testing"
)

// --- helpers ---

// fakeRenderer is a test double that matches by a fixed extension.
type fakeRenderer struct {
	name      string
	ext       string // lower-case, with dot, e.g. ".foo"
	needVault bool
}

func (f fakeRenderer) Name() string     { return f.name }
func (f fakeRenderer) NeedsVault() bool { return f.needVault }
func (f fakeRenderer) Matches(relPath string) bool {
	return strings.HasSuffix(strings.ToLower(relPath), f.ext)
}
func (f fakeRenderer) Render(_ context.Context, _ Request) (Response, error) {
	return Response{Body: []byte(f.name), ContentType: "text/plain"}, nil
}

// fakeRendererWithExtensions is a fakeRenderer that also implements
// RendererExtensions so Register can detect overlaps.
type fakeRendererWithExtensions struct {
	fakeRenderer
	exts []string
}

func (f fakeRendererWithExtensions) Extensions() []string { return f.exts }

// --- Registry.Match tests ---

func TestRegistryMatchReturnsFirstMatchingRenderer(t *testing.T) {
	reg := NewRegistry()
	a := fakeRenderer{name: "a", ext: ".foo"}
	b := fakeRenderer{name: "b", ext: ".bar"}
	reg.Register(a)
	reg.Register(b)

	got, err := reg.Match("thing.bar")
	if err != nil {
		t.Fatalf("Match: unexpected error: %v", err)
	}
	if got.Name() != "b" {
		t.Errorf("Match returned renderer %q, want %q", got.Name(), "b")
	}
}

func TestRegistryMatchPrecedenceFirstWins(t *testing.T) {
	// Two renderers both match ".any"; the first registered must win.
	reg := NewRegistry()
	first := fakeRenderer{name: "first", ext: ".any"}
	second := fakeRenderer{name: "second", ext: ".any"}
	reg.Register(first)
	reg.Register(second) // no RendererExtensions → no overlap check

	got, err := reg.Match("file.any")
	if err != nil {
		t.Fatalf("Match: unexpected error: %v", err)
	}
	if got.Name() != "first" {
		t.Errorf("Match returned %q, want %q (first registered must win)", got.Name(), "first")
	}
}

func TestRegistryMatchNoRendererReturnsError(t *testing.T) {
	reg := NewRegistry()
	_, err := reg.Match("file.unknown")
	if err == nil {
		t.Fatal("expected error for unregistered extension, got nil")
	}
	if !strings.Contains(err.Error(), "no renderer registered") {
		t.Errorf("error message %q should contain 'no renderer registered'", err)
	}
}

func TestRegistryMatchEmptyRegistryReturnsError(t *testing.T) {
	reg := NewRegistry()
	_, err := reg.Match("config.json")
	if err == nil {
		t.Fatal("expected error from empty registry, got nil")
	}
}

// --- Registry.Register duplicate/overlap tests ---

func TestRegistryRegisterRejectsDuplicateExtension(t *testing.T) {
	reg := NewRegistry()
	r1 := fakeRendererWithExtensions{fakeRenderer: fakeRenderer{name: "r1", ext: ".dup"}, exts: []string{".dup"}}
	r2 := fakeRendererWithExtensions{fakeRenderer: fakeRenderer{name: "r2", ext: ".dup"}, exts: []string{".dup"}}

	reg.Register(r1)
	// Second registration for the same extension must panic.
	defer func() {
		if r := recover(); r == nil {
			t.Error("Register should have panicked on duplicate extension, but did not")
		}
	}()
	reg.Register(r2)
}

func TestRegistryRegisterRejectsDuplicateExtensionCaseInsensitive(t *testing.T) {
	// Extensions are normalized to lower-case; ".JSON" and ".json" are the
	// same extension.
	reg := NewRegistry()
	r1 := fakeRendererWithExtensions{fakeRenderer: fakeRenderer{name: "r1", ext: ".json"}, exts: []string{".json"}}
	r2 := fakeRendererWithExtensions{fakeRenderer: fakeRenderer{name: "r2", ext: ".JSON"}, exts: []string{".JSON"}}

	reg.Register(r1)
	defer func() {
		if r := recover(); r == nil {
			t.Error("Register should have panicked on case-insensitive duplicate, but did not")
		}
	}()
	reg.Register(r2)
}

func TestRegistryRegisterAcceptsDisjointExtensions(t *testing.T) {
	reg := NewRegistry()
	r1 := fakeRendererWithExtensions{fakeRenderer: fakeRenderer{name: "r1", ext: ".foo"}, exts: []string{".foo"}}
	r2 := fakeRendererWithExtensions{fakeRenderer: fakeRenderer{name: "r2", ext: ".bar"}, exts: []string{".bar"}}

	// Must not panic.
	reg.Register(r1)
	reg.Register(r2)

	if _, err := reg.Match("file.foo"); err != nil {
		t.Errorf("Match .foo: %v", err)
	}
	if _, err := reg.Match("file.bar"); err != nil {
		t.Errorf("Match .bar: %v", err)
	}
}

func TestRegistryRegisterWithoutExtensionsInterfaceSkipsOverlapCheck(t *testing.T) {
	// Renderers that do not implement RendererExtensions are accepted even when
	// they would overlap, because there is no declared extension to check.
	// Callers are responsible for registration order in this case.
	reg := NewRegistry()
	r1 := fakeRenderer{name: "r1", ext: ".any"}
	r2 := fakeRenderer{name: "r2", ext: ".any"}

	// Neither panics.
	reg.Register(r1)
	reg.Register(r2)
}

// --- Extension case-folding in Match ---

func TestRegistryMatchCaseFoldingForJSONRenderer(t *testing.T) {
	reg := NewRegistry()
	reg.Register(NewJSONRenderer())

	for _, relPath := range []string{"config.json", "config.JSON", "config.Json"} {
		got, err := reg.Match(relPath)
		if err != nil {
			t.Errorf("Match(%q): unexpected error: %v", relPath, err)
			continue
		}
		if got.Name() != "json" {
			t.Errorf("Match(%q) = %q, want %q", relPath, got.Name(), "json")
		}
	}
}

// --- Real renderer integration (JSONRenderer + JsonnetRenderer) ---

func TestRegistryRealRenderersNoOverlap(t *testing.T) {
	// Registering all real renderers must not panic because their extensions
	// are disjoint.
	reg := NewRegistry()
	reg.Register(NewJSONRenderer())
	reg.Register(NewJsonnetRenderer()) // does not implement RendererExtensions; accepted
	reg.Register(NewYAMLRenderer())
}

func TestRegistryRealRenderersMatchRouting(t *testing.T) {
	reg := NewRegistry()
	reg.Register(NewJSONRenderer())
	reg.Register(NewJsonnetRenderer())
	reg.Register(NewYAMLRenderer())

	json, err := reg.Match("config.json")
	if err != nil || json.Name() != "json" {
		t.Errorf("Match(config.json): got (%v, %v), want json renderer", json, err)
	}

	jn, err := reg.Match("config.jsonnet")
	if err != nil || jn.Name() != "jsonnet" {
		t.Errorf("Match(config.jsonnet): got (%v, %v), want jsonnet renderer", jn, err)
	}

	yamlRenderer, err := reg.Match("config.yaml")
	if err != nil || yamlRenderer.Name() != "yaml" {
		t.Errorf("Match(config.yaml): got (%v, %v), want yaml renderer", yamlRenderer, err)
	}

	ymlRenderer, err := reg.Match("config.YML")
	if err != nil || ymlRenderer.Name() != "yaml" {
		t.Errorf("Match(config.YML): got (%v, %v), want yaml renderer", ymlRenderer, err)
	}
}
