package render

import (
	"context"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

type Request struct {
	RepoRoot            string
	RelPath             string
	AbsPath             string
	Vault               any
	ModuleSecrets       ModuleSecretsLoader
	SecretOverlays      SecretOverlayLoader
	ExcludedImportPaths []string
}

type ModuleSecretsLoader interface {
	LoadModuleSecrets(context.Context, string) (any, string, error)
}

// SecretOverlayLoader loads an optional file-specific sibling secret overlay.
// The returned node is parsed from SOPS JSON output and therefore contains
// plain JSON-compatible data rather than renderer directives.
type SecretOverlayLoader interface {
	LoadSecretOverlay(context.Context, string) (*yaml.Node, string, error)
}

type Response struct {
	Body        []byte
	ContentType string
}

// Renderer is the interface that all file renderers must implement.
//
// Match precedence: renderers are matched in registration order. The first
// renderer whose Matches method returns true for a given relPath is used. To
// make precedence explicit and avoid ambiguity, Register rejects a new
// renderer if any extension it declares (via the optional RendererExtensions
// interface) is already claimed by a previously registered renderer. Renderers
// that do not implement RendererExtensions are accepted without overlap
// checking; callers should ensure a consistent registration order for such
// renderers.
type Renderer interface {
	Name() string
	Matches(relPath string) bool
	NeedsVault() bool
	Render(ctx context.Context, req Request) (Response, error)
}

// RendererExtensions is an optional interface that a Renderer may implement to
// declare the set of file extensions it handles (lower-case, with leading dot,
// e.g. ".json"). Registry.Register uses these declarations to detect and reject
// duplicate or overlapping renderer registrations at startup rather than at
// request time, making routing conflicts a hard error rather than a silent
// precedence surprise.
type RendererExtensions interface {
	Extensions() []string
}

// Registry maps file extensions to renderers. Renderers are matched in
// registration order; use Register's overlap detection (via RendererExtensions)
// to keep routing unambiguous.
type Registry struct {
	renderers  []Renderer
	extensions map[string]string // normalized ext → renderer name, for overlap detection
}

func NewRegistry() *Registry {
	return &Registry{
		extensions: make(map[string]string),
	}
}

// Register adds renderer to the registry. If renderer implements
// RendererExtensions, Register checks each declared extension against all
// previously registered renderers and panics if any overlap is found. Panicking
// on a registration conflict is intentional: renderer setup happens at program
// startup and a conflicting registration is always a programming error, not a
// runtime condition. This mirrors the behaviour of standard-library packages
// (e.g. net/http.ServeMux in Go 1.22+ for conflicting pattern registrations)
// and ensures the mis-configuration is caught deterministically rather than
// silently routing files to the wrong renderer.
func (r *Registry) Register(renderer Renderer) {
	if lister, ok := renderer.(RendererExtensions); ok {
		for _, ext := range lister.Extensions() {
			norm := strings.ToLower(ext)
			if existing, conflict := r.extensions[norm]; conflict {
				panic(fmt.Sprintf(
					"render: renderer %q claims extension %q which is already registered by renderer %q",
					renderer.Name(), ext, existing,
				))
			}
			r.extensions[norm] = renderer.Name()
		}
	}
	r.renderers = append(r.renderers, renderer)
}

// Match returns the first registered renderer whose Matches method returns true
// for relPath, or an error if none match.
func (r *Registry) Match(relPath string) (Renderer, error) {
	for _, renderer := range r.renderers {
		if renderer.Matches(relPath) {
			return renderer, nil
		}
	}
	return nil, fmt.Errorf("no renderer registered for %q", relPath)
}
