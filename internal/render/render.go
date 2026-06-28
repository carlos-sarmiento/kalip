package render

import (
	"context"
	"fmt"
)

type Request struct {
	RepoRoot      string
	RelPath       string
	AbsPath       string
	Vault         any
	ModuleSecrets ModuleSecretsLoader
}

type ModuleSecretsLoader interface {
	LoadModuleSecrets(context.Context, string) (any, string, error)
}

type Response struct {
	Body        []byte
	ContentType string
}

type Renderer interface {
	Name() string
	Matches(relPath string) bool
	NeedsVault() bool
	Render(ctx context.Context, req Request) (Response, error)
}

type Registry struct {
	renderers []Renderer
}

func NewRegistry() *Registry {
	return &Registry{}
}

func (r *Registry) Register(renderer Renderer) {
	r.renderers = append(r.renderers, renderer)
}

func (r *Registry) Match(relPath string) (Renderer, error) {
	for _, renderer := range r.renderers {
		if renderer.Matches(relPath) {
			return renderer, nil
		}
	}
	return nil, fmt.Errorf("no renderer registered for %q", relPath)
}
