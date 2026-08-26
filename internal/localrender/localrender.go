// Package localrender renders files directly from a local repository checkout
// while using the same registry, SOPS loader, and renderers as the HTTP
// service.
package localrender

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/carlos-sarmiento/kalip/internal/config"
	"github.com/carlos-sarmiento/kalip/internal/pathsafe"
	"github.com/carlos-sarmiento/kalip/internal/render"
	"github.com/carlos-sarmiento/kalip/internal/vault"
)

type Options struct {
	RepoRoot            string
	RelPath             string
	VaultNames          []string
	SOPSAgeKey          string
	ExcludedImportPaths []string
}

// Render evaluates one file from an existing local checkout. It performs no
// Git operations and writes no plaintext secret files.
func Render(ctx context.Context, opts Options) (render.Response, error) {
	repoRoot, absPath, relPath, err := resolveRepoFile(opts.RepoRoot, opts.RelPath)
	if err != nil {
		return render.Response{}, err
	}

	registry := render.NewRegistry()
	registry.Register(render.NewJSONRenderer())
	registry.Register(render.NewJsonnetRenderer())
	registry.Register(render.NewYAMLRenderer())

	renderer, err := registry.Match(relPath)
	if err != nil {
		return render.Response{}, err
	}

	vaultNames := opts.VaultNames
	if len(vaultNames) == 0 {
		vaultNames = config.DefaultVaultNames()
	}
	loader := vault.NewSOPSLoader(vaultNames)
	if opts.SOPSAgeKey != "" {
		loader = loader.WithAgeKey(opts.SOPSAgeKey)
	}

	vaultValue := any(map[string]any{})
	if renderer.NeedsVault() {
		vaultValue, _, err = loader.Load(ctx, absPath)
		if err != nil {
			return render.Response{}, fmt.Errorf("load vault: %w", err)
		}
	}

	resp, err := renderer.Render(ctx, render.Request{
		RepoRoot:            repoRoot,
		RelPath:             relPath,
		AbsPath:             absPath,
		Vault:               vaultValue,
		ModuleSecrets:       loader,
		SecretOverlays:      loader,
		ExcludedImportPaths: opts.ExcludedImportPaths,
	})
	if err != nil {
		return render.Response{}, fmt.Errorf("render %s: %w", relPath, err)
	}
	return resp, nil
}

func resolveRepoFile(repoRoot, relPath string) (string, string, string, error) {
	if repoRoot == "" {
		repoRoot = "."
	}
	root, err := filepath.Abs(repoRoot)
	if err != nil {
		return "", "", "", fmt.Errorf("resolve repo root: %w", err)
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return "", "", "", fmt.Errorf("resolve repo root symlinks: %w", err)
	}
	rootInfo, err := os.Stat(root)
	if err != nil {
		return "", "", "", fmt.Errorf("inspect repo root: %w", err)
	}
	if !rootInfo.IsDir() {
		return "", "", "", fmt.Errorf("repo root is not a directory: %s", root)
	}

	if relPath == "" {
		return "", "", "", errors.New("template path is required")
	}
	if filepath.IsAbs(relPath) {
		return "", "", "", errors.New("template path must be relative to the repo root")
	}
	candidate, err := filepath.Abs(filepath.Join(root, filepath.FromSlash(relPath)))
	if err != nil {
		return "", "", "", fmt.Errorf("resolve template path: %w", err)
	}
	if !pathsafe.Within(root, candidate) {
		return "", "", "", errors.New("template path escapes repo root")
	}
	candidate, err = filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", "", "", fmt.Errorf("resolve template path symlinks: %w", err)
	}
	if !pathsafe.Within(root, candidate) {
		return "", "", "", errors.New("template path escapes repo root")
	}
	info, err := os.Stat(candidate)
	if err != nil {
		return "", "", "", fmt.Errorf("inspect template path: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", "", "", fmt.Errorf("template path is not a regular file: %s", relPath)
	}

	normalizedRelPath, err := filepath.Rel(root, candidate)
	if err != nil {
		return "", "", "", fmt.Errorf("make template path relative to repo root: %w", err)
	}
	return root, candidate, filepath.ToSlash(normalizedRelPath), nil
}
