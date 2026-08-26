package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/carlos-sarmiento/kalip/internal/localrender"
	"github.com/carlos-sarmiento/kalip/internal/pathsafe"
)

const maxSOPSAgeKeyBytes int64 = 1 << 20

func runRenderCommand(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("kalip render", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() {
		_, _ = fmt.Fprintln(stderr, "Usage: kalip render [options] <path-in-repo>")
		_, _ = fmt.Fprintln(stderr)
		_, _ = fmt.Fprintln(stderr, "Render a JSON, Jsonnet, or YAML file directly from a local repository checkout.")
		_, _ = fmt.Fprintln(stderr)
		_, _ = fmt.Fprintln(stderr, "Options:")
		flags.PrintDefaults()
	}

	repoRoot := flags.String("repo-root", ".", "local repository root")
	sopsAgeKeyFile := flags.String("sops-age-key-file", "", "age identity file inside the repo; use - to read from stdin")
	timeout := flags.Duration("timeout", 30*time.Second, "render timeout")

	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 1 {
		flags.Usage()
		return errors.New("exactly one path-in-repo argument is required")
	}
	if *timeout <= 0 {
		return errors.New("timeout must be greater than zero")
	}

	ageKey := ""
	ageKeyPath := ""
	if *sopsAgeKeyFile != "" {
		var err error
		ageKey, ageKeyPath, err = readSOPSAgeKey(*repoRoot, *sopsAgeKeyFile, stdin)
		if err != nil {
			return err
		}
	}

	renderCtx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	resp, err := localrender.Render(renderCtx, localrender.Options{
		RepoRoot:            *repoRoot,
		RelPath:             flags.Arg(0),
		SOPSAgeKey:          ageKey,
		ExcludedImportPaths: []string{ageKeyPath},
	})
	if err != nil {
		return err
	}
	if _, err := stdout.Write(resp.Body); err != nil {
		return fmt.Errorf("write rendered output: %w", err)
	}
	return nil
}

func readSOPSAgeKey(repoRoot, source string, stdin io.Reader) (string, string, error) {
	var reader io.Reader
	resolvedPath := ""
	if source == "-" {
		reader = stdin
	} else {
		path, err := resolveRepoContainedFile(repoRoot, source)
		if err != nil {
			return "", "", fmt.Errorf("resolve SOPS age key file: %w", err)
		}
		file, err := os.Open(path)
		if err != nil {
			return "", "", fmt.Errorf("open SOPS age key file: %w", err)
		}
		defer file.Close()
		reader = file
		resolvedPath = path
	}

	body, err := io.ReadAll(io.LimitReader(reader, maxSOPSAgeKeyBytes+1))
	if err != nil {
		return "", "", fmt.Errorf("read SOPS age key: %w", err)
	}
	if int64(len(body)) > maxSOPSAgeKeyBytes {
		return "", "", fmt.Errorf("SOPS age key exceeds %d-byte limit", maxSOPSAgeKeyBytes)
	}
	if strings.IndexByte(string(body), 0) >= 0 {
		return "", "", errors.New("SOPS age key contains a NUL byte")
	}
	ageKey := strings.TrimSpace(string(body))
	if ageKey == "" {
		return "", "", errors.New("SOPS age key is empty")
	}
	return ageKey, resolvedPath, nil
}

func resolveRepoContainedFile(repoRoot, relPath string) (string, error) {
	if filepath.IsAbs(relPath) {
		return "", errors.New("path must be relative to the repo root")
	}
	root, err := filepath.Abs(repoRoot)
	if err != nil {
		return "", fmt.Errorf("resolve repo root: %w", err)
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return "", fmt.Errorf("resolve repo root symlinks: %w", err)
	}
	candidate, err := filepath.Abs(filepath.Join(root, filepath.FromSlash(relPath)))
	if err != nil {
		return "", fmt.Errorf("resolve path: %w", err)
	}
	if !pathsafe.Within(root, candidate) {
		return "", errors.New("path escapes repo root")
	}
	candidate, err = filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", fmt.Errorf("resolve path symlinks: %w", err)
	}
	if !pathsafe.Within(root, candidate) {
		return "", errors.New("path escapes repo root")
	}
	info, err := os.Stat(candidate)
	if err != nil {
		return "", fmt.Errorf("inspect path: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("path is not a regular file")
	}
	return candidate, nil
}
