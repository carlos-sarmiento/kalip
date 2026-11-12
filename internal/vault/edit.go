package vault

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"

	"gopkg.in/yaml.v3"
)

// Editor changes individual values of an existing SOPS document in place
// with "sops set" and "sops unset". SOPS re-encrypts only the touched values
// and the MAC, so every untouched ciphertext stays byte-identical. Like the
// loader, it never puts secret values on a command line (values go through
// stdin) and never surfaces SOPS output in errors.
type Editor struct {
	loader SOPSLoader
}

// NewEditor returns an editor that runs the sops binary found on PATH and,
// when the loader carries one, injects its age identity.
func NewEditor(loader SOPSLoader) Editor {
	return Editor{loader: loader}
}

// Decrypt decrypts the SOPS document at path into a typed YAML node tree.
// The tree is secret-bearing.
func (e Editor) Decrypt(ctx context.Context, path string) (*yaml.Node, error) {
	if e.loader.sopsErr != nil {
		return nil, fmt.Errorf("locate sops binary: %w", e.loader.sopsErr)
	}
	output, err := e.loader.decrypt(ctx, path)
	if err != nil {
		return nil, err
	}
	document, err := decodeSecretOverlayJSON(output)
	if err != nil {
		return nil, errors.New("parse decrypted SOPS JSON: invalid JSON data (details withheld)")
	}
	return document.Content[0], nil
}

// Set runs "sops set --value-stdin -- path index" with the JSON value on
// stdin.
func (e Editor) Set(ctx context.Context, path, index, jsonValue string) error {
	return e.run(ctx, "set", strings.NewReader(jsonValue), "set", "--value-stdin", "--", path, index)
}

// Unset runs "sops unset -- path index".
func (e Editor) Unset(ctx context.Context, path, index string) error {
	return e.run(ctx, "unset", nil, "unset", "--", path, index)
}

func (e Editor) run(ctx context.Context, action string, stdin io.Reader, args ...string) error {
	if e.loader.sopsErr != nil {
		return fmt.Errorf("locate sops binary: %w", e.loader.sopsErr)
	}
	cmd := exec.CommandContext(ctx, e.loader.sopsPath, args...)
	if e.loader.hasAgeKey {
		cmd.Env = environmentWithAgeKey(e.loader.ageKey)
	}
	if stdin == nil {
		stdin = bytes.NewReader(nil)
	}
	cmd.Stdin = stdin
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	cmd.WaitDelay = sopsWaitDelay
	if err := cmd.Run(); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("sops %s: %w", action, ctxErr)
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return fmt.Errorf("sops %s exited with status %d (output withheld)", action, exitErr.ExitCode())
		}
		return fmt.Errorf("sops %s: %w", action, err)
	}
	return nil
}
