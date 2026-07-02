package render

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// maxJSONFileSize is the upper bound on the size of a JSON file that the
// renderer will read. Files larger than this are rejected with an error rather
// than loaded into memory, capping memory use to a predictable ceiling for a
// config-rendering service.
const maxJSONFileSize = 4 * 1024 * 1024 // 4 MiB

type JSONRenderer struct{}

func NewJSONRenderer() JSONRenderer {
	return JSONRenderer{}
}

func (JSONRenderer) Name() string {
	return "json"
}

func (JSONRenderer) Matches(relPath string) bool {
	return strings.EqualFold(filepath.Ext(relPath), ".json")
}

func (JSONRenderer) NeedsVault() bool {
	return false
}

// Extensions implements RendererExtensions so the Registry can detect
// duplicate registrations for ".json" at startup.
func (JSONRenderer) Extensions() []string {
	return []string{".json"}
}

// Render reads the file identified by req.AbsPath, enforces a size limit, and
// validates that the content is well-formed JSON before returning it.
//
// req.AbsPath is required. The RelPath/RepoRoot fallback join is intentionally
// absent: req.AbsPath must be populated by the caller (the server already does
// this via resolveRepoPath) because RelPath is untrusted user input and joining
// it without containment/symlink checks would allow path traversal.
func (JSONRenderer) Render(_ context.Context, req Request) (Response, error) {
	if req.AbsPath == "" {
		return Response{}, errors.New("render json: AbsPath is required (RelPath is untrusted; resolve and validate before calling Render)")
	}

	f, err := os.Open(req.AbsPath)
	if err != nil {
		return Response{}, fmt.Errorf("read json file: %w", err)
	}
	defer f.Close()

	// Limit the read to maxJSONFileSize+1 so we can distinguish "exactly at
	// the limit" from "over the limit" without a separate Stat call.
	limited := io.LimitReader(f, maxJSONFileSize+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		return Response{}, fmt.Errorf("read json file: %w", err)
	}
	if int64(len(body)) > maxJSONFileSize {
		return Response{}, fmt.Errorf("read json file: file exceeds maximum size of %d bytes", maxJSONFileSize)
	}

	if len(body) == 0 {
		return Response{}, fmt.Errorf("read json file: file is empty")
	}
	if !json.Valid(body) {
		return Response{}, fmt.Errorf("read json file: content is not valid JSON")
	}

	return Response{Body: body, ContentType: "application/json"}, nil
}
