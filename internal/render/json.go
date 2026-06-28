package render

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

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

func (JSONRenderer) Render(_ context.Context, req Request) (Response, error) {
	path := req.AbsPath
	if path == "" {
		path = filepath.Join(req.RepoRoot, filepath.FromSlash(req.RelPath))
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return Response{}, fmt.Errorf("read json file: %w", err)
	}
	return Response{Body: body, ContentType: "application/json"}, nil
}
