package render

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	jsonnet "github.com/google/go-jsonnet"
)

type JsonnetRenderer struct{}

func NewJsonnetRenderer() JsonnetRenderer {
	return JsonnetRenderer{}
}

func (JsonnetRenderer) Name() string {
	return "jsonnet"
}

func (JsonnetRenderer) Matches(relPath string) bool {
	return strings.EqualFold(filepath.Ext(relPath), ".jsonnet")
}

func (JsonnetRenderer) NeedsVault() bool {
	return true
}

func (JsonnetRenderer) Render(ctx context.Context, req Request) (Response, error) {
	select {
	case <-ctx.Done():
		return Response{}, ctx.Err()
	default:
	}

	vaultJSON, err := json.Marshal(req.Vault)
	if err != nil {
		return Response{}, fmt.Errorf("marshal vault for jsonnet: %w", err)
	}

	absPath := filepath.Join(req.RepoRoot, filepath.FromSlash(req.RelPath))
	vm := jsonnet.MakeVM()
	vm.Importer(&jsonnet.FileImporter{
		JPaths: []string{filepath.Dir(absPath), req.RepoRoot},
	})
	vm.ExtCode("vault", string(vaultJSON))

	output, err := vm.EvaluateFile(absPath)
	if err != nil {
		return Response{}, fmt.Errorf("evaluate jsonnet: %w", err)
	}

	return Response{Body: []byte(output), ContentType: "application/json"}, nil
}
