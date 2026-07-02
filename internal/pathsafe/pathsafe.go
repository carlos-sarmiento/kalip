// Package pathsafe provides the lexical path-containment check shared by the
// renderer, vault, and HTTP server. It replaces the byte-prefix matching that
// was previously duplicated in each package with a filepath.Rel-based check
// that is immune to sibling-prefix confusion (e.g. /repo vs /repo-evil).
package pathsafe

import (
	"path/filepath"
	"strings"
)

// Within reports whether candidate is root itself or lexically contained
// inside root.
//
// Contract:
//   - Both arguments are cleaned with filepath.Clean before comparison, so
//     trailing separators and redundant elements are ignored.
//   - The check is purely lexical: no symlink resolution or filesystem access
//     is performed. Callers must resolve symlinks (filepath.EvalSymlinks)
//     before calling if they need physical containment.
//   - Both paths should be absolute, or both relative to the same base.
//     Mixing an absolute path with a relative one always returns false
//     (filepath.Rel cannot relate them).
func Within(root, candidate string) bool {
	root = filepath.Clean(root)
	candidate = filepath.Clean(candidate)
	if candidate == root {
		return true
	}
	rel, err := filepath.Rel(root, candidate)
	if err != nil {
		return false
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	return true
}
