package pathsafe

import (
	"path/filepath"
	"testing"
)

func TestWithin(t *testing.T) {
	cases := []struct {
		name      string
		root      string
		candidate string
		want      bool
	}{
		{"equal paths", "/repo", "/repo", true},
		{"direct child", "/repo", "/repo/file.txt", true},
		{"nested child", "/repo", "/repo/a/b/c.jsonnet", true},
		{"parent escape", "/repo", "/repo/../etc/passwd", false},
		{"dot-dot component escapes then returns", "/repo", "/repo/a/../../repo/file", true},
		{"parent directory", "/repo", "/", false},
		{"unrelated absolute path", "/repo", "/etc/passwd", false},
		{"sibling with shared prefix", "/repo", "/repo-evil", false},
		{"child of sibling with shared prefix", "/repo", "/repo-evil/file.txt", false},
		{"trailing separator on root", "/repo/", "/repo/file.txt", true},
		{"trailing separator on candidate", "/repo", "/repo/file/", true},
		{"trailing separators, equal", "/repo/", "/repo/", true},
		{"relative equal", "repo", "repo", true},
		{"relative child", "repo", "repo/sub/file", true},
		{"relative escape", "repo", "repo/../other", false},
		{"relative sibling prefix", "repo", "repo-evil/file", false},
		{"mixed absolute root, relative candidate", "/repo", "repo/file", false},
		{"mixed relative root, absolute candidate", "repo", "/repo/file", false},
		{"root of filesystem contains everything", "/", "/repo/file", true},
		{"root of filesystem equals itself", "/", "/", true},
		{"unclean root", "/repo/./sub/..", "/repo/file", true},
		{"candidate is bare dot-dot from root", "/repo/sub", "/repo", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := filepath.FromSlash(tc.root)
			candidate := filepath.FromSlash(tc.candidate)
			if got := Within(root, candidate); got != tc.want {
				t.Errorf("Within(%q, %q) = %v, want %v", root, candidate, got, tc.want)
			}
		})
	}
}
