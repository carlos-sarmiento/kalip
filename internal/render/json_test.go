package render

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeJSONTestFile creates a file inside root with the given name and content.
func writeJSONTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("writeJSONTestFile %s: %v", path, err)
	}
}

func TestJSONRendererHappyPath(t *testing.T) {
	root := t.TempDir()
	absPath := filepath.Join(root, "config.json")
	writeJSONTestFile(t, absPath, `{"key":"value"}`)

	resp, err := NewJSONRenderer().Render(context.Background(), Request{
		RepoRoot: root,
		RelPath:  "config.json",
		AbsPath:  absPath,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.ContentType != "application/json" {
		t.Errorf("content type = %q, want %q", resp.ContentType, "application/json")
	}
	if string(resp.Body) != `{"key":"value"}` {
		t.Errorf("body = %q, want %q", resp.Body, `{"key":"value"}`)
	}
}

func TestJSONRendererRejectsInvalidJSON(t *testing.T) {
	root := t.TempDir()
	absPath := filepath.Join(root, "bad.json")
	writeJSONTestFile(t, absPath, `not json at all`)

	_, err := NewJSONRenderer().Render(context.Background(), Request{AbsPath: absPath})
	if err == nil {
		t.Fatal("expected error for invalid JSON, got nil")
	}
	if !strings.Contains(err.Error(), "not valid JSON") {
		t.Errorf("error message %q should mention 'not valid JSON'", err)
	}
}

func TestJSONRendererRejectsEmptyFile(t *testing.T) {
	root := t.TempDir()
	absPath := filepath.Join(root, "empty.json")
	writeJSONTestFile(t, absPath, "")

	_, err := NewJSONRenderer().Render(context.Background(), Request{AbsPath: absPath})
	if err == nil {
		t.Fatal("expected error for empty file, got nil")
	}
	if !strings.Contains(err.Error(), "empty") {
		t.Errorf("error message %q should mention 'empty'", err)
	}
}

func TestJSONRendererRejectsOversizeFile(t *testing.T) {
	root := t.TempDir()
	absPath := filepath.Join(root, "huge.json")

	// Write a JSON array that is slightly over the limit. We build a minimal
	// valid-JSON document that exceeds maxJSONFileSize: a JSON array of zeros.
	// The array itself exceeds the limit so the read is capped; we do not need
	// the content to be valid JSON — the size check fires first.
	f, err := os.Create(absPath)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("[")
	written := 1
	for written <= int(maxJSONFileSize)+100 {
		chunk := "0,"
		_, _ = f.WriteString(chunk)
		written += len(chunk)
	}
	_, _ = f.WriteString("0]")
	f.Close()

	_, err = NewJSONRenderer().Render(context.Background(), Request{AbsPath: absPath})
	if err == nil {
		t.Fatal("expected error for oversize file, got nil")
	}
	if !strings.Contains(err.Error(), "exceeds maximum size") {
		t.Errorf("error message %q should mention 'exceeds maximum size'", err)
	}
}

func TestJSONRendererMissingFileError(t *testing.T) {
	absPath := "/nonexistent/path/to/config.json"

	_, err := NewJSONRenderer().Render(context.Background(), Request{AbsPath: absPath})
	if err == nil {
		t.Fatal("expected error for missing file, got nil")
	}
	// The error must wrap os.ErrNotExist so callers can use errors.Is.
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("error %v should wrap os.ErrNotExist", err)
	}
	if !strings.Contains(err.Error(), "read json file") {
		t.Errorf("error message %q should contain 'read json file'", err)
	}
}

func TestJSONRendererAbsPathRequired(t *testing.T) {
	// When AbsPath is empty the renderer must return an error rather than
	// constructing an unvalidated path from RepoRoot+RelPath.
	_, err := NewJSONRenderer().Render(context.Background(), Request{
		RepoRoot: "/some/root",
		RelPath:  "config.json",
		AbsPath:  "", // intentionally empty
	})
	if err == nil {
		t.Fatal("expected error when AbsPath is empty, got nil")
	}
	if !strings.Contains(err.Error(), "AbsPath is required") {
		t.Errorf("error message %q should mention 'AbsPath is required'", err)
	}
}

func TestJSONRendererAbsPathRequiredPreventsTraversal(t *testing.T) {
	// Confirm that a crafted RelPath containing ".." does not bypass containment
	// checks: the renderer must error on empty AbsPath before touching RelPath.
	_, err := NewJSONRenderer().Render(context.Background(), Request{
		RepoRoot: "/some/root",
		RelPath:  "../../etc/passwd",
		AbsPath:  "",
	})
	if err == nil {
		t.Fatal("expected error when AbsPath is empty, got nil")
	}
	if !strings.Contains(err.Error(), "AbsPath is required") {
		t.Errorf("error message %q should mention 'AbsPath is required'", err)
	}
}

func TestJSONRendererMatchesCaseInsensitive(t *testing.T) {
	r := NewJSONRenderer()
	cases := []struct {
		path    string
		matches bool
	}{
		{"config.json", true},
		{"config.JSON", true},
		{"config.Json", true},
		{"config.jsonnet", false},
		{"config.yaml", false},
		{"config", false},
	}
	for _, tc := range cases {
		got := r.Matches(tc.path)
		if got != tc.matches {
			t.Errorf("Matches(%q) = %v, want %v", tc.path, got, tc.matches)
		}
	}
}

func TestJSONRendererExtensions(t *testing.T) {
	exts := NewJSONRenderer().Extensions()
	if len(exts) != 1 || exts[0] != ".json" {
		t.Errorf("Extensions() = %v, want [\".json\"]", exts)
	}
}

func TestJSONRendererAcceptsVariousValidJSON(t *testing.T) {
	cases := []struct {
		name    string
		content string
	}{
		{"object", `{"a":1}`},
		{"array", `[1,2,3]`},
		{"string", `"hello"`},
		{"number", `42`},
		{"null", `null`},
		{"bool", `true`},
	}
	root := t.TempDir()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			absPath := filepath.Join(root, fmt.Sprintf("%s.json", tc.name))
			writeJSONTestFile(t, absPath, tc.content)
			resp, err := NewJSONRenderer().Render(context.Background(), Request{AbsPath: absPath})
			if err != nil {
				t.Fatalf("Render(%q): unexpected error: %v", tc.content, err)
			}
			if string(resp.Body) != tc.content {
				t.Errorf("body = %q, want %q", resp.Body, tc.content)
			}
		})
	}
}
