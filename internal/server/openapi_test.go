package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestOpenAPIDocumentIsPublic(t *testing.T) {
	srv := newTestServer(t.TempDir())
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		req := httptest.NewRequest(method, openAPIPath, nil) // no Authorization header
		res := httptest.NewRecorder()
		srv.ServeHTTP(res, req)
		if res.Code != http.StatusOK {
			t.Fatalf("[%s] status = %d, want 200", method, res.Code)
		}
		if got := res.Header().Get("Content-Type"); got != "application/json" {
			t.Fatalf("[%s] Content-Type = %q", method, got)
		}
		if got := res.Header().Get("Cache-Control"); got != "public, max-age=300" {
			t.Fatalf("[%s] Cache-Control = %q", method, got)
		}
		if method == http.MethodHead {
			if res.Body.Len() != 0 {
				t.Fatal("HEAD returned a body")
			}
			continue
		}
		var doc struct {
			OpenAPI string `json:"openapi"`
		}
		if err := json.Unmarshal(res.Body.Bytes(), &doc); err != nil {
			t.Fatalf("document is not JSON: %v", err)
		}
		if !regexp.MustCompile(`^3\.\d+\.\d+$`).MatchString(doc.OpenAPI) {
			t.Fatalf("openapi = %q", doc.OpenAPI)
		}
	}
}

func TestOpenAPIDocumentRejectsOtherMethods(t *testing.T) {
	srv := newTestServer(t.TempDir())
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		res := httptest.NewRecorder()
		srv.ServeHTTP(res, httptest.NewRequest(method, openAPIPath, nil))
		if res.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s = %d, want 405", method, res.Code)
		}
	}
}

// Nearby paths are ordinary repository paths: they still need a token.
func TestNearbyPathsAreNotExempt(t *testing.T) {
	srv := newTestServer(t.TempDir())
	for _, path := range []string{"/.well-known/openapi.json/", "/.well-known/openapi", "/.well-known/openapi.jsonx", "/.well-known/x/openapi.json", "/openapi.json", "/docs"} {
		res := httptest.NewRecorder()
		srv.ServeHTTP(res, httptest.NewRequest(http.MethodGet, path, nil))
		if res.Code == http.StatusOK || strings.Contains(res.Body.String(), `"openapi"`) {
			t.Errorf("GET %s = %d, served without authentication", path, res.Code)
		}
	}
}

// The document describes exactly the fixed paths ServeHTTP answers plus the
// repository file route.
func TestOpenAPIDocumentCoversEveryRoute(t *testing.T) {
	source, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	routes := []string{"/{repository}/{path}", "/configs/{repository}/{path}"}
	for _, m := range regexp.MustCompile(`r\.URL\.Path == "([^"]+)"`).FindAllSubmatch(source, -1) {
		routes = append(routes, string(m[1]))
	}
	var doc struct {
		Paths map[string]map[string]any `json:"paths"`
	}
	if err := json.Unmarshal(openAPIDocument, &doc); err != nil {
		t.Fatal(err)
	}
	var documented []string
	for path, item := range doc.Paths {
		if item["get"] == nil {
			t.Errorf("%s has no get operation", path)
		}
		documented = append(documented, path)
	}
	sort.Strings(routes)
	sort.Strings(documented)
	if strings.Join(routes, " ") != strings.Join(documented, " ") {
		t.Fatalf("documented %v, registered %v", documented, routes)
	}
}
