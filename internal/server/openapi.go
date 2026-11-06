package server

import (
	_ "embed"
	"net/http"
)

// openAPIPath serves Kalip's public OpenAPI 3.1 document (first-party
// well-known standard) with no authentication, like /-/healthz.
const (
	openAPIPath         = "/.well-known/openapi.json"
	openAPICacheControl = "public, max-age=300"
)

//go:embed openapi.json
var openAPIDocument []byte

func serveOpenAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", openAPICacheControl)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(openAPIDocument)
	}
}
