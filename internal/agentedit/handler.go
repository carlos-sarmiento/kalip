package agentedit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"

	"github.com/carlos-sarmiento/kalip/internal/render"
	"github.com/carlos-sarmiento/kalip/skills"
	"github.com/carlos-sarmiento/nebartva/go/nebartvaresource"
)

const (
	// Capability is the per-file grant type.
	Capability = "kalip.sops_edit"
	// MCPPath and EditPrefix sit under the reserved repository names "mcp"
	// and "api", so they never shadow a repository.
	MCPPath    = "/mcp"
	EditPrefix = "/api/sops-edit/"
	ToolName   = "edit_sops_file"
	skillURI   = "skill://kalip/SKILL.md"
	// maxBodyBytes covers a maximal patch plus JSON-RPC framing.
	maxBodyBytes = 1 << 20
	// maxStandingTTL is offered for finite grants: up to one year.
	maxFiniteTTL = nebartvaresource.MaximumFiniteTTLSeconds
)

// skill is the companion skill served at skillURI.
var skill = skills.Kalip

// Handlers holds the Nebartva-protected agent routes.
type Handlers struct {
	service    *Service
	authorizer *nebartvaresource.Authorizer
	config     *nebartvaresource.Config
	version    string
}

// NewHandlers wires the service to a Nebartva authorizer.
func NewHandlers(service *Service, config *nebartvaresource.Config, version string, options ...nebartvaresource.AuthorizerOption) *Handlers {
	return &Handlers{service: service, authorizer: nebartvaresource.NewAuthorizer(config, options...), config: config, version: version}
}

// Register adds the MCP endpoint, the HTTP edit route, and the Nebartva
// validation and revocation callbacks to mux.
func (h *Handlers) Register(mux *http.ServeMux) error {
	policy, err := h.GrantPolicy()
	if err != nil {
		return err
	}
	nebartvaresource.RegisterCallbacks(mux, h.config, policy, nil)
	mux.Handle(MCPPath, h.protect(http.HandlerFunc(h.serveMCP), h.resolveMCP, nebartvaresource.JSONRPCRenderer))
	mux.Handle(EditPrefix, h.protect(http.HandlerFunc(h.serveEdit), h.resolveEdit, nil))
	return nil
}

func (h *Handlers) protect(next http.Handler, resolve nebartvaresource.Resolver, render nebartvaresource.Renderer) http.Handler {
	return nebartvaresource.Middleware(h.authorizer, nebartvaresource.MiddlewareOptions{
		MaxBodyBytes: maxBodyBytes,
		Discovery: nebartvaresource.DiscoveryOptions{
			Paths:        []string{MCPPath},
			ExtraMethods: []string{"resources/list", "resources/templates/list", "prompts/list"},
		},
		Resolve:                resolve,
		RejectOtherCredentials: true,
		Render:                 render,
	})(next)
}

// FileCapability is the grant one file needs.
func FileCapability(target Target) nebartvaresource.Capability {
	return nebartvaresource.Capability{Type: Capability, Payload: map[string]string{"repository": target.Repository, "path": target.Path}}
}

// GrantPolicy validates kalip.sops_edit requests: one known repository and
// one canonical SOPS file path per grant. Standing grants are allowed.
func (h *Handlers) GrantPolicy() (nebartvaresource.ValidationPolicy, error) {
	return nebartvaresource.GrantTablePolicy(map[string]nebartvaresource.GrantPolicy{
		Capability: {
			Canonicalize: func(_ context.Context, request nebartvaresource.ValidationRequest) (any, *nebartvaresource.Rejection, error) {
				target, ok := decodeTarget(request.Payload)
				if !ok || h.service.ValidTarget(target) != nil {
					return nil, nil, nil
				}
				return map[string]string{"repository": target.Repository, "path": target.Path}, nil, nil
			},
			Describe: func(_ nebartvaresource.ValidationRequest, canonical any) nebartvaresource.Display {
				payload := canonical.(map[string]string)
				return nebartvaresource.Display{
					Title: truncate("Edit SOPS file "+payload["repository"]+":"+payload["path"], 160),
					Summary: truncate("Lets the agent ask Kalip to apply YAML patches (add, change, and delete keys) to the existing SOPS file "+
						payload["path"]+" in repository "+payload["repository"]+
						". Kalip decrypts the latest committed version, applies the patch, and returns the re-encrypted file to the agent. "+
						"Kalip writes nothing, commits nothing, and cannot create or delete files. The agent never sees the age key, "+
						"but it can set any value and the returned file is only useful once committed.", 1000),
				}
			},
			Standing:      nebartvaresource.StandingAllowed,
			MaxTTLSeconds: maxFiniteTTL,
			ApprovalOptions: []nebartvaresource.ApprovalOption{
				{Label: "Standing", GrantOption: nebartvaresource.StandingOption()},
				{Label: "1 hour", GrantOption: nebartvaresource.FiniteOption(nebartvaresource.ScopeSession, 3600)},
			},
		},
	})
}

func truncate(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	cut := limit - 3
	for cut > 0 && !utf8Start(text[cut]) {
		cut--
	}
	return text[:cut] + "..."
}

func utf8Start(b byte) bool { return b&0xC0 != 0x80 }

func decodeTarget(raw json.RawMessage) (Target, bool) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var target Target
	if decoder.Decode(&target) != nil || decoder.More() || target.Repository == "" || target.Path == "" {
		return Target{}, false
	}
	return target, true
}

type toolArgs struct {
	Repository string `json:"repository"`
	Path       string `json:"path"`
	Patch      string `json:"patch"`
}

func parseToolArgs(raw json.RawMessage) (toolArgs, bool) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var args toolArgs
	if decoder.Decode(&args) != nil || decoder.More() {
		return toolArgs{}, false
	}
	return args, true
}

// resolveMCP asks for the per-file grant on a valid edit call. Everything
// else authenticates only: discovery is grant-free, and an invalid call is
// answered by the handler without touching any file.
func (h *Handlers) resolveMCP(_ *http.Request, call *nebartvaresource.RPCCall) (nebartvaresource.Route, error) {
	if name, raw, ok := call.ToolCall(); ok && name == ToolName {
		if args, ok := parseToolArgs(raw); ok {
			target := Target{Repository: args.Repository, Path: args.Path}
			if h.service.ValidTarget(target) == nil {
				capability := FileCapability(target)
				return nebartvaresource.Route{Capability: &capability}, nil
			}
		}
	}
	return nebartvaresource.Route{Mode: nebartvaresource.DiscoveryAuthenticate}, nil
}

func (h *Handlers) resolveEdit(r *http.Request, _ *nebartvaresource.RPCCall) (nebartvaresource.Route, error) {
	target, err := editTarget(r)
	if err != nil {
		return nebartvaresource.Route{}, nebartvaresource.NewError(http.StatusBadRequest, nebartvaresource.CategoryRequestInvalid)
	}
	if h.service.ValidTarget(target) != nil {
		return nebartvaresource.Route{}, nebartvaresource.NewError(http.StatusNotFound, nebartvaresource.CategoryRequestInvalid)
	}
	capability := FileCapability(target)
	return nebartvaresource.Route{Capability: &capability, Mode: nebartvaresource.DiscoveryAuthorize}, nil
}

func editTarget(r *http.Request) (Target, error) {
	if r.URL.RawQuery != "" {
		return Target{}, errors.New("query not allowed")
	}
	rest, ok := strings.CutPrefix(r.URL.EscapedPath(), EditPrefix)
	if !ok {
		return Target{}, errors.New("bad prefix")
	}
	repository, escapedPath, ok := strings.Cut(rest, "/")
	if !ok {
		return Target{}, errors.New("path required")
	}
	relPath, err := url.PathUnescape(escapedPath)
	if err != nil {
		return Target{}, err
	}
	return Target{Repository: repository, Path: relPath}, nil
}

// authorizedFor re-checks, after the middleware, that the verified grant
// covers exactly this file.
func authorizedFor(r *http.Request, target Target) (string, bool) {
	verified, ok := nebartvaresource.VerifiedFrom(r.Context())
	if !ok || verified.Authorization == nil || verified.Authorization.Capability.Type != Capability {
		return "", false
	}
	want, _ := json.Marshal(FileCapability(target).Payload)
	got, err := json.Marshal(verified.Authorization.Capability.Payload)
	if err != nil {
		return "", false
	}
	var a, b any
	if json.Unmarshal(want, &a) != nil || json.Unmarshal(got, &b) != nil || !reflect.DeepEqual(a, b) {
		return "", false
	}
	return verified.AgentID(), true
}

func (h *Handlers) serveEdit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writePlainError(w, &Error{Status: http.StatusMethodNotAllowed, Message: "use POST with the patch as the body"})
		return
	}
	target, err := editTarget(r)
	if err != nil {
		writePlainError(w, &Error{Status: http.StatusBadRequest, Message: "invalid target"})
		return
	}
	agent, ok := authorizedFor(r, target)
	if !ok {
		writePlainError(w, &Error{Status: http.StatusForbidden, Message: "grant does not cover this file"})
		return
	}
	patch, err := io.ReadAll(io.LimitReader(r.Body, render.MaxPatchBytes+1))
	if err != nil {
		writePlainError(w, &Error{Status: http.StatusBadRequest, Message: "could not read the patch"})
		return
	}
	result, err := h.service.Edit(r.Context(), agent, target, patch)
	if err != nil {
		writePlainError(w, err)
		return
	}
	changes, _ := json.Marshal(result.Changes)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Kalip-Base-Commit", result.BaseCommit)
	w.Header().Set("Kalip-Changed", strconv.FormatBool(result.Changed))
	w.Header().Set("Kalip-SHA256", result.SHA256)
	w.Header().Set("Kalip-Changes", string(changes))
	w.Header().Set("Content-Length", strconv.Itoa(len(result.Content)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(result.Content)
}

func writePlainError(w http.ResponseWriter, err error) {
	var editErr *Error
	if !errors.As(err, &editErr) {
		editErr = &Error{Status: http.StatusInternalServerError, Message: "internal error"}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(editErr.Status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": editErr.Message})
}

type rpcRequest struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}

func (h *Handlers) serveMCP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(r.Body)
	call := nebartvaresource.ParseRPCCall(body)
	if err != nil || call == nil {
		writeRPC(w, nil, nil, &rpcError{Code: -32600, Message: "invalid request"})
		return
	}
	if call.ID == nil {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	var result any
	switch call.Method {
	case "ping":
		result = map[string]any{}
	case "initialize", "server/discover":
		result = h.initialize(call.Params)
	case "tools/list":
		result = map[string]any{"tools": []any{toolDefinition()}}
	case "skills/list":
		result = skillsList()
	case "prompts/list":
		result = map[string]any{"prompts": []any{}}
	case "resources/list":
		result = resourcesList()
	case "resources/templates/list":
		result = map[string]any{"resourceTemplates": []any{}}
	case "resources/read":
		var params struct {
			URI string `json:"uri"`
		}
		if json.Unmarshal(call.Params, &params) != nil || params.URI != skillURI {
			writeRPC(w, call.ID, nil, &rpcError{Code: -32602, Message: "unknown resource"})
			return
		}
		result = map[string]any{"contents": []map[string]any{{"uri": skillURI, "mimeType": "text/markdown", "text": string(skill)}}}
	case "tools/call":
		result = h.callTool(r, call)
	default:
		writeRPC(w, call.ID, nil, &rpcError{Code: -32601, Message: "method not found"})
		return
	}
	writeRPC(w, call.ID, result, nil)
}

func (h *Handlers) callTool(r *http.Request, call *nebartvaresource.RPCCall) any {
	name, raw, _ := call.ToolCall()
	if name != ToolName {
		return toolError("unknown tool " + strconv.Quote(name))
	}
	args, ok := parseToolArgs(raw)
	if !ok {
		return toolError("arguments must be an object with exactly repository, path, and patch")
	}
	target := Target{Repository: args.Repository, Path: args.Path}
	if err := h.service.ValidTarget(target); err != nil {
		return toolError(err.Error())
	}
	agent, ok := authorizedFor(r, target)
	if !ok {
		return toolError("the grant does not cover this file")
	}
	result, err := h.service.Edit(r.Context(), agent, target, []byte(args.Patch))
	if err != nil {
		var editErr *Error
		if errors.As(err, &editErr) {
			return toolError(editErr.Message)
		}
		return toolError("internal error")
	}
	structured := map[string]any{
		"repository":  result.Repository,
		"path":        result.Path,
		"base_commit": result.BaseCommit,
		"changed":     result.Changed,
		"sha256":      result.SHA256,
		"size":        result.Size,
		"changes":     result.Changes,
		"content":     string(result.Content),
	}
	summary, _ := json.MarshalIndent(map[string]any{
		"repository": result.Repository, "path": result.Path, "base_commit": result.BaseCommit,
		"changed": result.Changed, "sha256": result.SHA256, "size": result.Size, "changes": result.Changes,
	}, "", "  ")
	return map[string]any{
		"content": []map[string]string{
			{"type": "text", "text": string(summary)},
			{"type": "text", "text": string(result.Content)},
		},
		"structuredContent": structured,
	}
}

func toolError(message string) map[string]any {
	return map[string]any{"isError": true, "content": []map[string]string{{"type": "text", "text": message}}}
}

func toolDefinition() map[string]any {
	return map[string]any{
		"name": ToolName,
		"description": "Apply a YAML patch to an existing SOPS-encrypted file in a Kalip repository and get the re-encrypted file back. " +
			"Kalip reads the latest committed version, merges the patch with the Kalip YAML merge language " +
			"(maps merge, scalars replace, arrays need !kalip/append-array, !kalip/overwrite-array, or !kalip/merge-positional-array, " +
			"!kalip/overwrite-map replaces a map, key: !kalip/delete removes a key), and returns the full encrypted file. " +
			"Untouched values keep their exact ciphertext. Kalip writes and commits nothing; write the returned content over the file " +
			"in your checkout of base_commit and commit it yourself. Needs a kalip.sops_edit grant with payload {repository, path}.",
		"annotations": map[string]any{"readOnlyHint": true, "idempotentHint": false, "openWorldHint": false},
		"inputSchema": map[string]any{
			"type": "object", "additionalProperties": false, "required": []string{"repository", "path", "patch"},
			"properties": map[string]any{
				"repository": map[string]any{"type": "string", "description": "Kalip repository name, for example agents"},
				"path":       map[string]any{"type": "string", "description": "repository-relative path of an existing .yaml, .yml, or .json SOPS file"},
				"patch":      map[string]any{"type": "string", "description": "one YAML mapping in the Kalip merge language"},
			},
		},
	}
}

func (h *Handlers) initialize(params json.RawMessage) map[string]any {
	version := "2025-06-18"
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if json.Unmarshal(params, &p) == nil && p.ProtocolVersion != "" {
		version = p.ProtocolVersion
	}
	return map[string]any{
		"protocolVersion": version,
		"capabilities": map[string]any{
			"tools":      map[string]any{"listChanged": false},
			"resources":  map[string]any{"listChanged": false},
			"extensions": map[string]any{"io.modelcontextprotocol/skills": map[string]any{}},
		},
		"serverInfo":   map[string]any{"name": "kalip", "version": h.version},
		"instructions": "Edit existing SOPS files without the age key. Read " + skillURI + " first.",
	}
}

// resourcesList advertises the companion skill so clients that discover
// skills through resources (not skills/list) can find it.
func resourcesList() map[string]any {
	return map[string]any{"resources": []map[string]any{{
		"uri":         skillURI,
		"name":        "kalip",
		"description": "Kalip skill: how to edit SOPS files with edit_sops_file.",
		"mimeType":    "text/markdown",
		"size":        len(skill),
	}}}
}

func skillsList() map[string]any {
	digest := sha256.Sum256(skill)
	return map[string]any{
		"resultType": "complete",
		"skills": []map[string]any{{
			"uri":         skillURI,
			"frontmatter": map[string]any{"name": "kalip", "description": "Edit existing SOPS-encrypted config files through Kalip without holding the age key."},
			"resources":   []map[string]any{{"uri": skillURI, "digest": fmt.Sprintf("sha256:%x", digest), "size": len(skill)}},
		}},
	}
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func writeRPC(w http.ResponseWriter, id json.RawMessage, result any, rpcErr *rpcError) {
	response := map[string]any{"jsonrpc": "2.0", "id": id}
	if id == nil {
		response["id"] = nil
	}
	if rpcErr != nil {
		response["error"] = rpcErr
	} else {
		response["result"] = result
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(response)
}
