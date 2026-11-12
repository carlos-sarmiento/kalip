package agentedit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/carlos-sarmiento/kalip/internal/repo"
	"github.com/carlos-sarmiento/kalip/internal/sopsedit"
	"github.com/carlos-sarmiento/nebartva/go/nebartvaresource"
	"gopkg.in/yaml.v3"
)

type fakeRepos struct {
	files map[string]string
	reads int
}

func (f *fakeRepos) ReadCommitted(_ context.Context, repository, relPath string, _ int64) (repo.CommittedFile, error) {
	f.reads++
	content, ok := f.files[repository+"/"+relPath]
	if !ok {
		return repo.CommittedFile{}, repo.ErrFileNotFound
	}
	return repo.CommittedFile{Commit: "abc123", Content: []byte(content)}, nil
}

// fakeEditor treats the work file as plaintext YAML so the HTTP surface can
// be tested without sops; sopsedit has the real-sops tests.
type fakeEditor struct{}

func (fakeEditor) Decrypt(_ context.Context, path string) (*yaml.Node, error) {
	body, err := readFile(path)
	if err != nil {
		return nil, err
	}
	var node yaml.Node
	if err := yaml.Unmarshal(body, &node); err != nil {
		return nil, err
	}
	return node.Content[0], nil
}

func (fakeEditor) Set(_ context.Context, path, index, value string) error {
	return mutate(path, func(root map[string]any) {
		var parsed any
		_ = json.Unmarshal([]byte(value), &parsed)
		root[strings.Trim(index, "[]\"")] = parsed
	})
}

func (fakeEditor) Unset(_ context.Context, path, index string) error {
	return mutate(path, func(root map[string]any) { delete(root, strings.Trim(index, "[]\"")) })
}

var _ sopsedit.Editor = fakeEditor{}

type authority struct {
	mu        sync.Mutex
	allow     bool
	requested []string
}

func (a *authority) handler(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/v1/request-authenticate":
		fmt.Fprint(w, `{"version":"nebartva.request-authentication.v1","authenticated":true,"agent_id":"agent-1","expires_at":4102444800,"retry":false,"principal":{"agent_id":"agent-1","runtime_id":"runtime-1","session_fingerprint":"fp"}}`)
	case "/v1/request-authorize":
		var body struct {
			Capability struct {
				Type    string          `json:"type"`
				Payload json.RawMessage `json:"payload"`
			} `json:"capability"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		a.mu.Lock()
		a.requested = append(a.requested, body.Capability.Type+" "+string(body.Capability.Payload))
		allow := a.allow
		a.mu.Unlock()
		if !allow {
			fmt.Fprint(w, `{"version":"nebartva.request-authorization.v1","allowed":false,"reason":"no_matching_grant","expires_at":null,"retry":false}`)
			return
		}
		fmt.Fprint(w, `{"version":"nebartva.request-authorization.v1","allowed":true,"grant_id":"g1","scope":"agent","expires_at":null,"retry":false,"principal":{"agent_id":"agent-1","runtime_id":"runtime-1","session_fingerprint":"fp"}}`)
	default:
		http.NotFound(w, r)
	}
}

func setup(t *testing.T, allow bool) (*http.ServeMux, *authority, *fakeRepos) {
	t.Helper()
	auth := &authority{allow: allow}
	server := httptest.NewTLSServer(http.HandlerFunc(auth.handler))
	t.Cleanup(server.Close)
	config, err := nebartvaresource.LoadConfig(map[string]any{
		"authority_url": server.URL, "service_id": "kalip",
		"service_token": strings.Repeat("s", 32), "validation_token": strings.Repeat("v", 32),
	})
	if err != nil {
		t.Fatal(err)
	}
	repos := &fakeRepos{files: map[string]string{"agents/svc/config.secrets.sops.yaml": "a: 1\nb: x\n"}}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	service := NewService(repos, []string{"agents"}, fakeEditor{}, logger)
	mux := http.NewServeMux()
	if err := NewHandlers(service, config, "test", nebartvaresource.WithTransport(server.Client().Transport)).Register(mux); err != nil {
		t.Fatal(err)
	}
	return mux, auth, repos
}

func do(mux http.Handler, method, target, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r.Header.Set("Nebartva-Request", "attestation")
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w
}

func rpc(method string, params any) string {
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	return string(body)
}

func TestMCPDiscoveryNeedsNoGrant(t *testing.T) {
	mux, auth, _ := setup(t, false)
	for _, method := range []string{"initialize", "tools/list", "skills/list", "ping"} {
		w := do(mux, "POST", MCPPath, rpc(method, map[string]any{}))
		if w.Code != 200 || strings.Contains(w.Body.String(), "\"error\"") {
			t.Fatalf("%s: %d %s", method, w.Code, w.Body)
		}
	}
	w := do(mux, "POST", MCPPath, rpc("resources/read", map[string]any{"uri": skillURI}))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "kalip.sops_edit") {
		t.Fatalf("skill read: %d %s", w.Code, w.Body)
	}
	w = do(mux, "POST", MCPPath, rpc("resources/list", map[string]any{}))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "\""+skillURI+"\"") {
		t.Fatalf("resources/list does not list the skill: %d %s", w.Code, w.Body)
	}
	if len(auth.requested) != 0 {
		t.Fatalf("discovery asked for grants: %v", auth.requested)
	}
}

// The served skill must match its listing and the real tool contract.
func TestSkillMatchesListingAndTool(t *testing.T) {
	text := string(skill)
	front, _, ok := strings.Cut(strings.TrimPrefix(text, "---\n"), "\n---\n")
	if !strings.HasPrefix(text, "---\n") || !ok {
		t.Fatal("skill has no frontmatter")
	}
	var meta map[string]string
	if err := yaml.Unmarshal([]byte(front), &meta); err != nil {
		t.Fatal(err)
	}
	listed := skillsList()["skills"].([]map[string]any)[0]["frontmatter"].(map[string]any)
	if meta["name"] != "kalip" || listed["name"] != meta["name"] || listed["description"] != meta["description"] {
		t.Fatalf("frontmatter %v, listed %v", meta, listed)
	}
	for _, want := range []string{ToolName, Capability, MCPPath, EditPrefix, "repository", "path", "patch", "!kalip/delete", "base_commit"} {
		if !strings.Contains(text, want) {
			t.Errorf("skill does not mention %q", want)
		}
	}
}

func TestMCPEditNeedsFileGrant(t *testing.T) {
	mux, auth, repos := setup(t, false)
	args := map[string]any{"name": ToolName, "arguments": map[string]any{"repository": "agents", "path": "svc/config.secrets.sops.yaml", "patch": "a: 2\n"}}
	w := do(mux, "POST", MCPPath, rpc("tools/call", args))
	if w.Code != 403 || !strings.Contains(w.Body.String(), Capability) || !strings.Contains(w.Body.String(), "svc/config.secrets.sops.yaml") {
		t.Fatalf("ungranted: %d %s", w.Code, w.Body)
	}
	if want := Capability + ` {"path":"svc/config.secrets.sops.yaml","repository":"agents"}`; len(auth.requested) != 1 || auth.requested[0] != want {
		t.Fatalf("requested %v, want %s", auth.requested, want)
	}
	if repos.reads != 0 {
		t.Fatal("file read without a grant")
	}
}

func TestMCPEditReturnsFile(t *testing.T) {
	mux, _, _ := setup(t, true)
	args := map[string]any{"name": ToolName, "arguments": map[string]any{"repository": "agents", "path": "svc/config.secrets.sops.yaml", "patch": "a: 2\nb: !kalip/delete\n"}}
	w := do(mux, "POST", MCPPath, rpc("tools/call", args))
	var response struct {
		Result struct {
			IsError    bool `json:"isError"`
			Structured struct {
				Content    string            `json:"content"`
				Changed    bool              `json:"changed"`
				BaseCommit string            `json:"base_commit"`
				Changes    []sopsedit.Change `json:"changes"`
			} `json:"structuredContent"`
		} `json:"result"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil || response.Result.IsError {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	s := response.Result.Structured
	if !s.Changed || s.BaseCommit != "abc123" || !strings.Contains(s.Content, "a: 2") || strings.Contains(s.Content, "b:") || len(s.Changes) != 2 {
		t.Fatalf("result %+v", s)
	}
}

func TestMCPEditErrorsAreToolErrors(t *testing.T) {
	mux, _, _ := setup(t, true)
	for patch, want := range map[string]string{
		"missing: !kalip/delete\n": "no key to delete",
		"a: [1]\n":                 "structural type mismatch",
	} {
		args := map[string]any{"name": ToolName, "arguments": map[string]any{"repository": "agents", "path": "svc/config.secrets.sops.yaml", "patch": patch}}
		w := do(mux, "POST", MCPPath, rpc("tools/call", args))
		if !strings.Contains(w.Body.String(), "\"isError\":true") || !strings.Contains(w.Body.String(), want) {
			t.Errorf("%q: %s", patch, w.Body)
		}
	}
	// Invalid targets never reach the authority's grant check or the repo.
	for _, target := range []map[string]any{
		{"repository": "nope", "path": "a.yaml", "patch": "a: 1"},
		{"repository": "agents", "path": "../a.yaml", "patch": "a: 1"},
		{"repository": "agents", "path": "a.env", "patch": "a: 1"},
		{"repository": "agents", "path": "missing.yaml", "patch": "a: 1"},
	} {
		w := do(mux, "POST", MCPPath, rpc("tools/call", map[string]any{"name": ToolName, "arguments": target}))
		if !strings.Contains(w.Body.String(), "\"isError\":true") {
			t.Errorf("%v: %s", target, w.Body)
		}
	}
}

func TestHTTPEditRoute(t *testing.T) {
	mux, auth, _ := setup(t, true)
	w := do(mux, "POST", EditPrefix+"agents/svc/config.secrets.sops.yaml", "a: 3\n")
	if w.Code != 200 || !bytes.Contains(w.Body.Bytes(), []byte("a: 3")) || w.Header().Get("Kalip-Base-Commit") != "abc123" || w.Header().Get("Kalip-Changed") != "true" {
		t.Fatalf("%d %v %s", w.Code, w.Header(), w.Body)
	}
	if !strings.Contains(auth.requested[0], `"path":"svc/config.secrets.sops.yaml"`) {
		t.Fatalf("capability %v", auth.requested)
	}
	if w := do(mux, "POST", EditPrefix+"agents/missing.yaml", "a: 3\n"); w.Code != 404 {
		t.Fatalf("missing file: %d %s", w.Code, w.Body)
	}
	if w := do(mux, "POST", EditPrefix+"agents/svc/config.secrets.sops.yaml", "a: [1]\n"); w.Code != 422 {
		t.Fatalf("bad patch: %d %s", w.Code, w.Body)
	}
	if w := do(mux, "POST", EditPrefix+"other/x.yaml", "a: 3\n"); w.Code != 404 {
		t.Fatalf("unknown repo: %d %s", w.Code, w.Body)
	}
	if w := do(mux, "POST", EditPrefix+"agents/x.yaml?x=1", "a: 3\n"); w.Code != 400 {
		t.Fatalf("query: %d %s", w.Code, w.Body)
	}
}

func TestGrantPolicyAcceptsOnlyKnownFiles(t *testing.T) {
	_, _, _ = setup(t, true)
	repos := &fakeRepos{}
	service := NewService(repos, []string{"agents"}, fakeEditor{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	h := &Handlers{service: service}
	if _, err := h.GrantPolicy(); err != nil {
		t.Fatal(err)
	}
	for raw, ok := range map[string]bool{
		`{"repository":"agents","path":"svc/a.sops.yaml"}`:  true,
		`{"repository":"agents","path":"svc/../a.yaml"}`:    false,
		`{"repository":"agents","path":"a.yaml","extra":1}`: false,
		`{"repository":"other","path":"a.yaml"}`:            false,
		`{"repository":"agents"}`:                           false,
		`{"repository":"agents","path":".git/config.yaml"}`: false,
	} {
		target, decoded := decodeTarget(json.RawMessage(raw))
		valid := decoded && service.ValidTarget(target) == nil
		if valid != ok {
			t.Errorf("%s: valid=%v want %v", raw, valid, ok)
		}
	}
}
