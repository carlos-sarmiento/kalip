package kalipinit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestInstallFetchesAndAtomicallyReplacesFile(t *testing.T) {
	const token = "test-kalip-token"
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if got, want := request.Header.Get("Authorization"), "Bearer "+token; got != want {
			t.Errorf("Authorization = %q, want %q", got, want)
		}
		_, _ = response.Write([]byte("public: value\nsecret: rendered\n"))
	}))
	defer server.Close()

	root := t.TempDir()
	tokenPath := filepath.Join(root, "token")
	if err := os.WriteFile(tokenPath, []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(root, "config", "service.yaml")
	if err := Install(context.Background(), Config{Files: []File{{
		URL: server.URL + "/configs/service/config.yaml", Destination: destination, TokenFile: tokenPath,
	}}}); err != nil {
		t.Fatal(err)
	}

	body, err := os.ReadFile(destination)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(body), "public: value\nsecret: rendered\n"; got != want {
		t.Fatalf("body = %q, want %q", got, want)
	}
	metadata, err := os.Stat(destination)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := metadata.Mode().Perm(), os.FileMode(0o660); got != want {
		t.Fatalf("mode = %04o, want %04o", got, want)
	}
	entries, err := os.ReadDir(filepath.Dir(destination))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != filepath.Base(destination) {
		t.Fatalf("destination entries = %#v", entries)
	}
}

func TestParseFileMode(t *testing.T) {
	for _, value := range []string{"0600", "0640", "0660"} {
		t.Run(value, func(t *testing.T) {
			mode, err := ParseFileMode(value)
			if err != nil {
				t.Fatal(err)
			}
			if got := fmt.Sprintf("%04o", mode.Perm()); got != value {
				t.Fatalf("mode = %s, want %s", got, value)
			}
		})
	}
	for _, value := range []string{"600", "0644", "0670", "0700", "not-a-mode"} {
		t.Run("reject_"+value, func(t *testing.T) {
			if _, err := ParseFileMode(value); err == nil {
				t.Fatalf("ParseFileMode(%q) succeeded", value)
			}
		})
	}
}

func TestInstallFetchesEntireBatchBeforeReplacement(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/second.yaml" {
			http.Error(response, "no", http.StatusBadGateway)
			return
		}
		_, _ = response.Write([]byte("new\n"))
	}))
	defer server.Close()

	root := t.TempDir()
	tokenPath := filepath.Join(root, "token")
	if err := os.WriteFile(tokenPath, []byte("token"), 0o600); err != nil {
		t.Fatal(err)
	}
	first := filepath.Join(root, "first.yaml")
	second := filepath.Join(root, "second.yaml")
	for _, path := range []string{first, second} {
		if err := os.WriteFile(path, []byte("old\n"), 0o660); err != nil {
			t.Fatal(err)
		}
	}

	err := Install(context.Background(), Config{Files: []File{
		{URL: server.URL + "/first.yaml", Destination: first, TokenFile: tokenPath},
		{URL: server.URL + "/second.yaml", Destination: second, TokenFile: tokenPath},
	}})
	if err == nil || !strings.Contains(err.Error(), "HTTP 502") {
		t.Fatalf("error = %v", err)
	}
	for _, path := range []string{first, second} {
		body, readErr := os.ReadFile(path)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if string(body) != "old\n" {
			t.Fatalf("%s changed to %q", path, body)
		}
	}
}

func TestInstallRejectsSymlinkedDestinationParent(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		_, _ = response.Write([]byte("new\n"))
	}))
	defer server.Close()

	root := t.TempDir()
	tokenPath := filepath.Join(root, "token")
	if err := os.WriteFile(tokenPath, []byte("token"), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(root, "outside")
	if err := os.Mkdir(outside, 0o770); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(root, "destination")
	if err := os.Symlink(outside, alias); err != nil {
		t.Fatal(err)
	}

	err := Install(context.Background(), Config{Files: []File{{
		URL: server.URL + "/config.yaml", Destination: filepath.Join(alias, "config.yaml"), TokenFile: tokenPath,
	}}})
	if err == nil || !strings.Contains(err.Error(), "without following symlinks") {
		t.Fatalf("error = %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(outside, "config.yaml")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("outside destination was modified: %v", statErr)
	}
}

func TestInstallRejectsSymlinkedNestedDestinationParent(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		_, _ = response.Write([]byte("new\n"))
	}))
	defer server.Close()

	root := t.TempDir()
	tokenPath := filepath.Join(root, "token")
	if err := os.WriteFile(tokenPath, []byte("token"), 0o600); err != nil {
		t.Fatal(err)
	}
	destinationRoot := filepath.Join(root, "destination")
	outside := filepath.Join(root, "outside")
	for _, directory := range []string{destinationRoot, outside} {
		if err := os.Mkdir(directory, 0o770); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(destinationRoot, "nested")); err != nil {
		t.Fatal(err)
	}

	err := Install(context.Background(), Config{Files: []File{{
		URL:         server.URL + "/config.yaml",
		Destination: filepath.Join(destinationRoot, "nested", "config.yaml"),
		TokenFile:   tokenPath,
	}}})
	if err == nil || !strings.Contains(err.Error(), "without following symlinks") {
		t.Fatalf("error = %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(outside, "config.yaml")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("outside destination was modified: %v", statErr)
	}
}

func TestInstallRefusesRedirectWithoutForwardingCredential(t *testing.T) {
	var redirected atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		redirected.Store(true)
		response.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		http.Redirect(response, request, target.URL+"/stolen", http.StatusFound)
	}))
	defer source.Close()

	root := t.TempDir()
	tokenPath := filepath.Join(root, "token")
	if err := os.WriteFile(tokenPath, []byte("secret-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := Install(context.Background(), Config{Files: []File{{
		URL: source.URL + "/config.yaml", Destination: filepath.Join(root, "config.yaml"), TokenFile: tokenPath,
	}}})
	if err == nil || !strings.Contains(err.Error(), "HTTP 302") {
		t.Fatalf("error = %v", err)
	}
	if redirected.Load() {
		t.Fatal("redirect target was contacted")
	}
}

func TestInstallRejectsBadTokenFiles(t *testing.T) {
	tests := map[string]func(t *testing.T, path string){
		"empty": func(t *testing.T, path string) {
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"whitespace": func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte("token\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"oversized": func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte(strings.Repeat("x", maxTokenBytes+1)), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"symlink": func(t *testing.T, path string) {
			target := path + "-target"
			if err := os.WriteFile(target, []byte("token"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, prepare := range tests {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			tokenPath := filepath.Join(root, "token")
			prepare(t, tokenPath)
			err := Install(context.Background(), Config{Files: []File{{
				URL: "http://127.0.0.1:1/config.yaml", Destination: filepath.Join(root, "config.yaml"), TokenFile: tokenPath,
			}}})
			if err == nil || !strings.Contains(err.Error(), "credential") {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestInstallRejectsAliasedTokenParentWithoutOverwritingToken(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		_, _ = response.Write([]byte("rendered\n"))
	}))
	defer server.Close()

	root := t.TempDir()
	protected := filepath.Join(root, "protected")
	if err := os.Mkdir(protected, 0o770); err != nil {
		t.Fatal(err)
	}
	tokenPath := filepath.Join(protected, "token")
	if err := os.WriteFile(tokenPath, []byte("token"), 0o600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(root, "alias")
	if err := os.Symlink(protected, alias); err != nil {
		t.Fatal(err)
	}

	err := Install(context.Background(), Config{Files: []File{{
		URL:         server.URL + "/config.yaml",
		Destination: tokenPath,
		TokenFile:   filepath.Join(alias, "token"),
	}}})
	if err == nil || !strings.Contains(err.Error(), "symlinked path component") {
		t.Fatalf("error = %v", err)
	}
	body, readErr := os.ReadFile(tokenPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if got, want := string(body), "token"; got != want {
		t.Fatalf("token = %q, want %q", got, want)
	}
}

func TestInstallRejectsEmptyAndOversizedResponses(t *testing.T) {
	tests := map[string][]byte{
		"empty":     nil,
		"oversized": []byte(strings.Repeat("x", maxRenderedBytes+1)),
	}
	for name, body := range tests {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
				_, _ = response.Write(body)
			}))
			defer server.Close()
			root := t.TempDir()
			tokenPath := filepath.Join(root, "token")
			if err := os.WriteFile(tokenPath, []byte("token"), 0o600); err != nil {
				t.Fatal(err)
			}
			err := Install(context.Background(), Config{Files: []File{{
				URL: server.URL + "/config.yaml", Destination: filepath.Join(root, "config.yaml"), TokenFile: tokenPath,
			}}})
			if err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestInstallHonorsClientTimeout(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		time.Sleep(100 * time.Millisecond)
		_, _ = fmt.Fprint(response, "late")
	}))
	defer server.Close()
	root := t.TempDir()
	tokenPath := filepath.Join(root, "token")
	if err := os.WriteFile(tokenPath, []byte("token"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := install(context.Background(), Config{Files: []File{{
		URL: server.URL + "/config.yaml", Destination: filepath.Join(root, "config.yaml"), TokenFile: tokenPath,
	}}}, fetcher{
		attemptTimeout: 10 * time.Millisecond,
		resolve:        resolveEndpoints,
		shuffle:        func([]string) {},
	}, defaultFileMode)
	if err == nil || (!strings.Contains(err.Error(), "request failed") && !strings.Contains(err.Error(), "timed out")) {
		t.Fatalf("error = %v", err)
	}
}

func TestInstallErrorDoesNotLeakToken(t *testing.T) {
	const token = "never-print-this-token"
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		http.Error(response, token, http.StatusUnauthorized)
	}))
	defer server.Close()
	root := t.TempDir()
	tokenPath := filepath.Join(root, "token")
	if err := os.WriteFile(tokenPath, []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
	err := Install(context.Background(), Config{Files: []File{{
		URL: server.URL + "/config.yaml", Destination: filepath.Join(root, "config.yaml"), TokenFile: tokenPath,
	}}})
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), token) {
		t.Fatalf("error leaked token: %v", err)
	}
}

func TestInstallWarnsWhenKalipServesStaleConfiguration(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if strings.HasSuffix(request.URL.Path, "/stale.yaml") {
			response.Header().Set("X-Kalip-Stale", "true")
		}
		_, _ = response.Write([]byte("key: value\n"))
	}))
	defer server.Close()

	root := t.TempDir()
	tokenPath := filepath.Join(root, "token")
	if err := os.WriteFile(tokenPath, []byte("token"), 0o600); err != nil {
		t.Fatal(err)
	}
	var warnings bytes.Buffer
	err := Install(context.Background(), Config{
		Files: []File{
			{URL: server.URL + "/configs/fresh.yaml", Destination: filepath.Join(root, "fresh.yaml"), TokenFile: tokenPath},
			{URL: server.URL + "/configs/stale.yaml", Destination: filepath.Join(root, "stale.yaml"), TokenFile: tokenPath},
		},
		Warnings: &warnings,
	})
	if err != nil {
		t.Fatalf("stale configuration must still install: %v", err)
	}

	got := warnings.String()
	if strings.Count(got, "\n") != 1 || !strings.Contains(got, "/configs/stale.yaml") || !strings.Contains(got, "out of date") {
		t.Fatalf("warnings = %q, want one line about stale.yaml", got)
	}
	if _, err := os.Stat(filepath.Join(root, "stale.yaml")); err != nil {
		t.Fatalf("stale file not installed: %v", err)
	}
}

// kalipServer is a test Kalip instance. It returns status and body and, when
// fromKalip is set, the X-Kalip header the real server puts on every
// response; without it the server behaves like a reverse proxy in front of a
// missing instance.
type kalipServer struct {
	status    int
	body      string
	fromKalip bool
	stale     bool
	hits      atomic.Int32
}

func (k *kalipServer) start(t *testing.T) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		k.hits.Add(1)
		if k.fromKalip {
			response.Header().Set("X-Kalip", "1")
		}
		if k.stale {
			response.Header().Set("X-Kalip-Stale", "true")
		}
		response.WriteHeader(k.status)
		_, _ = response.Write([]byte(k.body))
	}))
	t.Cleanup(server.Close)
	return server.Listener.Addr().String()
}

// installAcross installs one file from a hostname that resolves, in order, to
// the given endpoints.
func installAcross(t *testing.T, endpoints []string) (string, string, error) {
	t.Helper()
	root := t.TempDir()
	tokenPath := filepath.Join(root, "token")
	if err := os.WriteFile(tokenPath, []byte("token"), 0o600); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(root, "config.yaml")
	var warnings bytes.Buffer
	err := install(context.Background(), Config{Files: []File{{
		URL: "http://kalip.test/agents/config.yaml", Destination: destination, TokenFile: tokenPath,
	}}, Warnings: &warnings}, fetcher{
		attemptTimeout: 5 * time.Second,
		resolve: func(context.Context, *url.URL) ([]string, error) {
			return append([]string(nil), endpoints...), nil
		},
		shuffle:  func([]string) {},
		warnings: &warnings,
	}, defaultFileMode)
	body, _ := os.ReadFile(destination)
	return string(body), warnings.String(), err
}

func closedEndpoint(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	endpoint := listener.Addr().String()
	_ = listener.Close()
	return endpoint
}

func TestInstallFailsOverPastUnavailableInstances(t *testing.T) {
	cases := map[string]*kalipServer{
		"proxy 404 without Kalip": {status: http.StatusNotFound, body: "404 page not found"},
		"proxy 502 without Kalip": {status: http.StatusBadGateway},
		"Kalip 502":               {status: http.StatusBadGateway, fromKalip: true},
		"Kalip 503":               {status: http.StatusServiceUnavailable, fromKalip: true},
	}
	for name, bad := range cases {
		t.Run(name, func(t *testing.T) {
			good := &kalipServer{status: http.StatusOK, body: "key: value\n", fromKalip: true}
			body, warnings, err := installAcross(t, []string{bad.start(t), good.start(t)})
			if err != nil {
				t.Fatalf("install: %v", err)
			}
			if body != "key: value\n" {
				t.Fatalf("installed %q", body)
			}
			if bad.hits.Load() != 1 || good.hits.Load() != 1 {
				t.Fatalf("hits bad=%d good=%d, want 1 each", bad.hits.Load(), good.hits.Load())
			}
			if !strings.Contains(warnings, "trying another Kalip address") {
				t.Fatalf("warnings = %q, want a failover warning", warnings)
			}
		})
	}
}

func TestInstallFailsOverPastUnreachableAddress(t *testing.T) {
	good := &kalipServer{status: http.StatusOK, body: "key: value\n", fromKalip: true}
	if _, _, err := installAcross(t, []string{closedEndpoint(t), good.start(t)}); err != nil {
		t.Fatalf("install: %v", err)
	}
	if good.hits.Load() != 1 {
		t.Fatalf("good hits = %d, want 1", good.hits.Load())
	}
}

// TestInstallStopsOnAuthoritativeKalipError verifies a 4xx from Kalip itself,
// which every instance would return, is not retried elsewhere.
func TestInstallStopsOnAuthoritativeKalipError(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusNotFound} {
		bad := &kalipServer{status: status, fromKalip: true}
		other := &kalipServer{status: http.StatusOK, body: "key: value\n", fromKalip: true}
		_, _, err := installAcross(t, []string{bad.start(t), other.start(t)})
		if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("HTTP %d", status)) {
			t.Fatalf("status %d: error = %v", status, err)
		}
		if other.hits.Load() != 0 {
			t.Fatalf("status %d: another instance was tried", status)
		}
	}
}

func TestInstallPrefersFreshOverStaleInstance(t *testing.T) {
	stale := &kalipServer{status: http.StatusOK, body: "old: true\n", fromKalip: true, stale: true}
	fresh := &kalipServer{status: http.StatusOK, body: "new: true\n", fromKalip: true}
	body, warnings, err := installAcross(t, []string{stale.start(t), fresh.start(t)})
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	if body != "new: true\n" {
		t.Fatalf("installed %q, want the fresh body", body)
	}
	if strings.Contains(warnings, "out of date") {
		t.Fatalf("stale warning printed although a fresh copy was installed: %q", warnings)
	}
}

func TestInstallFallsBackToStaleWhenNoFreshInstance(t *testing.T) {
	stale := &kalipServer{status: http.StatusOK, body: "old: true\n", fromKalip: true, stale: true}
	down := &kalipServer{status: http.StatusNotFound}
	body, warnings, err := installAcross(t, []string{stale.start(t), down.start(t)})
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	if body != "old: true\n" {
		t.Fatalf("installed %q, want the stale body", body)
	}
	if !strings.Contains(warnings, "out of date") {
		t.Fatalf("warnings = %q, want a stale warning", warnings)
	}
}

func TestInstallReportsWhenEveryAddressFails(t *testing.T) {
	one := &kalipServer{status: http.StatusNotFound}
	two := &kalipServer{status: http.StatusBadGateway, fromKalip: true}
	_, _, err := installAcross(t, []string{one.start(t), two.start(t)})
	if err == nil || !strings.Contains(err.Error(), "all 2 Kalip addresses failed; last: HTTP 502") {
		t.Fatalf("error = %v", err)
	}
}
