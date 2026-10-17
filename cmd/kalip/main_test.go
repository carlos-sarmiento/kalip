package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/carlos-sarmiento/kalip/internal/config"
)

// testLogger returns a logger that drops all output (keeps test output clean).
func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// makeMinimalConfig returns a minimal valid config.Config for use in tests
// without touching the filesystem or environment.
func makeMinimalConfig(t *testing.T, addr string) config.Config {
	t.Helper()
	return config.Config{
		Addr:    addr,
		Token:   "test-token",
		WorkDir: t.TempDir(),
		VaultNames: []string{
			"vault.sops.json",
		},
		Repositories: map[string]config.RepositoryConfig{
			"testrepo": {URL: "https://example.invalid/repo.git"},
		},
	}
}

// TestRunBadAddressExitsNonZero verifies that runWithContext returns a non-nil
// error when ListenAndServe fails immediately due to an invalid bind address
// (startup failure must not silently return nil).
func TestRunBadAddressExitsNonZero(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cfg := makeMinimalConfig(t, "this-is-not-a-valid-address")
	err := runWithContext(ctx, cfg, testLogger())
	if err == nil {
		t.Fatal("runWithContext() with invalid address returned nil; want non-nil error")
	}
}

// TestRunOccupiedPortExitsNonZero verifies that runWithContext returns a
// non-nil error when the port is already in use.
func TestRunOccupiedPortExitsNonZero(t *testing.T) {
	// Occupy a random local port.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("could not listen for test setup: %v", err)
	}
	t.Cleanup(func() { listener.Close() })

	addr := listener.Addr().String()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cfg := makeMinimalConfig(t, addr)
	err = runWithContext(ctx, cfg, testLogger())
	if err == nil {
		t.Fatalf("runWithContext() with occupied port %s returned nil; want non-nil error", addr)
	}
}

// TestRunCleanShutdownViaContext verifies that runWithContext returns nil on a
// clean context-cancellation shutdown.
//
// It starts the server on a free port, waits until the healthz endpoint is
// reachable, then cancels the context and asserts that runWithContext returns
// nil.
func TestRunCleanShutdownViaContext(t *testing.T) {
	// Bind to :0 to get a free port, then release it for the server to re-bind.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("could not find free port: %v", err)
	}
	addr := listener.Addr().String()
	listener.Close()

	cfg := makeMinimalConfig(t, addr)
	ctx, cancel := context.WithCancel(context.Background())

	ch := make(chan error, 1)
	go func() {
		ch <- runWithContext(ctx, cfg, testLogger())
	}()

	// Wait until the server is ready (healthz returns 204).
	healthzURL := fmt.Sprintf("http://%s/-/healthz", addr)
	deadline := time.Now().Add(5 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		resp, err := http.Get(healthzURL)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusNoContent {
				ready = true
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !ready {
		cancel()
		t.Fatal("server did not become ready within 5 s")
	}

	// Trigger graceful shutdown.
	cancel()

	select {
	case err := <-ch:
		if err != nil {
			t.Fatalf("runWithContext returned non-nil error on clean shutdown: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("runWithContext did not return within 15 s after context cancel")
	}
}

// TestConcurrencyLimitRejectionIsMarkedAsKalip verifies the 503 returned when
// saturated carries X-Kalip, so kalip-init retries another instance.
func TestConcurrencyLimitRejectionIsMarkedAsKalip(t *testing.T) {
	handler := concurrencyLimitMiddleware(http.NotFoundHandler(), 0, testLogger())
	res := httptest.NewRecorder()
	handler.ServeHTTP(res, httptest.NewRequest(http.MethodGet, "/agents/config.yaml", nil))
	if res.Code != http.StatusServiceUnavailable || res.Header().Get("X-Kalip") != "1" {
		t.Fatalf("status = %d, X-Kalip = %q", res.Code, res.Header().Get("X-Kalip"))
	}
}
