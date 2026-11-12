package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/carlos-sarmiento/kalip/internal/agentedit"
	"github.com/carlos-sarmiento/kalip/internal/config"
	"github.com/carlos-sarmiento/kalip/internal/render"
	"github.com/carlos-sarmiento/kalip/internal/repo"
	"github.com/carlos-sarmiento/kalip/internal/server"
	"github.com/carlos-sarmiento/kalip/internal/vault"
)

// maxConcurrentRequests is the maximum number of requests handled concurrently.
// Requests beyond this cap receive 503 Service Unavailable immediately.
// Each accepted request may trigger a git fetch + render, which is CPU/IO
// heavy, so a modest cap prevents runaway goroutine/fd exhaustion when many
// clients pile up. Adjust via a future config field if needed.
const maxConcurrentRequests = 64

// repoSyncInterval is how often every repository is synced in the background,
// independent of requests, so /-/status stays current and a new instance
// clones before its first request.
const repoSyncInterval = time.Minute

func main() {
	flag.Usage = func() {
		output := flag.CommandLine.Output()
		_, _ = fmt.Fprintln(output, "Usage:")
		_, _ = fmt.Fprintln(output, "  kalip [options]")
		_, _ = fmt.Fprintln(output, "  kalip render [render-options] <path-in-repo>")
		_, _ = fmt.Fprintln(output)
		_, _ = fmt.Fprintln(output, "Commands:")
		_, _ = fmt.Fprintln(output, "  render  render a file directly from a local repository checkout")
		_, _ = fmt.Fprintln(output)
		_, _ = fmt.Fprintln(output, "Server options:")
		flag.PrintDefaults()
	}

	if len(os.Args) > 1 && os.Args[1] == "render" {
		if err := runRenderCommand(context.Background(), os.Args[2:], os.Stdin, os.Stdout, os.Stderr); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return
			}
			_, _ = fmt.Fprintf(os.Stderr, "kalip render: %v\n", err)
			os.Exit(1)
		}
		return
	}

	configPath := flag.String("config", config.DefaultPath, "path to config.yaml")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	cfg, err := config.Load(*configPath)
	if err != nil {
		logger.Error("invalid configuration", "error", err)
		os.Exit(1)
	}

	if err := run(cfg, logger); err != nil {
		logger.Error("kalip exited with error", "error", err)
		os.Exit(1)
	}

	logger.Info("kalip stopped")
}

// run wires up the HTTP server and blocks until SIGINT/SIGTERM or a fatal
// error. It returns a non-nil error when the server fails to start (e.g.
// address already in use) so that main can exit non-zero:
// supervisors (systemd, Kubernetes, Docker restart policies) that key off the
// exit code now see the failure.
func run(cfg config.Config, logger *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runWithContext(ctx, cfg, logger)
}

// runWithContext is the testable core of run. It starts the HTTP server and
// blocks until ctx is cancelled or a fatal bind error occurs.
//
// It returns a non-nil error when the server fails to start (e.g. address
// already in use) so callers can exit non-zero. runWithContext is
// intentionally free of os.Exit calls so it can be exercised by tests.
func runWithContext(ctx context.Context, cfg config.Config, logger *slog.Logger) (err error) {
	stores := make(map[string]*repo.GitStore, len(cfg.Repositories))
	for name, repoCfg := range cfg.Repositories {
		stores[name] = repo.NewGitStore(repo.Config{
			Name:    name,
			URL:     repoCfg.URL,
			Ref:     repoCfg.Ref,
			WorkDir: cfg.WorkDir,
		}, logger)
	}
	repoStore := repo.NewManager(stores)

	syncCtx, stopSync := context.WithCancel(ctx)
	syncDone := make(chan struct{})
	go func() {
		defer close(syncDone)
		repoStore.Run(syncCtx, repoSyncInterval)
	}()
	defer func() {
		stopSync()
		<-syncDone
	}()

	registry := render.NewRegistry()
	registry.Register(render.NewJSONRenderer())
	registry.Register(render.NewJsonnetRenderer())
	registry.Register(render.NewYAMLRenderer())
	credentials := make([]server.Credential, 0, len(cfg.Credentials))
	for _, credential := range cfg.Credentials {
		credentials = append(credentials, server.Credential{
			Token: credential.Token,
			Paths: append([]string(nil), credential.Paths...),
		})
	}

	var handler http.Handler = server.New(server.Config{
		Token:       cfg.Token,
		Credentials: credentials,
	}, repoStore, vault.NewSOPSLoader(cfg.VaultNames), registry, logger)
	if cfg.SOPSEdit != nil {
		handler, err = withSOPSEdit(handler, cfg, repoStore, logger)
		if err != nil {
			return err
		}
	}

	// WriteTimeout is set to the 30 s render budget plus a generous 60 s
	// transfer allowance; IdleTimeout reclaims keep-alive connections held by
	// slow or idle clients. A semaphore middleware (concurrencyLimitMiddleware)
	// caps the number of simultaneously-handled requests.
	//
	// WriteTimeout:      30 s render + 60 s transfer = 90 s
	// IdleTimeout:       60 s — reclaim idle keep-alive connections
	// ReadHeaderTimeout: 5 s  — guards request header reads (unchanged)
	httpServer := &http.Server{
		Addr:              cfg.Addr,
		Handler:           concurrencyLimitMiddleware(handler, maxConcurrentRequests, logger),
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      90 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	// serveErr receives the error from ListenAndServe (buffered so the
	// goroutine never blocks).
	serveErr := make(chan error, 1)
	go func() {
		logger.Info("kalip listening", "addr", cfg.Addr)
		err := httpServer.ListenAndServe()
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("server failed", "error", err)
			serveErr <- err
		} else {
			serveErr <- nil
		}
	}()

	// Block until: (a) a signal/cancel arrives, or (b) ListenAndServe returns
	// with a non-ErrServerClosed error (bind failure, etc.).
	select {
	case <-ctx.Done():
		// Signal or external cancel — proceed to graceful shutdown below.
	case err := <-serveErr:
		// ListenAndServe failed before we even started serving (e.g.
		// address already in use). Return the error so main exits non-zero.
		// There is nothing to drain, so skip Shutdown.
		if err != nil {
			return err
		}
		// err == nil means ErrServerClosed came from a Shutdown call we did
		// not initiate — unlikely but fall through to the shutdown path.
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		logger.Error("server shutdown failed", "error", err)
		return err
	}

	// Drain the goroutine channel so we do not leak the goroutine.
	<-serveErr

	return nil
}

// withSOPSEdit serves the Nebartva-authorized agent SOPS editing routes
// (/mcp, /api/sops-edit/, and the Nebartva callbacks under
// /.well-known/nebartva/) in front of the bearer-token renderer. Config
// reserves the repository names "mcp" and "api", and no repository name can
// start with a dot, so no route shadows a file.
func withSOPSEdit(renderer http.Handler, cfg config.Config, repos *repo.Manager, logger *slog.Logger) (http.Handler, error) {
	names := make([]string, 0, len(cfg.Repositories))
	for name := range cfg.Repositories {
		names = append(names, name)
	}
	service := agentedit.NewService(repos, names, vault.NewEditor(vault.NewSOPSLoader(nil)), logger)
	mux := http.NewServeMux()
	if err := agentedit.NewHandlers(service, cfg.SOPSEdit.Nebartva.Resolved, "kalip").Register(mux); err != nil {
		return nil, fmt.Errorf("sopsEdit: %w", err)
	}
	mux.Handle("/", renderer)
	logger.Info("agent SOPS editing enabled", "mcp", agentedit.MCPPath, "http", agentedit.EditPrefix, "service_id", cfg.SOPSEdit.Nebartva.Resolved.ServiceID)
	return mux, nil
}

// concurrencyLimitMiddleware wraps h with a semaphore that allows at most n
// concurrent in-flight requests. When saturated it immediately returns
// 503 Service Unavailable and logs a warning.
func concurrencyLimitMiddleware(h http.Handler, n int, logger *slog.Logger) http.Handler {
	sem := make(chan struct{}, n)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case sem <- struct{}{}:
			defer func() { <-sem }()
			h.ServeHTTP(w, r)
		default:
			// Mark the rejection as Kalip's own (see server.ServeHTTP) so
			// clients retry another instance.
			w.Header().Set("X-Kalip", "1")
			logger.Warn("concurrency limit reached, rejecting request",
				"remote_addr", r.RemoteAddr,
				"method", r.Method,
				"path", r.URL.Path,
				"limit", n,
			)
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
		}
	})
}
