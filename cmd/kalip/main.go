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

	"github.com/carlos-sarmiento/kalip/internal/config"
	"github.com/carlos-sarmiento/kalip/internal/render"
	"github.com/carlos-sarmiento/kalip/internal/repo"
	"github.com/carlos-sarmiento/kalip/internal/server"
	"github.com/carlos-sarmiento/kalip/internal/vault"
)

func main() {
	configPath := flag.String("config", config.DefaultPath, "path to config.yaml")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	cfg, err := config.Load(*configPath)
	if err != nil {
		logger.Error("invalid configuration", "error", err)
		os.Exit(1)
	}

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

	registry := render.NewRegistry()
	registry.Register(render.NewJSONRenderer())
	registry.Register(render.NewJsonnetRenderer())

	handler := server.New(server.Config{
		Token: cfg.Token,
	}, repoStore, vault.NewSOPSLoader(cfg.VaultNames), registry, logger)

	httpServer := &http.Server{
		Addr:              cfg.Addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		logger.Info("kalip listening", "addr", cfg.Addr, "config", *configPath)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("server failed", "error", err)
			stop()
		}
	}()

	<-ctx.Done()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		logger.Error("server shutdown failed", "error", err)
		os.Exit(1)
	}

	fmt.Fprintln(os.Stderr, "kalip stopped")
}
