package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"faultline/internal/config"
	"faultline/internal/db"
	"faultline/internal/ingest"
	"faultline/internal/server"
	"faultline/internal/sourcemap"
	"faultline/internal/vulndb"
)

// version is set at build time: -ldflags "-X main.version=…".
var version = "dev"

func main() {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, nil)))
	if err := run(); err != nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	cfg.Version = version
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := db.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		return err
	}

	queue, err := ingest.NewQueue(ctx, pool, ingest.QueueOptions{Dir: cfg.Ingest.SpoolDir, MaxRows: int64(cfg.QueueSize),
		MaxProjectRows: cfg.Ingest.ProjectQueue, MaxBytes: cfg.Ingest.SpoolMaxBytes})
	if err != nil {
		return err
	}
	proc := ingest.NewProcessor(pool)
	symbolicator := sourcemap.NewService(pool)
	proc.Symbolicator = symbolicator
	srv := server.New(cfg, pool, ingest.NewHandler(pool, queue, ingest.Limits{
		Envelope: cfg.Ingest.MaxEnvelope, Event: cfg.Ingest.MaxEvent, Attachment: cfg.Ingest.MaxAttachment, Memory: cfg.Ingest.Memory,
		Concurrency: cfg.Ingest.Concurrency, ConcurrencyPerIP: cfg.Ingest.PerIP,
	}, cfg.TrustProxy))
	srv.SetSourcemaps(symbolicator)
	vopts := vulndb.DefaultOptions()
	vopts.Interval, vopts.NVDAPIKey, vopts.Offline = cfg.Vuln.Interval, cfg.Vuln.NVDAPIKey, !cfg.Vuln.Sync
	if cfg.Vuln.OSVURL != "" {
		vopts.OSVURL = cfg.Vuln.OSVURL
	}
	vulns := vulndb.New(pool, vopts)
	vulns.Hook = srv
	srv.SetVulnDB(vulns)
	go vulns.Run(ctx)
	if cfg.Vuln.PassiveDays > 0 {
		// Passive SBOM: modules of events are collected in memory, written in
		// the background and turned into an SBOM per project periodically.
		modules := ingest.NewModuleTracker(pool)
		proc.Modules = modules
		go modules.Run(ctx)
		popts := vulndb.DefaultPassiveOptions()
		popts.Window = time.Duration(cfg.Vuln.PassiveDays) * 24 * time.Hour
		go vulns.RunPassive(ctx, popts)
	}
	proc.Hook = srv
	proc.Start(queue, cfg.Workers)
	go queue.RunMaintenance(ctx)
	go queue.Listen(ctx)
	go symbolicator.RunCleanup(ctx)
	if err := srv.Bootstrap(ctx); err != nil {
		return err
	}
	if cfg.DemoData {
		if err := srv.SeedDemo(ctx, proc); err != nil {
			return err
		}
	}
	srv.PrepareSetup(ctx)
	go srv.RunRetention(ctx)
	go srv.RunDigests(ctx)

	// IdleTimeout closes keep-alive connections nobody uses (each holds a
	// goroutine and buffers). No WriteTimeout: it would cut off streaming
	// downloads and live updates; slow request bodies are bounded per
	// handler (ingest body deadlines).
	httpSrv := &http.Server{Addr: cfg.Listen, Handler: srv.Handler(), ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout: 2 * time.Minute}
	httpSrv.RegisterOnShutdown(srv.CloseLive)
	errc := make(chan error, 1)
	go func() {
		slog.Info("faultline listening", "version", version, "addr", cfg.Listen, "base_url", cfg.BaseURL, "oidc", cfg.OIDCEnabled())
		errc <- httpSrv.ListenAndServe()
	}()
	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
	}
	slog.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	httpSrv.Shutdown(shutdownCtx)
	proc.Stop()
	return nil
}
