package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/ellanetworks/esim/internal/api"
	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/encryption"
	"github.com/ellanetworks/esim/internal/es9plus"
	"github.com/ellanetworks/esim/internal/tracing"
	"github.com/ellanetworks/esim/version"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	versioncollector "github.com/prometheus/client_golang/prometheus/collectors/version"
	"go.opentelemetry.io/otel/trace"
)

const (
	shutdownTimeout   = 5 * time.Second
	readHeaderTimeout = 10 * time.Second
	CheckDatabase     = "database"
)

type Config struct {
	Listener       net.Listener
	TLS            *tls.Config
	DBPath         string
	RootKey        encryption.ClusterKey
	SMDPAddress    string
	EncryptionKey  string
	ES9Plus        *ES9Plus
	Frontend       fs.FS
	BcryptCost     int
	OTLPEndpoint   string
	TracerProvider trace.TracerProvider
	Logger         *slog.Logger
}

type ES9Plus struct {
	Listener    net.Listener
	TLS         *tls.Config
	Credentials *es9plus.Credentials
}

const (
	sessionSweepInterval   = time.Minute
	tracingShutdownTimeout = 5 * time.Second
)

func Run(ctx context.Context, cfg Config) (err error) {
	database, err := db.Open(ctx, cfg.DBPath)
	if err != nil {
		_ = cfg.Listener.Close()
		if cfg.ES9Plus != nil {
			_ = cfg.ES9Plus.Listener.Close()
		}

		return err
	}

	defer func() {
		if cerr := database.Close(); cerr != nil {
			err = errors.Join(err, fmt.Errorf("close database: %w", cerr))
		}
	}()

	closeListeners := func() {
		_ = cfg.Listener.Close()
		if cfg.ES9Plus != nil {
			_ = cfg.ES9Plus.Listener.Close()
		}
	}

	if cfg.RootKey != nil {
		if err := database.Unlock(ctx, cfg.RootKey); err != nil {
			closeListeners()
			return fmt.Errorf("unlock the encryption keyring: %w", err)
		}
	}

	secret, err := database.JWTSecret(ctx)
	if err != nil {
		closeListeners()
		return fmt.Errorf("read the JWT secret: %w", err)
	}

	tp, shutdownTracing, err := newTracerProvider(ctx, cfg)
	if err != nil {
		closeListeners()
		return err
	}

	defer func() {
		tracingCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), tracingShutdownTimeout)
		defer cancel()

		if err := shutdownTracing(tracingCtx); err != nil {
			cfg.Logger.WarnContext(ctx, "failed to export the last spans", slog.Any("error", err))
		}
	}()

	requests := api.NewRequestMetrics()
	es9Metrics := es9plus.NewMetrics()
	ready := readiness(database)
	readyMetrics := newReadinessMetrics()

	srv := &http.Server{
		Handler: api.NewHandler(api.Config{
			Frontend:       cfg.Frontend,
			Ready:          ready,
			Metrics:        newRegistry(database, requests, es9Metrics, readyMetrics, cfg.ES9Plus),
			Requests:       requests,
			Auth:           database,
			ProfileTypes:   database,
			Profiles:       database,
			SMDPAddress:    cfg.SMDPAddress,
			EncryptionKey:  cfg.EncryptionKey,
			JWTSecret:      func() []byte { return secret },
			SecureCookie:   cfg.TLS != nil,
			BcryptCost:     cfg.BcryptCost,
			TracerProvider: tp,
			Now:            time.Now,
			Logger:         cfg.Logger,
		}),
		ReadHeaderTimeout: readHeaderTimeout,
		TLSConfig:         cfg.TLS,
	}

	readyCtx, stopReady := context.WithCancel(ctx)
	defer stopReady()

	go readyMetrics.run(readyCtx, ready)

	served := make(chan error, 2)

	go func() {
		if cfg.TLS != nil {
			served <- fmt.Errorf("serve api: %w", srv.ServeTLS(cfg.Listener, "", ""))
			return
		}

		served <- fmt.Errorf("serve api: %w", srv.Serve(cfg.Listener))
	}()

	var es9 *http.Server

	if e := cfg.ES9Plus; e != nil {
		es9 = es9plus.New(es9plus.Config{
			Address: cfg.SMDPAddress, Credentials: e.Credentials, DB: database, Logger: cfg.Logger, Metrics: es9Metrics,
			TracerProvider: tp,
		}).HTTPServer(e.TLS)

		go func() {
			served <- fmt.Errorf("serve es9plus: %w", es9.ServeTLS(e.Listener, "", ""))
		}()

		go sweepSessions(ctx, database, cfg.Logger)
	}

	v := version.Get()

	attrs := []any{
		"version", v.Version, "revision", v.Revision, "api", cfg.Listener.Addr().String(), "tls", cfg.TLS != nil,
		"db", cfg.DBPath,
	}
	if cfg.ES9Plus != nil {
		attrs = append(attrs, "es9plus", cfg.ES9Plus.Listener.Addr().String(), "smdp_address", cfg.SMDPAddress)
	}

	cfg.Logger.InfoContext(ctx, "esim started", attrs...)

	var failed error

	select {
	case <-ctx.Done():
	case err := <-served:
		failed = err
	}

	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer cancel()

	if err := srv.Shutdown(shutdownCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		cfg.Logger.ErrorContext(shutdownCtx, "api shutdown", "error", err)
	}

	if es9 != nil {
		if err := es9.Shutdown(shutdownCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
			cfg.Logger.ErrorContext(shutdownCtx, "es9plus shutdown", "error", err)
		}
	}

	if failed != nil {
		return failed
	}

	cfg.Logger.InfoContext(shutdownCtx, "esim stopped")

	return nil
}

func sweepSessions(ctx context.Context, database *db.DB, logger *slog.Logger) {
	ticker := time.NewTicker(sessionSweepInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			if err := database.DeleteExpiredRSPSessions(ctx, now); err != nil && ctx.Err() == nil {
				logger.ErrorContext(ctx, "delete expired RSP sessions", "error", err)
			}
		}
	}
}

func newTracerProvider(ctx context.Context, cfg Config) (trace.TracerProvider, func(context.Context) error, error) {
	none := func(context.Context) error { return nil }

	switch {
	case cfg.TracerProvider != nil:
		return cfg.TracerProvider, none, nil
	case cfg.OTLPEndpoint == "":
		return nil, none, nil
	}

	tp, err := tracing.NewProvider(ctx, cfg.OTLPEndpoint, version.Get().Version, cfg.Logger)
	if err != nil {
		return nil, nil, fmt.Errorf("start tracing: %w", err)
	}

	return tp, tp.Shutdown, nil
}

func newRegistry(
	database *db.DB, requests *api.RequestMetrics, es9 *es9plus.Metrics, ready *readinessMetrics, e *ES9Plus,
) *prometheus.Registry {
	v := version.Get()

	build := prometheus.Labels{"version": v.Version}
	if v.Revision != "" {
		build["revision"] = v.Revision
	}

	registry := prometheus.NewRegistry()
	registry.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		versioncollector.NewCollector("ellaesim", versioncollector.WithExtraConstLabels(build)),
	)
	registry.MustRegister(database.Collectors()...)
	registry.MustRegister(requests.Collectors()...)
	registry.MustRegister(es9.Collectors()...)
	registry.MustRegister(ready.collectors()...)
	registry.MustRegister(profilesCollector{database: database})

	if e != nil {
		registry.MustRegister(certificatesCollector{expiries: certificateExpiries(e)})
	}

	return registry
}
