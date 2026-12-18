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
	"path/filepath"
	"sync"
	"time"

	"github.com/ellanetworks/esim/internal/api"
	"github.com/ellanetworks/esim/internal/audit"
	"github.com/ellanetworks/esim/internal/config"
	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/encryption"
	"github.com/ellanetworks/esim/internal/encryption/keymanager"
	"github.com/ellanetworks/esim/internal/oidc"
	"github.com/ellanetworks/esim/version"
	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel/trace"
)

type Platform struct {
	Listener       net.Listener
	TLS            *tls.Config
	DBPath         string
	Encryption     config.Encryption
	Frontend       fs.FS
	BcryptCost     int
	OTLPEndpoint   string
	TracerProvider trace.TracerProvider
	Logger         *slog.Logger
	KeyLoads       []string
}

type Product struct {
	Name      string
	Schema    db.Schema
	API       *api.Product
	APIConfig func(cfg *api.Config, database *db.DB)
	Start     func(ctx context.Context, env Env) (*Services, error)
	Close     func()
}

type Env struct {
	DB             *db.DB
	Auditor        *audit.Logger
	TracerProvider trace.TracerProvider
	Logger         *slog.Logger
}

type Services struct {
	Listeners  []Listener
	Collectors []prometheus.Collector
	Background []func(ctx context.Context)
	LogAttrs   []any
}

type Listener struct {
	Name     string
	Listener net.Listener
	Server   *http.Server
}

func (p Product) close() {
	if p.Close != nil {
		p.Close()
	}
}

func Serve(ctx context.Context, cfg Platform, product Product) (err error) {
	closeListeners := func() {
		_ = cfg.Listener.Close()

		product.close()
	}

	database, err := product.Schema.Open(ctx, cfg.DBPath)
	if err != nil {
		closeListeners()
		return err
	}

	defer func() {
		if cerr := database.Close(); cerr != nil {
			err = errors.Join(err, fmt.Errorf("close database: %w", cerr))
		}
	}()

	auditor := audit.New(cfg.Logger, database)

	for _, load := range cfg.KeyLoads {
		if err := auditor.Record(ctx, "load_key", "system", "", load); err != nil {
			closeListeners()
			return fmt.Errorf("record the key loads: %w", err)
		}
	}

	keys := keymanager.New(database, keyManagerConfig(cfg.Encryption, cfg.DBPath, cfg.Logger))
	keys.Start(ctx)

	var secrets secretsHolder

	if err := secrets.load(ctx, database); err != nil && !errors.Is(err, encryption.ErrLocked) {
		closeListeners()
		return fmt.Errorf("read the secrets: %w", err)
	}

	oidcSettings, err := database.GetOIDC(ctx)
	if err != nil {
		closeListeners()
		return fmt.Errorf("read the OIDC settings: %w", err)
	}

	tp, shutdownTracing, err := newTracerProvider(ctx, product.Name, cfg.TracerProvider, cfg.OTLPEndpoint, cfg.Logger)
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
	ready := readiness(database, keys)
	readyMetrics := newReadinessMetrics()

	keysCtx, stopKeys := context.WithCancel(ctx)
	defer stopKeys()

	var background sync.WaitGroup

	background.Go(func() { keys.Run(keysCtx) })
	background.Go(func() { runDataRetention(keysCtx, database, auditor, cfg.Logger) })

	defer func() {
		stopKeys()
		background.Wait()
	}()

	liveOIDC := oidc.NewLive(database, oidcSettings)

	refresh := func(ctx context.Context) {
		if err := secrets.load(ctx, database); err != nil {
			cfg.Logger.WarnContext(ctx, "failed to read the secrets", slog.Any("error", err))
		}

		if err := reloadOIDC(ctx, database, liveOIDC); err != nil {
			cfg.Logger.WarnContext(ctx, "failed to read the OIDC settings", slog.Any("error", err))
		}
	}

	keys.OnChange(func(bool) { refresh(keysCtx) })

	encryptionSvc := &encryptionService{
		db: database, keys: keys, scratch: filepath.Join(filepath.Dir(cfg.DBPath), "scratch"), now: time.Now,
		logger: cfg.Logger, changed: refresh, product: product.Name,
	}

	services := &Services{}

	if product.Start != nil {
		if services, err = product.Start(keysCtx, Env{DB: database, Auditor: auditor, TracerProvider: tp, Logger: cfg.Logger}); err != nil {
			closeListeners()
			return err
		}
	}

	apiConfig := api.Config{
		Frontend:       cfg.Frontend,
		Ready:          ready,
		Metrics:        newRegistry(database, requests, readyMetrics, append(keys.Collectors(), services.Collectors...)),
		Requests:       requests,
		Auth:           database,
		OIDC:           liveOIDC,
		OIDCCookieKey:  secrets.cookieKey,
		AuditLogs:      database,
		Encryption:     encryptionSvc,
		EncryptionKey:  cfg.Encryption.Key.Type,
		JWTSecret:      secrets.jwt,
		SecureCookie:   cfg.TLS != nil,
		BcryptCost:     cfg.BcryptCost,
		TracerProvider: tp,
		Now:            time.Now,
		Logger:         cfg.Logger,
		Product:        product.API,
		BackupPrefix:   productBackup(product.Name).prefix,
	}

	if product.APIConfig != nil {
		product.APIConfig(&apiConfig, database)
	}

	srv := &http.Server{
		Handler:           api.NewHandler(apiConfig),
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		TLSConfig:         cfg.TLS,
	}

	readyCtx, stopReady := context.WithCancel(ctx)
	defer stopReady()

	go readyMetrics.run(readyCtx, ready)

	served := make(chan error, 1+len(services.Listeners))

	go func() {
		if cfg.TLS != nil {
			served <- fmt.Errorf("serve api: %w", srv.ServeTLS(cfg.Listener, "", ""))
			return
		}

		served <- fmt.Errorf("serve api: %w", srv.Serve(cfg.Listener))
	}()

	for _, l := range services.Listeners {
		go func() {
			served <- fmt.Errorf("serve %s: %w", l.Name, l.Server.ServeTLS(l.Listener, "", ""))
		}()
	}

	for _, run := range services.Background {
		background.Go(func() { run(keysCtx) })
	}

	v := version.Get()

	attrs := []any{
		"version", v.Version, "revision", v.Revision, "api", cfg.Listener.Addr().String(), "tls", cfg.TLS != nil,
		"db", cfg.DBPath,
	}

	cfg.Logger.InfoContext(ctx, product.Name+" started", append(attrs, services.LogAttrs...)...)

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

	for _, l := range services.Listeners {
		if err := l.Server.Shutdown(shutdownCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
			cfg.Logger.ErrorContext(shutdownCtx, l.Name+" shutdown", "error", err)
		}
	}

	product.close()

	if failed != nil {
		return failed
	}

	cfg.Logger.InfoContext(shutdownCtx, product.Name+" stopped")

	return nil
}
