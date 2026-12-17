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
	"slices"
	"sync"
	"time"

	"github.com/ellanetworks/esim/internal/api"
	"github.com/ellanetworks/esim/internal/audit"
	"github.com/ellanetworks/esim/internal/config"
	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/encryption"
	"github.com/ellanetworks/esim/internal/encryption/keymanager"
	"github.com/ellanetworks/esim/internal/es12"
	"github.com/ellanetworks/esim/internal/es2plus"
	"github.com/ellanetworks/esim/internal/es9plus"
	"github.com/ellanetworks/esim/internal/oidc"
	"github.com/ellanetworks/esim/internal/pki"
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
	readTimeout       = time.Minute
	writeTimeout      = 5 * time.Minute
	idleTimeout       = 120 * time.Second
	CheckDatabase     = "database"
	CheckEncryption   = "encryption"
)

type Config struct {
	Listener       net.Listener
	TLS            *tls.Config
	DBPath         string
	SMDPAddress    string
	Encryption     config.Encryption
	ES9Plus        *ES9Plus
	Frontend       fs.FS
	BcryptCost     int
	OTLPEndpoint   string
	TracerProvider trace.TracerProvider
	Logger         *slog.Logger
	KeyLoads       []string
}

type ES9Plus struct {
	Listener    net.Listener
	TLS         *tls.Config
	Credentials *es9plus.Credentials
	CRLs        *pki.CRLChecker
	ES2Plus     *ES2Plus
}

type ES2Plus struct {
	Listener    net.Listener
	Certificate tls.Certificate
}

const (
	sessionSweepInterval   = time.Minute
	tracingShutdownTimeout = 5 * time.Second
)

func Run(ctx context.Context, cfg Config) (err error) {
	database, err := db.Open(ctx, cfg.DBPath)
	if err != nil {
		closeAll(cfg)

		return err
	}

	defer func() {
		if cerr := database.Close(); cerr != nil {
			err = errors.Join(err, fmt.Errorf("close database: %w", cerr))
		}
	}()

	closeListeners := func() { closeAll(cfg) }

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
		logger: cfg.Logger, changed: refresh,
	}

	var (
		es2srv     *es2plus.Server
		collectors = slices.Concat(keys.Collectors(), es9Metrics.Collectors())
	)

	if e := cfg.ES9Plus; e != nil && e.ES2Plus != nil {
		es2Metrics := es2plus.NewMetrics()
		es12Metrics := es12.NewMetrics()
		collectors = slices.Concat(collectors, es2Metrics.Collectors(), es12Metrics.Collectors(),
			[]prometheus.Collector{es2plus.NewBacklog(database)})

		es2srv = es2plus.New(es2plus.Config{
			DB: database, SMDPAddress: cfg.SMDPAddress, SMDPOID: e.Credentials.SMDPOID.String(), Certificate: e.ES2Plus.Certificate,
			SMDS: &es12.Client{
				Certificate: e.TLS.Certificates[0], CIs: e.Credentials.CIs, RSPServerAddress: cfg.SMDPAddress,
				RequesterID: e.Credentials.SMDPOID.String(), Metrics: es12Metrics, Logger: cfg.Logger,
			},
			Logger: cfg.Logger, Metrics: es2Metrics, TracerProvider: tp,
		})
	}

	srv := &http.Server{
		Handler: api.NewHandler(api.Config{
			Frontend:       cfg.Frontend,
			Ready:          ready,
			Metrics:        newRegistry(database, requests, readyMetrics, cfg.ES9Plus, collectors),
			Requests:       requests,
			Auth:           database,
			OIDC:           liveOIDC,
			OIDCCookieKey:  secrets.cookieKey,
			ProfileTypes:   database,
			Profiles:       database,
			ES2PlusClients: database,
			AuditLogs:      database,
			SMDPAddress:    cfg.SMDPAddress,
			Encryption:     encryptionSvc,
			EncryptionKey:  cfg.Encryption.Key.Type,
			JWTSecret:      secrets.jwt,
			SecureCookie:   cfg.TLS != nil,
			BcryptCost:     cfg.BcryptCost,
			TracerProvider: tp,
			Now:            time.Now,
			Logger:         cfg.Logger,
			Product:        api.SMDP(),
		}),
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		TLSConfig:         cfg.TLS,
	}

	readyCtx, stopReady := context.WithCancel(ctx)
	defer stopReady()

	go readyMetrics.run(readyCtx, ready)

	served := make(chan error, 3)

	go func() {
		if cfg.TLS != nil {
			served <- fmt.Errorf("serve api: %w", srv.ServeTLS(cfg.Listener, "", ""))
			return
		}

		served <- fmt.Errorf("serve api: %w", srv.Serve(cfg.Listener))
	}()

	var es9, es2 *http.Server

	if e := cfg.ES9Plus; e != nil {
		var hooks es9plus.ES2Plus

		if o := e.ES2Plus; o != nil {
			hooks = es2srv
			es2 = es2srv.HTTPServer(es2srv.TLSConfig(keysCtx, o.Certificate))

			go func() {
				served <- fmt.Errorf("serve es2plus: %w", es2.ServeTLS(o.Listener, "", ""))
			}()

			background.Go(func() { es2srv.Run(keysCtx) })
		}

		es9 = es9plus.New(es9plus.Config{
			Address: cfg.SMDPAddress, Credentials: e.Credentials, DB: database, Logger: cfg.Logger, Metrics: es9Metrics,
			TracerProvider: tp, ES2Plus: hooks,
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

		if o := cfg.ES9Plus.ES2Plus; o != nil {
			attrs = append(attrs, "es2plus", o.Listener.Addr().String())
		}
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

	if es2 != nil {
		if err := es2.Shutdown(shutdownCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
			cfg.Logger.ErrorContext(shutdownCtx, "es2plus shutdown", "error", err)
		}
	}

	if failed != nil {
		return failed
	}

	cfg.Logger.InfoContext(shutdownCtx, "esim stopped")

	return nil
}

func closeAll(cfg Config) {
	_ = cfg.Listener.Close()

	if e := cfg.ES9Plus; e != nil {
		_ = e.Listener.Close()

		if e.ES2Plus != nil {
			_ = e.ES2Plus.Listener.Close()
		}
	}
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
	database *db.DB, requests *api.RequestMetrics, ready *readinessMetrics, e *ES9Plus, extra []prometheus.Collector,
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
	registry.MustRegister(ready.collectors()...)
	registry.MustRegister(extra...)
	registry.MustRegister(profilesCollector{database: database})

	if e != nil {
		registry.MustRegister(certificatesCollector{expiries: certificateExpiries(e)})

		if e.CRLs != nil {
			registry.MustRegister(e.CRLs.Collectors()...)
		}
	}

	return registry
}
