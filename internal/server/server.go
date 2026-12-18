package server

import (
	"context"
	"crypto/tls"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"slices"
	"time"

	"github.com/ellanetworks/esim/internal/api"
	"github.com/ellanetworks/esim/internal/config"
	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/es12"
	"github.com/ellanetworks/esim/internal/es2plus"
	"github.com/ellanetworks/esim/internal/es9plus"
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

func Run(ctx context.Context, cfg Config) error {
	return Serve(ctx, Platform{
		Listener: cfg.Listener, TLS: cfg.TLS, DBPath: cfg.DBPath, Encryption: cfg.Encryption, Frontend: cfg.Frontend,
		BcryptCost: cfg.BcryptCost, OTLPEndpoint: cfg.OTLPEndpoint, TracerProvider: cfg.TracerProvider, Logger: cfg.Logger,
		KeyLoads: cfg.KeyLoads,
	}, smdpProduct(cfg))
}

func smdpProduct(cfg Config) Product {
	return Product{
		Name:   "smdpp",
		Schema: db.SMDP,
		API:    api.SMDP(),
		APIConfig: func(c *api.Config, database *db.DB) {
			c.ProfileTypes, c.Profiles, c.ES2PlusClients, c.SMDPAddress = database, database, database, cfg.SMDPAddress
		},
		Start: func(ctx context.Context, env Env) (*Services, error) { return startSMDP(ctx, cfg, env), nil },
		Close: func() { closeES9Plus(cfg.ES9Plus) },
	}
}

func startSMDP(ctx context.Context, cfg Config, env Env) *Services {
	database := env.DB
	es9Metrics := es9plus.NewMetrics()
	services := &Services{
		Collectors: slices.Concat(es9Metrics.Collectors(), []prometheus.Collector{profilesCollector{database: database}}),
	}

	e := cfg.ES9Plus
	if e == nil {
		return services
	}

	services.Collectors = append(services.Collectors, certificatesCollector{expiries: certificateExpiries(e)})

	if e.CRLs != nil {
		services.Collectors = append(services.Collectors, e.CRLs.Collectors()...)
	}

	var hooks es9plus.ES2Plus

	if o := e.ES2Plus; o != nil {
		es2Metrics := es2plus.NewMetrics()
		es12Metrics := es12.NewMetrics()
		services.Collectors = slices.Concat(services.Collectors, es2Metrics.Collectors(), es12Metrics.Collectors(),
			[]prometheus.Collector{es2plus.NewBacklog(database)})

		es2srv := es2plus.New(es2plus.Config{
			DB: database, SMDPAddress: cfg.SMDPAddress, SMDPOID: e.Credentials.SMDPOID.String(), Certificate: o.Certificate,
			SMDS: &es12.Client{
				Certificate: e.TLS.Certificates[0], CIs: e.Credentials.CIs, RSPServerAddress: cfg.SMDPAddress,
				RequesterID: e.Credentials.SMDPOID.String(), Metrics: es12Metrics, Logger: env.Logger,
			},
			Logger: env.Logger, Metrics: es2Metrics, TracerProvider: env.TracerProvider,
		})
		hooks = es2srv

		services.Listeners = append(services.Listeners, Listener{
			Name: "es2plus", Listener: o.Listener, Server: es2srv.HTTPServer(es2srv.TLSConfig(ctx, o.Certificate)),
		})
		services.Background = append(services.Background, es2srv.Run)
	}

	es9 := es9plus.New(es9plus.Config{
		Address: cfg.SMDPAddress, Credentials: e.Credentials, DB: database, Logger: env.Logger, Metrics: es9Metrics,
		TracerProvider: env.TracerProvider, ES2Plus: hooks,
	}).HTTPServer(e.TLS)

	services.Listeners = append([]Listener{{Name: "es9plus", Listener: e.Listener, Server: es9}}, services.Listeners...)
	services.Background = append(services.Background, func(ctx context.Context) { sweepSessions(ctx, database, env.Logger) })
	services.LogAttrs = append(services.LogAttrs, "es9plus", e.Listener.Addr().String(), "smdp_address", cfg.SMDPAddress)

	if o := e.ES2Plus; o != nil {
		services.LogAttrs = append(services.LogAttrs, "es2plus", o.Listener.Addr().String())
	}

	return services
}

func closeES9Plus(e *ES9Plus) {
	if e == nil {
		return
	}

	_ = e.Listener.Close()

	if e.ES2Plus != nil {
		_ = e.ES2Plus.Listener.Close()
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

func newTracerProvider(
	ctx context.Context, name string, provider trace.TracerProvider, endpoint string, logger *slog.Logger,
) (trace.TracerProvider, func(context.Context) error, error) {
	none := func(context.Context) error { return nil }

	switch {
	case provider != nil:
		return provider, none, nil
	case endpoint == "":
		return nil, none, nil
	}

	tp, err := tracing.NewProvider(ctx, "ella-"+name, endpoint, version.Get().Version, logger)
	if err != nil {
		return nil, nil, fmt.Errorf("start tracing: %w", err)
	}

	return tp, tp.Shutdown, nil
}

func newRegistry(
	database *db.DB, requests *api.RequestMetrics, ready *readinessMetrics, extra []prometheus.Collector,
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

	return registry
}
