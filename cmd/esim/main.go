package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ellanetworks/esim/internal/config"
	"github.com/ellanetworks/esim/internal/encryption"
	"github.com/ellanetworks/esim/internal/es9plus"
	"github.com/ellanetworks/esim/internal/logging"
	"github.com/ellanetworks/esim/internal/server"
	"github.com/ellanetworks/esim/ui"
)

const usage = `Usage:
  esim [-config path]
        Run the SM-DP+.
  esim lab-certs -fqdn name -ci-cert path -ci-key path [flags]
        Issue lab CERT.DPauth, CERT.DPpb and CERT.DP.TLS under a test CI. Run "esim lab-certs -h" for its flags.

Flags:
`

func main() {
	if len(os.Args) > 1 && os.Args[1] == "lab-certs" {
		if err := labCerts(os.Args[2:], os.Stdout, os.Stderr); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return
			}

			_, _ = fmt.Fprintln(os.Stderr, err)

			os.Exit(1)
		}

		return
	}

	configPath := flag.String("config", "esim.yaml", "path to the configuration file")

	flag.Usage = func() {
		_, _ = fmt.Fprint(flag.CommandLine.Output(), usage)

		flag.PrintDefaults()
	}

	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		logging.New(os.Stdout, slog.LevelInfo).Error("esim stopped", "error", err)
		os.Exit(1)
	}

	logger := logging.New(os.Stdout, cfg.Logging.Level)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := start(ctx, cfg, logger); err != nil {
		logger.ErrorContext(ctx, "esim stopped", "error", err)
		os.Exit(1)
	}
}

func start(ctx context.Context, cfg config.Config, logger *slog.Logger) error {
	tlsConfig, err := cfg.API.TLS.Load()
	if err != nil {
		return err
	}

	rootKey, err := loadRootKey(ctx, cfg.Encryption, logger)
	if err != nil {
		return err
	}
	defer rootKey.Zeroize()

	var (
		es9        *server.ES9Plus
		smdpAddr   string
		lc         net.ListenConfig
		listenerES net.Listener
	)

	if cfg.SMDP != nil {
		smdpAddr = cfg.SMDP.Address
	}

	if e := cfg.ES9Plus; e != nil {
		es9, err = loadES9Plus(cfg)
		if err != nil {
			return err
		}

		listenerES, err = lc.Listen(ctx, "tcp", e.ListenAddress())
		if err != nil {
			return fmt.Errorf("listen es9plus: %w", err)
		}

		es9.Listener = listenerES
	}

	ln, err := lc.Listen(ctx, "tcp", cfg.API.ListenAddress())
	if err != nil {
		if listenerES != nil {
			_ = listenerES.Close()
		}

		return fmt.Errorf("listen api: %w", err)
	}

	var otlpEndpoint string
	if cfg.Telemetry.Enabled {
		otlpEndpoint = cfg.Telemetry.OTLPEndpoint
	}

	return server.Run(ctx, server.Config{
		Listener: ln, TLS: tlsConfig, DBPath: cfg.DB.Path, RootKey: rootKey, SMDPAddress: smdpAddr, ES9Plus: es9,
		EncryptionKey: cfg.Encryption.Key.Type, OTLPEndpoint: otlpEndpoint,
		Frontend: ui.FS(), Logger: logger,
	})
}

func loadRootKey(ctx context.Context, e config.Encryption, logger *slog.Logger) (*encryption.FileKey, error) {
	path := e.Key.File.Path

	k, err := encryption.LoadFileKey(path)
	if errors.Is(err, fs.ErrNotExist) {
		k, err = encryption.GenerateFileKey(path)
		if err == nil {
			logger.InfoContext(ctx, "generated the encryption root key", "path", path, "fingerprint", k.Fingerprint())
		}
	}

	if err != nil {
		return nil, fmt.Errorf("encryption root key: %w", err)
	}

	return k, nil
}

func loadES9Plus(cfg config.Config) (*server.ES9Plus, error) {
	s := cfg.Signing

	now := time.Now()

	creds, err := es9plus.LoadCredentials(cfg.SMDP.CICertificates,
		es9plus.KeyPair{Certificate: s.DPAuth.Certificate, Key: s.DPAuth.File.Path},
		es9plus.KeyPair{Certificate: s.DPPb.Certificate, Key: s.DPPb.File.Path}, now)
	if err != nil {
		return nil, err
	}

	t := cfg.ES9Plus.TLS

	cert, err := tls.LoadX509KeyPair(t.Cert, t.Key)
	if err != nil {
		return nil, fmt.Errorf("load the ES9+ TLS certificate: %w", err)
	}

	if err := creds.CheckTLSCertificate(cert.Leaf, cfg.SMDP.Host(), now); err != nil {
		return nil, err
	}

	return &server.ES9Plus{TLS: es9plus.TLSConfig(cert), Credentials: creds}, nil
}
