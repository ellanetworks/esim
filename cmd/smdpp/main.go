package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"slices"
	"syscall"
	"time"

	"github.com/ellanetworks/esim/internal/config"
	"github.com/ellanetworks/esim/internal/es9plus"
	"github.com/ellanetworks/esim/internal/logging"
	"github.com/ellanetworks/esim/internal/pki"
	"github.com/ellanetworks/esim/internal/server"
	"github.com/ellanetworks/esim/ui"
)

const usage = `Usage:
  smdpp [-config path]
        Run the SM-DP+.
  smdpp lab-certs -fqdn name -ci-cert path -ci-key path [flags]
        Issue lab CERT.DPauth, CERT.DPpb, CERT.DP.TLS and a CRL under a test CI. Run "smdpp lab-certs -h" for its flags.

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

	configPath := flag.String("config", "smdpp.yaml", "path to the configuration file")

	flag.Usage = func() {
		_, _ = fmt.Fprint(flag.CommandLine.Output(), usage)

		flag.PrintDefaults()
	}

	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		logging.New(os.Stdout, slog.LevelInfo).Error("smdpp stopped", "error", err)
		os.Exit(1)
	}

	logger := logging.New(os.Stdout, cfg.Logging.Level)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	lockMemory(ctx, logger)

	if err := start(ctx, cfg, logger); err != nil {
		logger.ErrorContext(ctx, "smdpp stopped", "error", err)
		os.Exit(1)
	}
}

func start(ctx context.Context, cfg config.Config, logger *slog.Logger) error {
	tlsConfig, err := cfg.API.TLS.Load()
	if err != nil {
		return err
	}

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

		defer func() { _ = es9.Credentials.Close() }()

		if k := es9.Credentials.SessionKeys; k != "" {
			logger.InfoContext(ctx, "SK.DPpb key agreement on the HSM", "session_keys", k)
		}

		if err := startRevocation(ctx, cfg, es9, logger); err != nil {
			return err
		}

		listenerES, err = lc.Listen(ctx, "tcp", e.ListenAddress())
		if err != nil {
			return fmt.Errorf("listen es9plus: %w", err)
		}

		es9.Listener = listenerES

		if es9.ES2Plus, err = loadES2Plus(ctx, &lc, cfg); err != nil {
			_ = listenerES.Close()
			return err
		}
	}

	ln, err := lc.Listen(ctx, "tcp", cfg.API.ListenAddress())
	if err != nil {
		if listenerES != nil {
			_ = listenerES.Close()
		}

		if es9 != nil && es9.ES2Plus != nil {
			_ = es9.ES2Plus.Listener.Close()
		}

		return fmt.Errorf("listen api: %w", err)
	}

	var otlpEndpoint string
	if cfg.Telemetry.Enabled {
		otlpEndpoint = cfg.Telemetry.OTLPEndpoint
	}

	return server.Run(ctx, server.Config{
		Listener: ln, TLS: tlsConfig, DBPath: cfg.DB.Path, SMDPAddress: smdpAddr, ES9Plus: es9,
		Encryption: cfg.Encryption, OTLPEndpoint: otlpEndpoint,
		Frontend: ui.FS(), Logger: logger, KeyLoads: keyLoads(cfg, tlsConfig, es9),
	})
}

func loadES9Plus(cfg config.Config) (*server.ES9Plus, error) {
	s := cfg.Signing

	now := time.Now()

	dppb := es9plus.KeyPair{Certificate: s.DPPb.Certificate, Key: s.DPPb.File.Path}
	if p := s.DPPb.PKCS11; p != nil && s.DPPb.Type == config.KeyTypePKCS11 {
		c := p.Config()
		dppb.PKCS11 = &c
	}

	creds, err := es9plus.LoadCredentials(cfg.SMDP.CICertificates,
		es9plus.KeyPair{Certificate: s.DPAuth.Certificate, Key: s.DPAuth.File.Path}, dppb, now)
	if err != nil {
		return nil, err
	}

	t := cfg.ES9Plus.TLS

	cert, err := tls.LoadX509KeyPair(t.Cert, t.Key)
	if err != nil {
		_ = creds.Close()

		return nil, fmt.Errorf("load the ES9+ TLS certificate: %w", err)
	}

	if err := creds.CheckTLSCertificate(cert.Leaf, cfg.SMDP.Host(), now); err != nil {
		_ = creds.Close()

		return nil, err
	}

	return &server.ES9Plus{
		TLS: creds.ServerTLS(cert, time.Now), Credentials: creds,
	}, nil
}

// SGP.22 v2.5 section 6.1
func loadES2Plus(ctx context.Context, lc *net.ListenConfig, cfg config.Config) (*server.ES2Plus, error) {
	e := cfg.ES2Plus
	if e == nil {
		return nil, nil //nolint:nilnil
	}

	cert, err := tls.LoadX509KeyPair(e.TLS.Cert, e.TLS.Key)
	if err != nil {
		return nil, fmt.Errorf("load the ES2+ TLS certificate: %w", err)
	}

	if err := checkES2PlusCertificate(cert.Leaf); err != nil {
		return nil, err
	}

	ln, err := lc.Listen(ctx, "tcp", e.ListenAddress())
	if err != nil {
		return nil, fmt.Errorf("listen es2plus: %w", err)
	}

	return &server.ES2Plus{Listener: ln, Certificate: cert}, nil
}

func checkES2PlusCertificate(c *x509.Certificate) error {
	if pub, ok := c.PublicKey.(*ecdsa.PublicKey); !ok || pub.Curve != elliptic.P256() {
		return errors.New("the ES2+ TLS certificate must have a NIST P-256 key")
	}

	if !slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageServerAuth) || !slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		return errors.New("the ES2+ TLS certificate must allow both server and client authentication")
	}

	return nil
}

// SGP.22 v2.5 section 4.6.1
func startRevocation(ctx context.Context, cfg config.Config, es9 *server.ES9Plus, logger *slog.Logger) error {
	crls, err := pki.NewCRLChecker(es9.Credentials.CIs, cfg.SMDP.CRLFiles, logger)
	if err != nil {
		return err
	}

	es9.Credentials.CIs.SetRevocationChecker(crls)
	es9.CRLs = crls

	now := time.Now()

	err = es9.Credentials.CheckCertificates(now)
	if err == nil {
		_, err = es9.Credentials.CIs.VerifyServerCertificate(es9.TLS.Certificates[0].Leaf.Raw, pki.RoleDPTLS, now)
	}

	switch {
	case errors.Is(err, pki.ErrRevoked):
		return fmt.Errorf("an SM-DP+ certificate is revoked: %w", err)
	case err != nil:
		logger.WarnContext(ctx, "ES9+ refuses RSP sessions until the SM-DP+ certificates are usable", "error", err)
	}

	go crls.Run(ctx)

	return nil
}
