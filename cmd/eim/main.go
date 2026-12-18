package main

import (
	"context"
	"crypto"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ellanetworks/esim/internal/api"
	"github.com/ellanetworks/esim/internal/config"
	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/eim"
	"github.com/ellanetworks/esim/internal/eim/esipa"
	"github.com/ellanetworks/esim/internal/logging"
	"github.com/ellanetworks/esim/internal/pki"
	"github.com/ellanetworks/esim/internal/server"
	"github.com/ellanetworks/esim/internal/signer"
	"github.com/ellanetworks/esim/ui"
)

const usage = `Usage:
  eim start [-config path]
        Run the eIM.
  eim keys generate -out path [-force]
        Write a new NIST P-256 eIM signing key in PEM.
  eim config-data export [-config path] [-format der|hex] [-out path] [flags]
        Write the eIM Configuration Data to provision on an eUICC. Run "eim config-data export -h" for its flags.
  eim ipa-sim init -euicc-cert path -euicc-key path -eum-cert path -ci-cert path [-state path] [-force]
        Create a simulated IoT eUICC and IPAd from GSMA SGP.26 test certificates, for labs.
  eim ipa-sim add-eim -config-data path [-state path]
        Load eIM Configuration Data on the simulated eUICC.
  eim ipa-sim poll [-state path] [-eim url] [-direct]
        Run the simulated IPAd until the eIM has no eIM Package left.
  eim ipa-sim profiles [-state path]
        List the profiles on the simulated eUICC.
`

func main() {
	err := run(os.Args[1:], os.Stdout, os.Stderr)

	switch {
	case err == nil, errors.Is(err, flag.ErrHelp):
	case errors.Is(err, errUsage):
		_, _ = fmt.Fprint(os.Stderr, usage)

		os.Exit(2)
	default:
		_, _ = fmt.Fprintln(os.Stderr, err)

		os.Exit(1)
	}
}

var errUsage = errors.New("usage")

func run(args []string, stdout, stderr io.Writer) error {
	switch {
	case len(args) >= 1 && args[0] == "start":
		return startCommand(args[1:], stderr)
	case len(args) >= 2 && args[0] == "keys" && args[1] == "generate":
		return generateKey(args[2:], stdout, stderr)
	case len(args) >= 2 && args[0] == "config-data" && args[1] == "export":
		return exportConfigData(args[2:], stdout, stderr)
	case len(args) >= 2 && args[0] == "ipa-sim" && args[1] == "init":
		return ipaSimInit(args[2:], stdout, stderr)
	case len(args) >= 2 && args[0] == "ipa-sim" && args[1] == "add-eim":
		return ipaSimAddEim(args[2:], stdout, stderr)
	case len(args) >= 2 && args[0] == "ipa-sim" && args[1] == "poll":
		return ipaSimPoll(args[2:], stdout, stderr)
	case len(args) >= 2 && args[0] == "ipa-sim" && args[1] == "profiles":
		return ipaSimProfiles(args[2:], stdout, stderr)
	default:
		return errUsage
	}
}

func startCommand(args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("start", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "eim.yaml", "path to the configuration file")

	if err := parseFlags(fs, args); err != nil {
		return err
	}

	cfg, err := config.LoadEIM(*configPath)
	if err != nil {
		logging.New(os.Stdout, slog.LevelInfo).Error("eim stopped", "error", err)
		return err
	}

	logger := logging.New(os.Stdout, cfg.Logging.Level)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	lockMemory(ctx, logger)

	if err := start(ctx, cfg, logger); err != nil {
		logger.ErrorContext(ctx, "eim stopped", "error", err)
		return err
	}

	return nil
}

type closingSigner interface {
	crypto.Signer
	Close() error
}

func loadSigner(k config.SigningKey) (closingSigner, error) {
	var (
		s   closingSigner
		err error
	)

	if k.Type == config.KeyTypePKCS11 && k.PKCS11 != nil {
		s, err = signer.LoadPKCS11(k.PKCS11.Config())
	} else {
		s, err = signer.LoadFile(k.File.Path)
	}

	if err != nil {
		return nil, fmt.Errorf("load the eIM signing key: %w", err)
	}

	if _, err := signer.P256PublicKey(s.Public()); err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("the eIM signing key: %w", err)
	}

	return s, nil
}

func loadCIs(t config.Trust) (*pki.Store, error) {
	store := pki.NewStore()

	for _, path := range t.CICertificates {
		if _, err := store.LoadFile(path); err != nil {
			return nil, fmt.Errorf("load the CI certificate %s: %w", path, err)
		}
	}

	return store, nil
}

func start(ctx context.Context, cfg config.EIMConfig, logger *slog.Logger) error {
	apiTLS, err := cfg.API.TLS.Load()
	if err != nil {
		return err
	}

	esipaCert, err := tls.LoadX509KeyPair(cfg.ESipa.TLS.Cert, cfg.ESipa.TLS.Key)
	if err != nil {
		return fmt.Errorf("load the ESipa TLS certificate: %w", err)
	}

	if _, err := signer.P256PublicKey(esipaCert.Leaf.PublicKey); err != nil {
		return fmt.Errorf("the ESipa TLS certificate: %w", err)
	}

	key, err := loadSigner(cfg.Signing)
	if err != nil {
		return err
	}

	cis, err := loadCIs(cfg.Trust)
	if err != nil {
		_ = key.Close()
		return err
	}

	crls, err := pki.NewCRLChecker(cis, cfg.Trust.CRLFiles, logger)
	if err != nil {
		_ = key.Close()
		return err
	}

	cis.SetRevocationChecker(crls)

	var lc net.ListenConfig

	esipaListener, err := lc.Listen(ctx, "tcp", cfg.ESipa.ListenAddress())
	if err != nil {
		_ = key.Close()
		return fmt.Errorf("listen esipa: %w", err)
	}

	ln, err := lc.Listen(ctx, "tcp", cfg.API.ListenAddress())
	if err != nil {
		_ = esipaListener.Close()
		_ = key.Close()

		return fmt.Errorf("listen api: %w", err)
	}

	var otlpEndpoint string
	if cfg.Telemetry.Enabled {
		otlpEndpoint = cfg.Telemetry.OTLPEndpoint
	}

	var core *eim.EIM

	product := server.Product{
		Name:   "eim",
		Schema: db.EIM,
		APIConfig: func(c *api.Config, database *db.DB) {
			c.Product = api.EIM(api.EIMConfig{
				Core: core, Store: database, Identity: cfg.EIM, ESipaAddress: cfg.ESipa.ListenAddress(), PublicKey: key.Public(),
			})
		},
		Start: func(_ context.Context, env server.Env) (*server.Services, error) {
			core = eim.New(eim.Config{ID: cfg.EIM.ID, DB: env.DB, Signer: key, CIs: cis, Logger: env.Logger})
			metrics := esipa.NewMetrics()
			srv := esipa.New(esipa.Config{Core: core, Logger: env.Logger, Metrics: metrics})

			return &server.Services{
				Listeners:  []server.Listener{{Name: "esipa", Listener: esipaListener, Server: srv.HTTPServer(esipa.TLSConfig(esipaCert, cfg.ESipa.DisableTLS13))}},
				Collectors: append(metrics.Collectors(), crls.Collectors()...),
				Background: []func(context.Context){crls.Run, core.RunOutbox},
				LogAttrs:   []any{"eim_id", cfg.EIM.ID, "esipa", cfg.ESipa.ListenAddress()},
			}, nil
		},
		Close: func() {
			_ = esipaListener.Close()
			_ = key.Close()
		},
	}

	return server.Serve(ctx, server.Platform{
		Listener: ln, TLS: apiTLS, DBPath: cfg.DB.Path, Encryption: cfg.Encryption, OTLPEndpoint: otlpEndpoint,
		Frontend: ui.EIMFS(), Logger: logger, KeyLoads: keyLoads(cfg, apiTLS, esipaCert),
	}, product)
}

func keyLoads(cfg config.EIMConfig, apiTLS *tls.Config, esipaCert tls.Certificate) []string {
	source := "file " + cfg.Signing.File.Path
	if k := cfg.Signing; k.Type == config.KeyTypePKCS11 && k.PKCS11 != nil {
		source = fmt.Sprintf("PKCS#11 token %q, key %q", k.PKCS11.TokenLabel, k.PKCS11.KeyLabel)
	}

	out := []string{
		"eIM signing key loaded from " + source,
		fmt.Sprintf("ESipa TLS key loaded from file %s%s", cfg.ESipa.TLS.Key, certificateSummary(esipaCert)),
	}

	if apiTLS != nil && cfg.API.TLS != nil {
		out = append(out, fmt.Sprintf("API TLS key loaded from file %s%s", cfg.API.TLS.Key, certificateSummary(apiTLS.Certificates[0])))
	}

	return out
}

func certificateSummary(c tls.Certificate) string {
	if c.Leaf == nil {
		return ""
	}

	return fmt.Sprintf(", certificate serial %X, not after %s", c.Leaf.SerialNumber, c.Leaf.NotAfter.UTC().Format(time.DateOnly))
}
