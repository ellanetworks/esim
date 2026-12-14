package es2plus

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"time"

	"github.com/ellanetworks/esim/internal/audit"
	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/es9plus"
	"go.opentelemetry.io/otel/trace"
)

const (
	readHeaderTimeout = 10 * time.Second
	readTimeout       = 30 * time.Second
	writeTimeout      = 60 * time.Second
	idleTimeout       = 120 * time.Second
	maxBodyBytes      = 64 << 10
	maxMatchingID     = 255
	DefaultInterval   = 5 * time.Second
	firstRetry        = 10 * time.Second
	maxRetry          = time.Hour
	retryPeriod       = 24 * time.Hour
	deliveryBatch     = 100
)

type SMDS interface {
	RegisterEvent(ctx context.Context, smdsAddress, eid, eventID string) error
	DeleteEvent(ctx context.Context, smdsAddress, eid, eventID string) error
}

type Config struct {
	DB             *db.DB
	SMDPAddress    string
	SMDPOID        string
	SMDS           SMDS
	Certificate    tls.Certificate
	Now            func() time.Time
	Logger         *slog.Logger
	Metrics        *Metrics
	TracerProvider trace.TracerProvider
	Interval       time.Duration
}

type Server struct {
	cfg     Config
	auditor *audit.Logger
}

func New(cfg Config) *Server {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}

	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}

	if cfg.Interval == 0 {
		cfg.Interval = DefaultInterval
	}

	var store audit.Store
	if cfg.DB != nil {
		store = cfg.DB
	}

	return &Server{cfg: cfg, auditor: audit.New(cfg.Logger, store)}
}

func (s *Server) HTTPServer(tlsConfig *tls.Config) *http.Server {
	return &http.Server{
		Handler:           s.Handler(),
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
	}
}

// SGP.22 v2.5 section 5.2.6
type Status struct {
	Subject string
	Reason  string
	Message string
}

func (s *Status) Error() string {
	return fmt.Sprintf("%s/%s: %s", s.Subject, s.Reason, s.Message)
}

func status(subject, reason, format string, args ...any) *Status {
	return &Status{Subject: subject, Reason: reason, Message: fmt.Sprintf(format, args...)}
}

// SGP.22 v2.5 section 5.2.6
// SGP.02 v4.2 section 5.1.6.4
const (
	subjectRequester       = "1.1"
	subjectProvider        = "1.2"
	subjectProtocolFormat  = "1.3.1"
	subjectProtocolVersion = "1.3.2"
	subjectFunction        = "1.6"
	subjectEID             = "8.1.1"
	subjectICCID           = "8.2.1"
	subjectProfileType     = "8.2.5"
	subjectMatchingID      = "8.2.6"
	subjectSMDS            = "8.9"

	reasonUnknownRequester = "1.1"
	reasonNotAllowed       = "1.2"
	reasonInvalid          = "2.1"
	reasonMissing          = "2.2"
	reasonConditional      = "2.3"
	reasonUnsupported      = "3.1"
	reasonInUse            = "3.3"
	reasonTransition       = "3.5"
	reasonUnavailable      = "3.7"
	reasonRefused          = "3.8"
	reasonUnknown          = "3.9"
	reasonInvalidAssoc     = "3.10"
	reasonExecution        = "4.2"
	reasonBusy             = "4.4"
	reasonInaccessible     = "5.1"
)

var (
	eidRE        = regexp.MustCompile(`^[0-9]{32}$`)
	iccidRE      = regexp.MustCompile(`^[0-9]{19}[0-9F]?$`)
	matchingIDRE = regexp.MustCompile(`^[0-9A-Z-]*$`)
	errNoClient  = errors.New("es2plus: no ES2+ client trusts this certificate")
)

func remoteIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}

	return r.RemoteAddr
}

func ParseTrustAnchor(pemData string) (*x509.Certificate, error) {
	block, rest := pem.Decode([]byte(pemData))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("not a PEM certificate")
	}

	if next, _ := pem.Decode(rest); next != nil {
		return nil, errors.New("more than one PEM block")
	}

	return x509.ParseCertificate(block.Bytes)
}

func verifyChain(chain []*x509.Certificate, anchorPEM string, now time.Time) error {
	if len(chain) == 0 {
		return errors.New("no client certificate")
	}

	anchor, err := ParseTrustAnchor(anchorPEM)
	if err != nil {
		return err
	}

	roots := x509.NewCertPool()
	roots.AddCert(anchor)

	intermediates := x509.NewCertPool()
	for _, c := range chain[1:] {
		intermediates.AddCert(c)
	}

	_, err = chain[0].Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: intermediates, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})

	return err
}

// SGP.22 v2.5 section 2.6.6
// SGP.22 v2.5 section 6.1
// SGP.22 v2.7 section 2.6.6
func (s *Server) TLSConfig(ctx context.Context, cert tls.Certificate) *tls.Config {
	cfg := es9plus.TLSConfig(cert)
	cfg.ClientAuth = tls.RequireAnyClientCert
	cfg.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
		return s.verifyClient(ctx, raw)
	}

	return cfg
}

func (s *Server) verifyClient(ctx context.Context, raw [][]byte) error {
	chain := make([]*x509.Certificate, 0, len(raw))

	for _, der := range raw {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return err
		}

		chain = append(chain, c)
	}

	clients, err := s.cfg.DB.AllES2PlusClients(ctx)
	if err != nil {
		return err
	}

	for _, c := range clients {
		if verifyChain(chain, c.TrustAnchor, s.cfg.Now()) == nil {
			return nil
		}
	}

	return errNoClient
}

// SGP.22 v2.7 section 2.6.6
func clientTLS(cert tls.Certificate, anchorPEM, host string) (*tls.Config, error) {
	anchor, err := ParseTrustAnchor(anchorPEM)
	if err != nil {
		return nil, err
	}

	roots := x509.NewCertPool()
	roots.AddCert(anchor)

	cert.SupportedSignatureAlgorithms = []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256}

	return &tls.Config{
		MinVersion:       tls.VersionTLS12,
		ServerName:       host,
		RootCAs:          roots,
		CipherSuites:     []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		CurvePreferences: []tls.CurveID{tls.CurveP256},
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &cert, nil
		},
	}, nil
}
