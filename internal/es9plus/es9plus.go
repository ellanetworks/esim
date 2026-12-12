package es9plus

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/ellanetworks/esim/internal/db"
	"go.opentelemetry.io/otel/trace"
)

const (
	DefaultSessionTTL          = 10 * time.Minute
	DefaultMaxDownloadAttempts = 5
	DefaultMaxCCAttempts       = 5
	DefaultMaxSessions         = 10000
	DefaultRateLimit           = 10
	DefaultRateBurst           = 50
	readHeaderTimeout          = 10 * time.Second
	readTimeout                = 30 * time.Second
	writeTimeout               = 60 * time.Second
	idleTimeout                = 120 * time.Second
	transactionIDLength        = 16
	challengeLength            = 16
	maxBodyBytes               = 256 << 10
)

type Config struct {
	Address             string
	Credentials         *Credentials
	DB                  *db.DB
	Now                 func() time.Time
	Logger              *slog.Logger
	Metrics             *Metrics
	TracerProvider      trace.TracerProvider
	SessionTTL          time.Duration
	MaxDownloadAttempts int
	MaxCCAttempts       int
	MaxSessions         int
	RateLimit           float64
	RateBurst           int
}

type Server struct {
	cfg     Config
	limiter *rateLimiter
}

func New(cfg Config) *Server {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}

	if cfg.SessionTTL == 0 {
		cfg.SessionTTL = DefaultSessionTTL
	}

	if cfg.MaxDownloadAttempts == 0 {
		cfg.MaxDownloadAttempts = DefaultMaxDownloadAttempts
	}

	if cfg.MaxCCAttempts == 0 {
		cfg.MaxCCAttempts = DefaultMaxCCAttempts
	}

	if cfg.MaxSessions == 0 {
		cfg.MaxSessions = DefaultMaxSessions
	}

	if cfg.RateLimit == 0 {
		cfg.RateLimit = DefaultRateLimit
	}

	if cfg.RateBurst == 0 {
		cfg.RateBurst = DefaultRateBurst
	}

	return &Server{cfg: cfg, limiter: newRateLimiter(cfg.RateLimit, cfg.RateBurst, cfg.Now)}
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
const (
	subjectEUICC           = "8.1"
	subjectEID             = "8.1.1"
	subjectEUMCertificate  = "8.1.2"
	subjectEUICCCert       = "8.1.3"
	subjectProfile         = "8.2"
	subjectProfileType     = "8.2.5"
	subjectMatchingID      = "8.2.6"
	subjectCC              = "8.2.7"
	subjectSMDP            = "8.8"
	subjectSMDPAddress     = "8.8.1"
	subjectSecurityConfig  = "8.8.2"
	subjectSVN             = "8.8.3"
	subjectSMDPCertificate = "8.8.4"
	subjectDownloadOrder   = "8.8.5"
	subjectTransactionID   = "8.10.1"
	subjectCIPublicKey     = "8.11.1"
	subjectProtocolFormat  = "1.3.1"
	subjectProtocolVersion = "1.3.2"

	reasonNotAllowed        = "1.2"
	reasonInvalid           = "2.1"
	reasonMissing           = "2.2"
	reasonUnsupported       = "3.1"
	reasonUnavailable       = "3.7"
	reasonRefused           = "3.8"
	reasonUnknown           = "3.9"
	reasonInvalidAssoc      = "3.10"
	reasonStoppedOnWarning  = "4.3"
	reasonInsufficientMem   = "4.8"
	reasonVerification      = "6.1"
	reasonExpired           = "6.3"
	reasonRetriesExceeded   = "6.4"
	reasonTimeToLiveExpired = "4.10"
)

var (
	errInternal = errors.New("es9plus: internal error")
	errBusy     = errors.New("es9plus: too many live RSP sessions")
)

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)

	return b
}

func (s *Server) audit(ctx context.Context, r *http.Request, action, actor, details string) {
	ip := r.RemoteAddr
	if host, _, err := net.SplitHostPort(ip); err == nil {
		ip = host
	}

	s.cfg.Logger.InfoContext(ctx, "audit event", slog.String("action", action), slog.String("actor", actor),
		slog.String("ip", ip), slog.String("details", details))
}

func (s *Server) addressMatches(address string) bool {
	return strings.EqualFold(address, s.cfg.Address)
}
