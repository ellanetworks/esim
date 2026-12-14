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

	"github.com/ellanetworks/esim/internal/audit"
	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
	"go.opentelemetry.io/otel/trace"
)

const (
	DefaultSessionTTL                  = 10 * time.Minute
	DefaultInitiatedSessionTTL         = time.Minute
	DefaultBoundSessionTTL             = time.Minute
	DefaultMaxDownloadAttempts         = 5
	DefaultMaxCCAttempts               = 5
	DefaultTransportKeyRenewalAttempts = 3
	DefaultMaxSessions                 = 10000
	DefaultMaxInitiatedPerSource       = 20
	DefaultRateLimit                   = 10
	DefaultRateBurst                   = 50
	readHeaderTimeout                  = 10 * time.Second
	readTimeout                        = 30 * time.Second
	writeTimeout                       = 60 * time.Second
	idleTimeout                        = 120 * time.Second
	transactionIDLength                = 16
	challengeLength                    = 16
	maxBodyBytes                       = 256 << 10
)

type Config struct {
	Address                     string
	Credentials                 *Credentials
	DB                          *db.DB
	Now                         func() time.Time
	Logger                      *slog.Logger
	Metrics                     *Metrics
	TracerProvider              trace.TracerProvider
	SessionTTL                  time.Duration
	InitiatedSessionTTL         time.Duration
	BoundSessionTTL             time.Duration
	MaxDownloadAttempts         int
	MaxCCAttempts               int
	TransportKeyRenewalAttempts int
	MaxSessions                 int
	MaxInitiatedPerSource       int
	RateLimit                   float64
	RateBurst                   int
	ES2Plus                     ES2Plus
}

// SGP.22 v2.5 section 5.3.5
type ProgressPoint struct {
	Point      int
	Failed     bool
	Subject    string
	Reason     string
	ResultData []byte
}

// SGP.22 v2.5 section 3.1.3
// SGP.22 v2.5 section 3.6.3
type ES2Plus interface {
	Progress(ctx context.Context, o db.Order, eid string, p ProgressPoint) *db.Progress
	DeleteEvent(ctx context.Context, o db.Order, actor, ip string)
}

type Server struct {
	cfg     Config
	limiter *rateLimiter
	auditor *audit.Logger
}

func New(cfg Config) *Server {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}

	if cfg.SessionTTL == 0 {
		cfg.SessionTTL = DefaultSessionTTL
	}

	if cfg.InitiatedSessionTTL == 0 {
		cfg.InitiatedSessionTTL = DefaultInitiatedSessionTTL
	}

	if cfg.BoundSessionTTL == 0 {
		cfg.BoundSessionTTL = DefaultBoundSessionTTL
	}

	if cfg.TransportKeyRenewalAttempts == 0 {
		cfg.TransportKeyRenewalAttempts = DefaultTransportKeyRenewalAttempts
	}

	if cfg.MaxInitiatedPerSource == 0 {
		cfg.MaxInitiatedPerSource = DefaultMaxInitiatedPerSource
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

	var store audit.Store
	if cfg.DB != nil {
		store = cfg.DB
	}

	return &Server{
		cfg: cfg, limiter: newRateLimiter(cfg.RateLimit, cfg.RateBurst, cfg.Now), auditor: audit.New(cfg.Logger, store),
	}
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
	Subject     string
	Reason      string
	Message     string
	keepSession bool
}

func (s *Status) Error() string {
	return fmt.Sprintf("%s/%s: %s", s.Subject, s.Reason, s.Message)
}

func status(subject, reason, format string, args ...any) *Status {
	return &Status{Subject: subject, Reason: reason, Message: fmt.Sprintf(format, args...)}
}

// SGP.22 v2.5 section 5.2.6
const (
	subjectRSP             = "8"
	subjectEUICC           = "8.1"
	subjectEID             = "8.1.1"
	subjectEUMCertificate  = "8.1.2"
	subjectEUICCCert       = "8.1.3"
	subjectProfile         = "8.2"
	subjectProfileType     = "8.2.5"
	subjectMatchingID      = "8.2.6"
	subjectCC              = "8.2.7"
	subjectPPR             = "8.2.8"
	subjectMetadata        = "8.2.9"
	subjectBPP             = "8.2.10"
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
	reasonValueChanged      = "3.11"
	reasonExecution         = "4.2"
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
	errSource   = errors.New("es9plus: too many initiated RSP sessions from this source")
)

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)

	return b
}

func (s *Server) audit(ctx context.Context, r *http.Request, action, actor, details string) {
	s.auditor.Log(ctx, action, actor, remoteIP(r), details)
}

func (s *Server) auditing(ctx context.Context, r *http.Request, action, actor, details string) context.Context {
	return s.auditor.Begin(ctx, action, actor, remoteIP(r), details)
}

func (s *Server) entry(r *http.Request, action, actor, details string) db.AuditLog {
	return s.auditor.Entry(action, actor, remoteIP(r), details)
}

const (
	pointEligibility  = 1
	pointConfirmation = 2
	pointDownload     = 3
	pointInstallation = 4
)

func (s *Server) progress(ctx context.Context, o db.Order, eid string, p ProgressPoint) *db.Progress {
	if s.cfg.ES2Plus == nil || o.ClientID == 0 {
		return nil
	}

	return s.cfg.ES2Plus.Progress(ctx, o, eid, p)
}

func (s *Server) deleteEvent(ctx context.Context, r *http.Request, o db.Order, actor string) {
	if s.cfg.ES2Plus == nil || !o.SMDSRegistered {
		return
	}

	s.cfg.ES2Plus.DeleteEvent(ctx, o, actor, remoteIP(r))
}

// SGP.22 v2.5 section 5.3.5
func cancelProgress(reason int64) (subject, code string) {
	switch reason {
	case rspasn1.CancelReasonEndUserRejection:
		return subjectDownloadOrder, reasonRefused
	case rspasn1.CancelReasonPPRNotAllowed:
		return subjectPPR, reasonNotAllowed
	case rspasn1.CancelReasonMetadataMismatch:
		return subjectMetadata, reasonValueChanged
	case rspasn1.CancelReasonLoadBPPExecutionError:
		return subjectBPP, reasonExecution
	default:
		return subjectRSP, reasonExecution
	}
}

func remoteIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}

	return r.RemoteAddr
}

func (s *Server) addressMatches(address string) bool {
	return strings.EqualFold(address, s.cfg.Address)
}
