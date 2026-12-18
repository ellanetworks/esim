package esipa

import (
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/ellanetworks/esim/internal/eim"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
	"github.com/prometheus/client_golang/prometheus"
)

const (
	headerAdminProtocol = "X-Admin-Protocol"
	AdminProtocol       = "gsma/rsp/v1.3.0"
	ContentTypeASN1     = "application/x-gsma-rsp-asn1"
	ContentTypeJSON     = "application/json;charset=UTF-8"
	PathASN1            = "/gsma/rsp2/asn1"
	PathJSON            = "/gsma/rsp2/esipa/"
	maxBodyBytes        = 1 << 20
	readHeaderTimeout   = 10 * time.Second
	readTimeout         = time.Minute
	writeTimeout        = time.Minute
	idleTimeout         = 120 * time.Second
)

const (
	FunctionInitiateAuthentication  = "initiateAuthentication"
	FunctionAuthenticateClient      = "authenticateClient"
	FunctionGetBoundProfilePackage  = "getBoundProfilePackage"
	FunctionTransferEimPackage      = "transferEimPackage"
	FunctionGetEimPackage           = "getEimPackage"
	FunctionProvideEimPackageResult = "provideEimPackageResult"
	FunctionHandleNotification      = "handleNotification"
	FunctionCancelSession           = "cancelSession"
)

var adminProtocolRE = regexp.MustCompile(`^gsma/rsp/v\d+\.\d+\.\d+$`)

type Core interface {
	GetEimPackage(ctx context.Context, req *rspasn1.GetEimPackageRequest) (*rspasn1.GetEimPackageResponse, error)
	ProvideEimPackageResult(ctx context.Context, req *rspasn1.ProvideEimPackageResult) (*rspasn1.ProvideEimPackageResultResponse, error)
	InitiateAuthentication(ctx context.Context, req *rspasn1.InitiateAuthenticationRequestEsipa) (*rspasn1.InitiateAuthenticationResponseEsipa, *eim.RelayedStatus, error)
	AuthenticateClient(ctx context.Context, req *rspasn1.AuthenticateClientRequestEsipa) (*rspasn1.AuthenticateClientResponseEsipa, *eim.RelayedStatus, error)
	GetBoundProfilePackage(ctx context.Context, req *rspasn1.GetBoundProfilePackageRequestEsipa) (*rspasn1.GetBoundProfilePackageResponseEsipa, *eim.RelayedStatus, error)
	CancelSession(ctx context.Context, req *rspasn1.CancelSessionRequestEsipa) (*rspasn1.CancelSessionResponseEsipa, *eim.RelayedStatus, error)
	HandleNotification(ctx context.Context, req *rspasn1.HandleNotificationEsipa) error
}

type Config struct {
	Core    Core
	Logger  *slog.Logger
	Metrics *Metrics
}

type Server struct {
	cfg Config
}

func New(cfg Config) *Server {
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}

	if cfg.Metrics == nil {
		cfg.Metrics = NewMetrics()
	}

	return &Server{cfg: cfg}
}

// SGP.32 v1.3 section 6.1
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+PathASN1, s.request(ContentTypeASN1, "asn1", s.asn1))
	mux.HandleFunc("POST "+PathJSON+"{function}", s.request("application/json", "json", s.json))

	return mux
}

func (s *Server) HTTPServer(cfg *tls.Config) *http.Server {
	return &http.Server{
		Handler: s.Handler(), TLSConfig: cfg, ReadHeaderTimeout: readHeaderTimeout, ReadTimeout: readTimeout,
		WriteTimeout: writeTimeout, IdleTimeout: idleTimeout,
		ErrorLog: slog.NewLogLogger(s.cfg.Logger.Handler(), slog.LevelWarn),
	}
}

type handler func(w http.ResponseWriter, r *http.Request, body []byte) (function, result string)

// SGP.32 v1.3 section 6.1
func (s *Server) request(contentType, binding string, next handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(headerAdminProtocol, AdminProtocol)

		if !adminProtocolRE.MatchString(r.Header.Get(headerAdminProtocol)) {
			s.cfg.Metrics.observe(binding, "unknown", "unsupported_protocol")
			http.Error(w, "unsupported X-Admin-Protocol", http.StatusBadRequest)

			return
		}

		if !strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), contentType) {
			s.cfg.Metrics.observe(binding, "unknown", "unsupported_content_type")
			http.Error(w, "unsupported content type", http.StatusUnsupportedMediaType)

			return
		}

		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
		if err != nil {
			s.cfg.Metrics.observe(binding, "unknown", "unreadable")
			http.Error(w, "request body too large or unreadable", http.StatusBadRequest)

			return
		}

		function, result := next(w, r, body)
		s.cfg.Metrics.observe(binding, function, result)
	}
}

func (s *Server) internalError(w http.ResponseWriter, r *http.Request, function string, err error) (string, string) {
	s.cfg.Logger.ErrorContext(r.Context(), "ESipa function failed", slog.String("function", function), slog.Any("error", err))
	http.Error(w, "internal error", http.StatusInternalServerError)

	return function, "internal_error"
}

func (s *Server) notSupported(w http.ResponseWriter, function string) (string, string) {
	http.Error(w, "not supported", http.StatusNotImplemented)
	return function, "not_supported"
}

func eimPackageResult(resp *rspasn1.GetEimPackageResponse) string {
	switch {
	case resp.EuiccPackageRequest != nil:
		return "euicc_package"
	case resp.IpaEuiccDataRequest != nil:
		return "ipa_euicc_data"
	case resp.ProfileDownloadTriggerRequest != nil:
		return "profile_download_trigger"
	case resp.Error != nil && *resp.Error == rspasn1.EimPackageErrorNoEimPackageAvailable:
		return "no_package"
	default:
		return "error"
	}
}

func provideResult(resp *rspasn1.ProvideEimPackageResultResponse) string {
	if resp.Error != nil {
		return "error"
	}

	return "ok"
}

type Metrics struct {
	requests *prometheus.CounterVec
}

func NewMetrics() *Metrics {
	return &Metrics{requests: prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "ellaeim_esipa_requests_total",
		Help: "ESipa requests, by binding, function and result.",
	}, []string{"binding", "function", "result"})}
}

func (m *Metrics) Collectors() []prometheus.Collector {
	return []prometheus.Collector{m.requests}
}

func (m *Metrics) observe(binding, function, result string) {
	m.requests.WithLabelValues(binding, function, result).Inc()
}

// SGP.32 v1.3 section 2.6.3.2
func TLSConfig(cert tls.Certificate, disableTLS13 bool) *tls.Config {
	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		},
		CurvePreferences: []tls.CurveID{tls.CurveP256},
	}

	if disableTLS13 {
		cfg.MaxVersion = tls.VersionTLS12
	}

	return cfg
}
