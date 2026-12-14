package es12

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"time"
	"unicode/utf8"

	"github.com/ellanetworks/esim/internal/pki"
	"github.com/ellanetworks/esim/internal/tracing"
	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
	"go.opentelemetry.io/otel/trace"
)

const (
	FunctionRegisterEvent = "registerEvent"
	FunctionDeleteEvent   = "deleteEvent"

	ResultSuccess     = "success"
	ResultFailure     = "failure"
	ResultUnreachable = "unreachable"
	ResultTimeout     = "timeout"

	pathPrefix          = "/gsma/rsp2/es12/"
	headerAdminProtocol = "X-Admin-Protocol"
	adminProtocol       = "gsma/rsp/v2.7.0"
	contentTypeJSON     = "application/json"
	statusSuccess       = "Executed-Success"
	statusWarning       = "Executed-WithWarning"
	rpcSystem           = "es12"
	maxMessageRunes     = 256
	defaultTimeout      = 10 * time.Second
	maxResponseBytes    = 64 << 10
)

var ErrUnreachable = errors.New("es12: the SM-DS is not reachable")

type Failure struct {
	Subject string
	Reason  string
	Message string
}

func (f *Failure) Error() string {
	return fmt.Sprintf("es12: the SM-DS answered %s/%s: %s", f.Subject, f.Reason, f.Message)
}

type Metrics struct {
	requests *prometheus.CounterVec
	duration *prometheus.HistogramVec
}

func NewMetrics() *Metrics {
	m := &Metrics{
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "ellaesim_es12_requests_total",
			Help: "ES12 requests to SM-DSs, by function and result: success, failure, unreachable or timeout.",
		}, []string{"function", "result"}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:                            "ellaesim_es12_request_duration_seconds",
			Help:                            "Duration of ES12 requests to SM-DSs, by function.",
			Buckets:                         []float64{.001, .0025, .005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10, 30, 60},
			NativeHistogramBucketFactor:     1.1,
			NativeHistogramMaxBucketNumber:  100,
			NativeHistogramMinResetDuration: time.Hour,
		}, []string{"function"}),
	}

	for _, f := range []string{FunctionRegisterEvent, FunctionDeleteEvent} {
		m.duration.WithLabelValues(f)

		for _, r := range []string{ResultSuccess, ResultFailure, ResultUnreachable, ResultTimeout} {
			m.requests.WithLabelValues(f, r)
		}
	}

	return m
}

func (m *Metrics) Collectors() []prometheus.Collector {
	return []prometheus.Collector{m.requests, m.duration}
}

func (m *Metrics) observe(function, result string, d time.Duration) {
	if m != nil {
		m.requests.WithLabelValues(function, result).Inc()
		m.duration.WithLabelValues(function).Observe(d.Seconds())
	}
}

type Client struct {
	Certificate      tls.Certificate
	CIs              *pki.Store
	RSPServerAddress string
	RequesterID      string
	Now              func() time.Time
	DialContext      func(ctx context.Context, network, address string) (net.Conn, error)
	Timeout          time.Duration
	Metrics          *Metrics
	Logger           *slog.Logger
}

func (c *Client) now() time.Time {
	if c.Now == nil {
		return time.Now()
	}

	return c.Now()
}

// SGP.22 v2.5 section 2.6.6
// SGP.22 v2.7 section 2.6.6
// SGP.22 v2.5 section 5.9
func (c *Client) tlsConfig(host string) *tls.Config {
	cert := c.Certificate
	cert.SupportedSignatureAlgorithms = []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256}

	return &tls.Config{
		MinVersion:       tls.VersionTLS12,
		ServerName:       host,
		CipherSuites:     []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		CurvePreferences: []tls.CurveID{tls.CurveP256},
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &cert, nil
		},
		InsecureSkipVerify: true, // #nosec G402
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("es12: the SM-DS sent no certificate")
			}

			leaf := cs.PeerCertificates[0]

			if _, err := c.CIs.VerifyServerCertificate(leaf.Raw, pki.RoleDSTLS, c.now()); err != nil {
				return err
			}

			return leaf.VerifyHostname(host)
		},
	}
}

type requestHeader struct {
	FunctionRequesterIdentifier string `json:"functionRequesterIdentifier"`
	FunctionCallIdentifier      string `json:"functionCallIdentifier"`
}

type response struct {
	Header struct {
		FunctionExecutionStatus struct {
			Status         string `json:"status"`
			StatusCodeData *struct {
				SubjectCode string `json:"subjectCode"`
				ReasonCode  string `json:"reasonCode"`
				Message     string `json:"message"`
			} `json:"statusCodeData"`
		} `json:"functionExecutionStatus"`
	} `json:"header"`
}

// SGP.22 v2.5 section 3.6.1
// SGP.22 v2.5 section 5.9.1
// SGP.22 v2.5 section 6.5.2.13
func (c *Client) RegisterEvent(ctx context.Context, smdsAddress, eid, eventID string) error {
	return c.call(ctx, FunctionRegisterEvent, smdsAddress, struct {
		Header              requestHeader `json:"header"`
		EID                 string        `json:"eid"`
		RSPServerAddress    string        `json:"rspServerAddress"`
		EventID             string        `json:"eventId"`
		ForwardingIndicator bool          `json:"forwardingIndicator"`
	}{c.header(), eid, c.RSPServerAddress, eventID, true})
}

// SGP.22 v2.5 section 3.6.3
// SGP.22 v2.5 section 5.9.2
// SGP.22 v2.5 section 6.5.2.14
func (c *Client) DeleteEvent(ctx context.Context, smdsAddress, eid, eventID string) error {
	return c.call(ctx, FunctionDeleteEvent, smdsAddress, struct {
		Header  requestHeader `json:"header"`
		EID     string        `json:"eid"`
		EventID string        `json:"eventId"`
	}{c.header(), eid, eventID})
}

// SGP.22 v2.5 section 6.5.1.3
func (c *Client) header() requestHeader {
	return requestHeader{FunctionRequesterIdentifier: c.RequesterID, FunctionCallIdentifier: uuid.NewString()}
}

// SGP.22 v2.5 section 6.2
// SGP.22 v2.5 section 6.3
// SGP.22 v2.5 section 6.5
func (c *Client) call(ctx context.Context, function, smdsAddress string, body any) error {
	start := time.Now()

	ctx, span := tracing.Start(ctx, "ES12/"+function, trace.WithSpanKind(trace.SpanKindClient), trace.WithAttributes(
		semconv.RPCSystemNameKey.String(rpcSystem),
		semconv.RPCMethod(function),
	))

	warning, err := c.post(ctx, function, smdsAddress, body)

	result := ResultSuccess

	switch {
	case err == nil:
	case errors.Is(err, context.DeadlineExceeded):
		result = ResultTimeout
	case errors.Is(err, ErrUnreachable):
		result = ResultUnreachable
	default:
		result = ResultFailure
	}

	if warning != nil && c.Logger != nil {
		c.Logger.WarnContext(ctx, "SM-DS answered with a warning", "function", function, "smds", smdsAddress,
			"subject", warning.Subject, "reason", warning.Reason, "message", warning.Message)
	}

	span.SetAttributes(semconv.RPCResponseStatusCode(result))
	tracing.End(span, err)
	c.Metrics.observe(function, result, time.Since(start))

	return err
}

func refuseRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

func (c *Client) post(ctx context.Context, function, smdsAddress string, body any) (*Failure, error) {
	var buf bytes.Buffer

	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)

	if err := enc.Encode(body); err != nil {
		return nil, err
	}

	timeout := c.Timeout
	if timeout == 0 {
		timeout = defaultTimeout
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	url := "https://" + smdsAddress + pathPrefix + function

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, &buf)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnreachable, err)
	}

	req.Header.Set(headerAdminProtocol, adminProtocol)
	req.Header.Set("Content-Type", contentTypeJSON)

	transport := &http.Transport{TLSClientConfig: c.tlsConfig(smdsAddress), DialContext: c.DialContext, ForceAttemptHTTP2: false}
	defer transport.CloseIdleConnections()

	resp, err := (&http.Client{Transport: transport, CheckRedirect: refuseRedirect}).Do(req) // #nosec G704
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnreachable, err)
	}

	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnreachable, err)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, &Failure{Message: fmt.Sprintf("HTTP status %d", resp.StatusCode)}
	}

	return decodeResponse(raw)
}

func truncate(s string) string {
	if utf8.RuneCountInString(s) <= maxMessageRunes {
		return s
	}

	return string([]rune(s)[:maxMessageRunes])
}

// SGP.02 v4.2 section 5.1.6
// SGP.22 v2.5 section 6.5.1.4
func decodeResponse(raw []byte) (*Failure, error) {
	var out response
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, &Failure{Message: truncate("invalid response: " + err.Error())}
	}

	st := out.Header.FunctionExecutionStatus

	f := &Failure{Message: truncate(st.Status)}
	if d := st.StatusCodeData; d != nil {
		f.Subject, f.Reason, f.Message = truncate(d.SubjectCode), truncate(d.ReasonCode), truncate(d.Message)
	}

	switch st.Status {
	case statusSuccess:
		return nil, nil
	case statusWarning:
		return f, nil
	default:
		return nil, f
	}
}
