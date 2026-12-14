package es12

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/ellanetworks/esim/internal/pki"
	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
)

const (
	FunctionRegisterEvent = "registerEvent"
	FunctionDeleteEvent   = "deleteEvent"

	ResultSuccess     = "success"
	ResultFailed      = "failed"
	ResultUnreachable = "unreachable"

	pathPrefix          = "/gsma/rsp2/es12/"
	headerAdminProtocol = "X-Admin-Protocol"
	adminProtocol       = "gsma/rsp/v2.7.0"
	contentTypeJSON     = "application/json"
	statusSuccess       = "Executed-Success"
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
}

func NewMetrics() *Metrics {
	m := &Metrics{requests: prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "ellaesim_es12_requests_total",
		Help: "ES12 requests to SM-DSs, by function and result: success, failed or unreachable.",
	}, []string{"function", "result"})}

	for _, f := range []string{FunctionRegisterEvent, FunctionDeleteEvent} {
		for _, r := range []string{ResultSuccess, ResultFailed, ResultUnreachable} {
			m.requests.WithLabelValues(f, r)
		}
	}

	return m
}

func (m *Metrics) Collectors() []prometheus.Collector {
	return []prometheus.Collector{m.requests}
}

func (m *Metrics) observe(function, result string) {
	if m != nil {
		m.requests.WithLabelValues(function, result).Inc()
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
}

// SGP.22 v2.5 section 2.6.6
// SGP.22 v2.7 section 2.6.6
// SGP.22 v2.5 section 5.9
func (c *Client) tlsConfig(host string) *tls.Config {
	cert := c.Certificate
	cert.SupportedSignatureAlgorithms = []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256}

	now := c.Now
	if now == nil {
		now = time.Now
	}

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

			if _, err := c.CIs.VerifyServerCertificate(leaf.Raw, pki.RoleDSTLS, now()); err != nil {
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
	err := c.post(ctx, function, smdsAddress, body)

	switch {
	case err == nil:
		c.Metrics.observe(function, ResultSuccess)
	case errors.Is(err, ErrUnreachable):
		c.Metrics.observe(function, ResultUnreachable)
	default:
		c.Metrics.observe(function, ResultFailed)
	}

	return err
}

func (c *Client) post(ctx context.Context, function, smdsAddress string, body any) error {
	var buf bytes.Buffer

	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)

	if err := enc.Encode(body); err != nil {
		return err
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
		return fmt.Errorf("%w: %w", ErrUnreachable, err)
	}

	req.Header.Set(headerAdminProtocol, adminProtocol)
	req.Header.Set("Content-Type", contentTypeJSON)

	transport := &http.Transport{TLSClientConfig: c.tlsConfig(smdsAddress), DialContext: c.DialContext, ForceAttemptHTTP2: false}
	defer transport.CloseIdleConnections()

	resp, err := (&http.Client{Transport: transport}).Do(req) // #nosec G704
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUnreachable, err)
	}

	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUnreachable, err)
	}

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: HTTP status %d", ErrUnreachable, resp.StatusCode)
	}

	return decodeResponse(raw)
}

// SGP.22 v2.5 section 6.5.1.4
func decodeResponse(raw []byte) error {
	var out response
	if err := json.Unmarshal(raw, &out); err != nil {
		return &Failure{Message: "invalid response: " + err.Error()}
	}

	st := out.Header.FunctionExecutionStatus
	if st.Status == statusSuccess {
		return nil
	}

	f := &Failure{Message: st.Status}
	if d := st.StatusCodeData; d != nil {
		f.Subject, f.Reason, f.Message = d.SubjectCode, d.ReasonCode, d.Message
	}

	return f
}
