package es12_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ellanetworks/esim/internal/es12"
	"github.com/ellanetworks/esim/internal/labpki"
	"github.com/ellanetworks/esim/internal/pki"
	"github.com/ellanetworks/esim/internal/signer"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

const (
	pkiData     = "../pki/testdata/"
	smdsAddress = "testrootsmds.example.com"
	smdpAddress = "smdp.lab.example"
	testEID     = "89049032123451234512345678901235"
)

var testNow = time.Date(2025, 3, 1, 0, 0, 0, 0, time.UTC)

type stub struct {
	mu       sync.Mutex
	requests []map[string]any
	paths    []string
	headers  []http.Header
	states   []tls.ConnectionState
	answer   string
	status   int
	location string
}

func (s *stub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)

	var m map[string]any

	_ = json.Unmarshal(body, &m)

	s.mu.Lock()
	s.requests = append(s.requests, m)
	s.paths = append(s.paths, r.URL.Path)
	s.headers = append(s.headers, r.Header.Clone())
	s.states = append(s.states, *r.TLS)
	answer := s.answer
	s.mu.Unlock()

	if answer == "" {
		answer = `{"header":{"functionExecutionStatus":{"status":"Executed-Success"}}}`
	}

	if s.location != "" {
		w.Header().Set("Location", s.location)
	}

	w.Header().Set("Content-Type", "application/json")

	if s.status != 0 {
		w.WriteHeader(s.status)
	}

	_, _ = io.WriteString(w, answer)
}

type recording struct {
	mu    sync.Mutex
	conns []*recordedConn
}

type recordedConn struct {
	net.Conn
	mu      sync.Mutex
	in, out bytes.Buffer
}

func (c *recordedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)

	c.mu.Lock()
	c.in.Write(b[:n])
	c.mu.Unlock()

	return n, err
}

func (c *recordedConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	c.out.Write(b)
	c.mu.Unlock()

	return c.Conn.Write(b)
}

func (c *recordedConn) bytes() (in, out []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()

	return bytes.Clone(c.in.Bytes()), bytes.Clone(c.out.Bytes())
}

type recordingListener struct {
	net.Listener
	r *recording
}

func (l recordingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}

	rc := &recordedConn{Conn: c}

	l.r.mu.Lock()
	l.r.conns = append(l.r.conns, rc)
	l.r.mu.Unlock()

	return rc, nil
}

const (
	recordChangeCipherSpec = 20
	recordHandshake        = 22
	handshakeClientHello   = 1
	handshakeServerHello   = 2
	handshakeClientKeyExch = 16
)

func handshakeMessages(t *testing.T, raw []byte) map[byte][]byte {
	t.Helper()

	var hs []byte

	for len(raw) >= 5 && raw[0] != recordChangeCipherSpec {
		n := int(raw[3])<<8 | int(raw[4])
		if len(raw) < 5+n {
			t.Fatal("truncated TLS record")
		}

		if raw[0] == recordHandshake {
			hs = append(hs, raw[5:5+n]...)
		}

		raw = raw[5+n:]
	}

	out := map[byte][]byte{}

	for len(hs) >= 4 {
		n := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
		if len(hs) < 4+n {
			t.Fatal("truncated TLS handshake message")
		}

		if _, ok := out[hs[0]]; !ok {
			out[hs[0]] = hs[4 : 4+n]
		}

		hs = hs[4+n:]
	}

	return out
}

func helloSessionID(t *testing.T, body []byte) []byte {
	t.Helper()

	if len(body) < 35 || len(body) < 35+int(body[34]) {
		t.Fatal("truncated hello")
	}

	return body[35 : 35+int(body[34])]
}

func clientKey(t *testing.T, body []byte) []byte {
	t.Helper()

	if len(body) < 1 || len(body) < 1+int(body[0]) {
		t.Fatal("truncated ClientKeyExchange")
	}

	return body[1 : 1+int(body[0])]
}

func read(t *testing.T, path string) []byte {
	t.Helper()

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	return b
}

func store(t *testing.T) *pki.Store {
	t.Helper()

	s := pki.NewStore()
	if _, err := s.LoadFile(pkiData + "variant_o/CERT_CI_SIG_NIST.pem"); err != nil {
		t.Fatal(err)
	}

	return s
}

func dpTLS(t *testing.T) tls.Certificate {
	t.Helper()

	ci, err := pki.ParseCertificate(read(t, pkiData+"variant_o/CERT_CI_SIG_NIST.der"))
	if err != nil {
		t.Fatal(err)
	}

	ciKey, err := signer.LoadFile(pkiData + "variant_o/SK_CI_SIG_NIST.pem")
	if err != nil {
		t.Fatal(err)
	}

	set, err := labpki.Mint(labpki.Request{
		FQDN: smdpAddress, Organization: "Ella Test", SMDPOID: labpki.DefaultSMDPOID, NotBefore: testNow.Add(-time.Hour),
		NotAfter: testNow.AddDate(0, 0, 30), CI: ci, CIKey: ciKey,
	})
	if err != nil {
		t.Fatal(err)
	}

	return tls.Certificate{Certificate: [][]byte{set.DPTLS.Certificate.Raw}, PrivateKey: set.DPTLS.Key, Leaf: set.DPTLS.Certificate}
}

func smdsCert(t *testing.T, certPath, keyPath string) tls.Certificate {
	t.Helper()

	block, rest := pem.Decode(read(t, keyPath))
	for block != nil && block.Type == "EC PARAMETERS" {
		block, rest = pem.Decode(rest)
	}

	if block == nil {
		t.Fatalf("%s: no PEM key", keyPath)
	}

	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		key, err = x509.ParseECPrivateKey(block.Bytes)
	}

	if err != nil {
		t.Fatal(err)
	}

	return tls.Certificate{Certificate: [][]byte{read(t, certPath)}, PrivateKey: key}
}

func validSMDSCert(t *testing.T) tls.Certificate {
	t.Helper()

	return smdsCert(t, pkiData+"variant_o/CERT_S_SM_DS_VARO_TLS_NIST.der", pkiData+"variant_o/SK_S_SM_DS_TLS_NIST.pem")
}

func startSMDS(t *testing.T, s *stub, cert tls.Certificate, edit func(*tls.Config)) string {
	t.Helper()

	return startRecordedSMDS(t, s, cert, edit, nil)
}

func startRecordedSMDS(t *testing.T, s *stub, cert tls.Certificate, edit func(*tls.Config), r *recording) string {
	t.Helper()

	srv := httptest.NewUnstartedServer(s)
	if r != nil {
		srv.Listener = recordingListener{Listener: srv.Listener, r: r}
	}

	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS12}

	if edit != nil {
		edit(srv.TLS)
	}

	srv.StartTLS()
	t.Cleanup(srv.Close)

	return srv.Listener.Addr().String()
}

func client(t *testing.T, addr string) *es12.Client {
	t.Helper()

	return &es12.Client{
		Certificate: dpTLS(t), CIs: store(t), RSPServerAddress: smdpAddress, RequesterID: labpki.DefaultSMDPOID.String(),
		Now: func() time.Time { return testNow }, Metrics: es12.NewMetrics(),
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
	}
}

// SGP.23 v1.16 section 4.3.20.1
func TestRegisterEventNominal(t *testing.T) {
	s := &stub{}

	var (
		mu     sync.Mutex
		hellos []*tls.ClientHelloInfo
	)

	c := client(t, startSMDS(t, s, validSMDSCert(t), func(cfg *tls.Config) {
		cfg.MaxVersion = tls.VersionTLS12
		cfg.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			mu.Lock()

			hellos = append(hellos, h)
			mu.Unlock()

			return nil, nil
		}
	}))

	if err := c.RegisterEvent(t.Context(), smdsAddress, testEID, "MID-1"); err != nil {
		t.Fatal(err)
	}

	if err := c.DeleteEvent(t.Context(), smdsAddress, testEID, "MID-1"); err != nil {
		t.Fatal(err)
	}

	if s.paths[0] != "/gsma/rsp2/es12/registerEvent" || s.paths[1] != "/gsma/rsp2/es12/deleteEvent" {
		t.Fatalf("paths = %v", s.paths)
	}

	reg := s.requests[0]
	header, _ := reg["header"].(map[string]any)

	if reg["eid"] != testEID || reg["rspServerAddress"] != smdpAddress || reg["eventId"] != "MID-1" || reg["forwardingIndicator"] != true ||
		header["functionRequesterIdentifier"] != labpki.DefaultSMDPOID.String() || header["functionCallIdentifier"] == "" {
		t.Fatalf("registerEvent = %v", reg)
	}

	del := s.requests[1]
	if del["eid"] != testEID || del["eventId"] != "MID-1" || len(del) != 3 {
		t.Fatalf("deleteEvent = %v", del)
	}

	if h := s.headers[0]; h.Get("X-Admin-Protocol") != "gsma/rsp/v2.7.0" || h.Get("Content-Type") != "application/json" {
		t.Fatalf("headers = %v", h)
	}

	for _, h := range hellos {
		if !slices.Contains(h.CipherSuites, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256) ||
			!slices.Contains(h.SignatureSchemes, tls.ECDSAWithP256AndSHA256) {
			t.Fatalf("client hello: suites %v, signature schemes %v", h.CipherSuites, h.SignatureSchemes)
		}
	}

	for _, st := range s.states {
		if st.Version != tls.VersionTLS12 || st.CipherSuite != tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 {
			t.Fatalf("version %x, cipher suite %s", st.Version, tls.CipherSuiteName(st.CipherSuite))
		}

		if len(st.PeerCertificates) == 0 {
			t.Fatal("no client certificate")
		}

		if _, err := store(t).VerifyServerCertificate(st.PeerCertificates[0].Raw, pki.RoleDPTLS, testNow); err != nil {
			t.Fatalf("client certificate: %v", err)
		}
	}
}

// SGP.23 v1.16 section 4.3.20.1
func TestNoSessionReuse(t *testing.T) {
	s := &stub{}
	r := &recording{}
	c := client(t, startRecordedSMDS(t, s, validSMDSCert(t), func(cfg *tls.Config) { cfg.MaxVersion = tls.VersionTLS12 }, r))

	for range 2 {
		if err := c.RegisterEvent(t.Context(), smdsAddress, testEID, "MID-1"); err != nil {
			t.Fatal(err)
		}
	}

	if len(r.conns) != 2 {
		t.Fatalf("%d connections", len(r.conns))
	}

	if s.states[1].DidResume {
		t.Fatal("the second connection resumed the first TLS session")
	}

	in1, out1 := r.conns[0].bytes()
	in2, _ := r.conns[1].bytes()
	first, second := handshakeMessages(t, in1), handshakeMessages(t, in2)

	if sid := helloSessionID(t, handshakeMessages(t, out1)[handshakeServerHello]); len(sid) > 0 &&
		bytes.Equal(helloSessionID(t, second[handshakeClientHello]), sid) {
		t.Fatal("the second client hello reused the session_id of the first session")
	}

	k1, k2 := clientKey(t, first[handshakeClientKeyExch]), clientKey(t, second[handshakeClientKeyExch])
	if len(k1) == 0 || bytes.Equal(k1, k2) {
		t.Fatal("the client reused its ephemeral key")
	}
}

// SGP.22 v2.7 section 2.6.6
func TestNoCBCSuite(t *testing.T) {
	c := client(t, startSMDS(t, &stub{}, validSMDSCert(t), func(c *tls.Config) {
		c.MaxVersion = tls.VersionTLS12
		c.CipherSuites = []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256}
	}))

	if err := c.RegisterEvent(t.Context(), smdsAddress, testEID, "MID-1"); !errors.Is(err, es12.ErrUnreachable) {
		t.Fatalf("RegisterEvent = %v", err)
	}
}

// SGP.23 v1.16 section 4.3.20.1
func TestInvalidServers(t *testing.T) {
	valid := pkiData + "variant_o/SK_S_SM_DS_TLS_NIST.pem"

	for name, tc := range map[string]struct {
		cert, key string
		edit      func(*tls.Config)
		address   string
	}{
		"TLS 1.1": {cert: "variant_o/CERT_S_SM_DS_VARO_TLS_NIST.der", edit: func(c *tls.Config) {
			c.MinVersion, c.MaxVersion = tls.VersionTLS11, tls.VersionTLS11
		}},
		"invalid signature":          {cert: "invalid/CERT_S_SM_DS_TLS_INV_SIGN_NIST_VARO.der"},
		"expired":                    {cert: "invalid/CERT_S_SM_DS_TLS_EXPIRED_VARO.der"},
		"critical extension not set": {cert: "invalid/CERT_S_SM_DS_TLS_INV_CRITICAL_EXT_VARO.der"},
		"invalid key usage":          {cert: "invalid/CERT_S_SM_DS_TLS_INV_KEY_USAGE_VARO.der"},
		"invalid ext key usage":      {cert: "invalid/CERT_S_SM_DS_TLS_INV_EXT_KEY_USAGE_VARO.der"},
		"invalid policy":             {cert: "invalid/CERT_S_SM_DS_TLS_INV_CERT_POL_VARO.der"},
		"invalid curve":              {cert: "invalid/CERT_S_SM_DS_TLS_INV_CURVE_VARO.der", key: pkiData + "invalid/SK_S_SM_DS_TLS_NIST_P384.pem"},
		"other host":                 {cert: "variant_o/CERT_S_SM_DS_VARO_TLS_NIST.der", address: "other.example.com"},
	} {
		t.Run(name, func(t *testing.T) {
			key := tc.key
			if key == "" {
				key = valid
			}

			s := &stub{}
			c := client(t, startSMDS(t, s, smdsCert(t, pkiData+tc.cert, key), tc.edit))

			address := tc.address
			if address == "" {
				address = smdsAddress
			}

			if err := c.RegisterEvent(t.Context(), address, testEID, "MID-1"); !errors.Is(err, es12.ErrUnreachable) {
				t.Fatalf("RegisterEvent = %v", err)
			}

			if len(s.requests) != 0 {
				t.Fatal("the request reached the SM-DS")
			}
		})
	}
}

// SGP.22 v2.5 section 5.9.1
func TestRegisterEventRefused(t *testing.T) {
	s := &stub{answer: `{"header":{"functionExecutionStatus":{"status":"Failed","statusCodeData":{"subjectCode":"8.1.1","reasonCode":"3.3","message":"exists"}}}}`}
	c := client(t, startSMDS(t, s, validSMDSCert(t), nil))

	err := c.RegisterEvent(t.Context(), smdsAddress, testEID, "MID-1")

	var f *es12.Failure
	if !errors.As(err, &f) || f.Subject != "8.1.1" || f.Reason != "3.3" {
		t.Fatalf("RegisterEvent = %v", err)
	}
}

func TestUnreachable(t *testing.T) {
	var lc net.ListenConfig

	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	addr := ln.Addr().String()
	_ = ln.Close()

	c := client(t, addr)
	c.Timeout = time.Second

	if err := c.RegisterEvent(t.Context(), smdsAddress, testEID, "MID-1"); !errors.Is(err, es12.ErrUnreachable) {
		t.Fatalf("RegisterEvent = %v", err)
	}
}

type revokeAll struct{}

func (revokeAll) CheckRevocation(cert, _ *x509.Certificate, _ time.Time) error {
	if cert.IsCA {
		return nil
	}

	return pki.ErrRevoked
}

// SGP.22 v2.5 section 2.7
// SGP.22 v2.5 section 4.6.1
func TestRevokedServer(t *testing.T) {
	s := &stub{}
	c := client(t, startSMDS(t, s, validSMDSCert(t), nil))
	c.CIs.SetRevocationChecker(revokeAll{})

	if err := c.RegisterEvent(t.Context(), smdsAddress, testEID, "MID-1"); !errors.Is(err, es12.ErrUnreachable) ||
		!errors.Is(err, pki.ErrRevoked) {
		t.Fatalf("RegisterEvent = %v", err)
	}

	if len(s.requests) != 0 {
		t.Fatal("the request reached the SM-DS")
	}
}

// SGP.02 v4.2 section 5.1.6
// SGP.22 v2.5 section 6.5.1.4
func TestExecutedWithWarning(t *testing.T) {
	s := &stub{answer: `{"header":{"functionExecutionStatus":{"status":"Executed-WithWarning","statusCodeData":{"subjectCode":"8.1","reasonCode":"1.1","message":"note"}}}}`}
	c := client(t, startSMDS(t, s, validSMDSCert(t), nil))

	var logs bytes.Buffer

	c.Logger = slog.New(slog.NewTextHandler(&logs, nil))

	if err := c.RegisterEvent(t.Context(), smdsAddress, testEID, "MID-1"); err != nil {
		t.Fatalf("RegisterEvent = %v", err)
	}

	if !strings.Contains(logs.String(), "warning") || !strings.Contains(logs.String(), "subject=8.1") {
		t.Fatalf("logs = %s", logs.String())
	}
}

func TestHTTPErrorIsAFailure(t *testing.T) {
	for name, s := range map[string]*stub{
		"server error": {status: http.StatusInternalServerError},
		"redirect":     {status: http.StatusTemporaryRedirect, location: "http://127.0.0.1:1/elsewhere"},
	} {
		t.Run(name, func(t *testing.T) {
			c := client(t, startSMDS(t, s, validSMDSCert(t), nil))

			err := c.RegisterEvent(t.Context(), smdsAddress, testEID, "MID-1")

			var f *es12.Failure
			if !errors.As(err, &f) || errors.Is(err, es12.ErrUnreachable) || !strings.HasPrefix(f.Message, "HTTP status 3") &&
				!strings.HasPrefix(f.Message, "HTTP status 5") {
				t.Fatalf("RegisterEvent = %v", err)
			}

			if len(s.requests) != 1 {
				t.Fatalf("%d requests", len(s.requests))
			}
		})
	}
}

func TestLongMessageIsTruncated(t *testing.T) {
	s := &stub{answer: `{"header":{"functionExecutionStatus":{"status":"Failed","statusCodeData":{"subjectCode":"8.1","reasonCode":"1.1","message":"` +
		strings.Repeat("x", 4096) + `"}}}}`}
	c := client(t, startSMDS(t, s, validSMDSCert(t), nil))

	var f *es12.Failure
	if err := c.RegisterEvent(t.Context(), smdsAddress, testEID, "MID-1"); !errors.As(err, &f) || len(f.Message) != 256 {
		t.Fatalf("RegisterEvent = %v", err)
	}
}

func TestMetrics(t *testing.T) {
	ok := client(t, startSMDS(t, &stub{}, validSMDSCert(t), nil))
	m := ok.Metrics

	failing := client(t, startSMDS(t, &stub{status: http.StatusInternalServerError}, validSMDSCert(t), nil))
	failing.Metrics = m

	release := make(chan struct{})
	hang := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	hang.TLS = &tls.Config{Certificates: []tls.Certificate{validSMDSCert(t)}, ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS12}
	hang.StartTLS()
	t.Cleanup(hang.Close)
	t.Cleanup(func() { close(release) })

	slow := client(t, hang.Listener.Addr().String())
	slow.Metrics, slow.Timeout = m, 200*time.Millisecond

	var lc net.ListenConfig

	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	closed := ln.Addr().String()
	_ = ln.Close()

	down := client(t, closed)
	down.Metrics = m

	_ = ok.RegisterEvent(t.Context(), smdsAddress, testEID, "MID-1")
	_ = failing.DeleteEvent(t.Context(), smdsAddress, testEID, "MID-1")
	_ = slow.RegisterEvent(t.Context(), smdsAddress, testEID, "MID-1")
	_ = down.RegisterEvent(t.Context(), smdsAddress, testEID, "MID-1")

	want := `
# HELP ellaesim_es12_requests_total ES12 requests to SM-DSs, by function and result: success, failure, unreachable or timeout.
# TYPE ellaesim_es12_requests_total counter
ellaesim_es12_requests_total{function="deleteEvent",result="failure"} 1
ellaesim_es12_requests_total{function="deleteEvent",result="success"} 0
ellaesim_es12_requests_total{function="deleteEvent",result="timeout"} 0
ellaesim_es12_requests_total{function="deleteEvent",result="unreachable"} 0
ellaesim_es12_requests_total{function="registerEvent",result="failure"} 0
ellaesim_es12_requests_total{function="registerEvent",result="success"} 1
ellaesim_es12_requests_total{function="registerEvent",result="timeout"} 1
ellaesim_es12_requests_total{function="registerEvent",result="unreachable"} 1
`
	if err := testutil.CollectAndCompare(m.Collectors()[0], strings.NewReader(want)); err != nil {
		t.Fatal(err)
	}

	if n := testutil.CollectAndCount(m.Collectors()[1]); n != 2 {
		t.Fatalf("%d duration series", n)
	}
}
