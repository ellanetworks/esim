package es12_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/ellanetworks/esim/internal/es12"
	"github.com/ellanetworks/esim/internal/labpki"
	"github.com/ellanetworks/esim/internal/pki"
	"github.com/ellanetworks/esim/internal/signer"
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

	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, answer)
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

	srv := httptest.NewUnstartedServer(s)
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
	c := client(t, startSMDS(t, s, validSMDSCert(t), nil))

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

	for _, st := range s.states {
		if st.CipherSuite != tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 && st.Version != tls.VersionTLS13 {
			t.Fatalf("cipher suite = %s", tls.CipherSuiteName(st.CipherSuite))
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
	c := client(t, startSMDS(t, s, validSMDSCert(t), nil))

	for range 2 {
		if err := c.RegisterEvent(t.Context(), smdsAddress, testEID, "MID-1"); err != nil {
			t.Fatal(err)
		}
	}

	if s.states[1].DidResume {
		t.Fatal("the second connection resumed the first TLS session")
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
		"invalid signature":     {cert: "invalid/CERT_S_SM_DS_TLS_INV_SIGN_NIST_VARO.der"},
		"expired":               {cert: "invalid/CERT_S_SM_DS_TLS_EXPIRED_VARO.der"},
		"no extended key usage": {cert: "invalid/CERT_S_SM_DS_TLS_INV_CRITICAL_EXT_VARO.der"},
		"invalid key usage":     {cert: "invalid/CERT_S_SM_DS_TLS_INV_KEY_USAGE_VARO.der"},
		"invalid ext key usage": {cert: "invalid/CERT_S_SM_DS_TLS_INV_EXT_KEY_USAGE_VARO.der"},
		"invalid policy":        {cert: "invalid/CERT_S_SM_DS_TLS_INV_CERT_POL_VARO.der"},
		"invalid curve":         {cert: "invalid/CERT_S_SM_DS_TLS_INV_CURVE_VARO.der", key: pkiData + "invalid/SK_S_SM_DS_TLS_NIST_P384.pem"},
		"other host":            {cert: "variant_o/CERT_S_SM_DS_VARO_TLS_NIST.der", address: "other.example.com"},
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
