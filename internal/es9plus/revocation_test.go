package es9plus_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ellanetworks/esim/internal/es9plus"
	"github.com/ellanetworks/esim/internal/labpki"
	"github.com/ellanetworks/esim/internal/pki"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
	"github.com/ellanetworks/esim/internal/signer"
)

const (
	crl1URL = "http://ci.test.example.com/CRL-1.crl"
	crl2URL = "http://ci.test.example.com/CRL-2.crl"
)

func (e *env) crl(url string, nextUpdate time.Time, revoked ...*big.Int) []byte {
	e.t.Helper()

	key, err := signer.LoadFile(pkiData + "SK_CI_SIG_NIST.pem")
	if err != nil {
		e.t.Fatal(err)
	}

	now := e.clock.Now()
	tmpl := pki.CRLTemplate{URLs: []string{url}, Number: big.NewInt(1), ThisUpdate: now.Add(-time.Hour), NextUpdate: nextUpdate}

	for _, serial := range revoked {
		tmpl.Revoked = append(tmpl.Revoked, x509.RevocationListEntry{SerialNumber: serial, RevocationTime: now.Add(-time.Hour)})
	}

	der, err := pki.CreateCRL(tmpl, e.ci, key)
	if err != nil {
		e.t.Fatal(err)
	}

	return der
}

func (e *env) checkRevocation(crls ...[]byte) {
	e.t.Helper()

	dir := e.t.TempDir()

	var files []string

	for i, der := range crls {
		path := filepath.Join(dir, string(rune('a'+i))+".crl")
		if err := os.WriteFile(path, der, 0o600); err != nil {
			e.t.Fatal(err)
		}

		files = append(files, path)
	}

	checker, err := pki.NewCRLChecker(e.store, files, slog.New(slog.DiscardHandler))
	if err != nil {
		e.t.Fatal(err)
	}

	e.store.SetRevocationChecker(checker)
}

func eumCertificate(t *testing.T) *x509.Certificate {
	t.Helper()

	cert, err := x509.ParseCertificate(read(t, pkiData+"CERT_EUM_SIG_NIST.der"))
	if err != nil {
		t.Fatal(err)
	}

	return cert
}

func TestRevocation(t *testing.T) {
	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			t.Run("nothing revoked", func(t *testing.T) {
				e := newEnv(t, options{})
				year := e.clock.Now().AddDate(1, 0, 0)
				e.checkRevocation(e.crl(crl1URL, year), e.crl(crl2URL, year))

				if _, f, err := e.lpa(b.binding).Download(t.Context(), e.order("", ""), ""); err != nil || f != nil {
					t.Fatalf("download: %v %v", f, err)
				}
			})

			t.Run("EUM revoked", func(t *testing.T) {
				e := newEnv(t, options{})
				year := e.clock.Now().AddDate(1, 0, 0)
				e.checkRevocation(e.crl(crl1URL, year), e.crl(crl2URL, year, eumCertificate(t).SerialNumber))

				_, f, err := e.lpa(b.binding).Download(t.Context(), e.order("", ""), "")
				expectFailure(t, b.binding, f, err, "8.1.2", "6.1", rspasn1.AuthenticateClientErrorEUMCertificateInvalid)
			})

			t.Run("EUM CRL past nextUpdate", func(t *testing.T) {
				e := newEnv(t, options{})
				e.checkRevocation(e.crl(crl1URL, e.clock.Now().AddDate(1, 0, 0)), e.crl(crl2URL, e.clock.Now().Add(time.Hour)))
				e.clock.Advance(2 * time.Hour)

				_, f, err := e.lpa(b.binding).Download(t.Context(), e.order("", ""), "")
				expectFailure(t, b.binding, f, err, "8.1.2", "6.1", rspasn1.AuthenticateClientErrorEUMCertificateInvalid)
			})

			t.Run("CI revoked", func(t *testing.T) {
				e := newEnv(t, options{})
				year := e.clock.Now().AddDate(1, 0, 0)
				e.checkRevocation(e.crl(crl1URL, year, e.ci.SerialNumber), e.crl(crl2URL, year))

				_, f, err := e.lpa(b.binding).Download(t.Context(), e.order("", ""), "")
				expectFailure(t, b.binding, f, err, "8.8.4", "3.7", rspasn1.InitiateAuthenticationErrorCIPKNotSupported)
			})

			t.Run("DPauth revoked", func(t *testing.T) {
				e := newEnv(t, options{})
				year := e.clock.Now().AddDate(1, 0, 0)
				serial := e.creds.DPAuth.Certificate.SerialNumber
				e.checkRevocation(e.crl(crl1URL, year, serial), e.crl(crl2URL, year, serial))

				_, f, err := e.lpa(b.binding).Download(t.Context(), e.order("", ""), "")
				expectFailure(t, b.binding, f, err, "8.8.4", "3.7", rspasn1.InitiateAuthenticationErrorCIPKNotSupported)
			})

			t.Run("DPpb revoked during the session", func(t *testing.T) {
				e := newEnv(t, options{})
				year := e.clock.Now().AddDate(1, 0, 0)
				l := e.lpa(b.binding)

				s, f, err := l.InitiateAuthentication(t.Context(), smdpAddress)
				if err != nil || f != nil {
					t.Fatalf("InitiateAuthentication: %v %v", f, err)
				}

				serial := e.creds.DPPb.Certificate.SerialNumber
				e.checkRevocation(e.crl(crl1URL, year, serial), e.crl(crl2URL, year, serial))
				e.order("", "")

				f, err = l.AuthenticateClient(t.Context(), s, "ABCDE-12345-FGHIJ-67890")
				expectFailure(t, b.binding, f, err, "8.8.4", "3.7", rspasn1.AuthenticateClientErrorUndefined)
			})
		})
	}
}

func TestExpiredOwnCertificate(t *testing.T) {
	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			e := newEnv(t, options{})
			code := e.order("", "")
			e.clock.Advance(31 * 24 * time.Hour)

			_, f, err := e.lpa(b.binding).Download(t.Context(), code, "")
			expectFailure(t, b.binding, f, err, "8.8.4", "3.7", rspasn1.InitiateAuthenticationErrorCIPKNotSupported)
		})
	}
}

func tlsServer(t *testing.T, now func() time.Time) (*httptest.Server, *x509.CertPool) {
	t.Helper()

	ci, err := pki.ParseCertificate(read(t, pkiData+"CERT_CI_SIG_NIST.der"))
	if err != nil {
		t.Fatal(err)
	}

	ciKey, err := signer.LoadFile(pkiData + "SK_CI_SIG_NIST.pem")
	if err != nil {
		t.Fatal(err)
	}

	start := time.Now()

	set, err := labpki.Mint(labpki.Request{
		FQDN: smdpAddress, Organization: "Ella Test", SMDPOID: labpki.DefaultSMDPOID, NotBefore: start.Add(-time.Hour),
		NotAfter: start.AddDate(0, 0, 30), CI: ci, CIKey: ciKey,
	})
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	if err := set.Write(dir, false); err != nil {
		t.Fatal(err)
	}

	creds, err := es9plus.LoadCredentials([]string{pkiData + "CERT_CI_SIG_NIST.pem"},
		es9plus.KeyPair{Certificate: filepath.Join(dir, "dpauth.pem"), Key: filepath.Join(dir, "dpauth.key")},
		es9plus.KeyPair{Certificate: filepath.Join(dir, "dppb.pem"), Key: filepath.Join(dir, "dppb.key")}, start)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = creds.Close() })

	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "dptls.pem"), filepath.Join(dir, "dptls.key"))
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = creds.ServerTLS(cert, now)
	srv.Config.ErrorLog = nil
	srv.StartTLS()
	t.Cleanup(srv.Close)

	pool := x509.NewCertPool()
	pool.AddCert(ci)

	return srv, pool
}

func dial(t *testing.T, srv *httptest.Server, pool *x509.CertPool) error {
	t.Helper()

	cfg := &tls.Config{RootCAs: pool, ServerName: smdpAddress, MinVersion: tls.VersionTLS12}

	conn, err := (&tls.Dialer{Config: cfg}).DialContext(t.Context(), "tcp", strings.TrimPrefix(srv.URL, "https://"))
	if err == nil {
		_ = conn.Close()
	}

	return err
}

func TestTLSRefusedWithExpiredCertificate(t *testing.T) {
	c := &clock{t: time.Now()}
	srv, pool := tlsServer(t, c.Now)

	if err := dial(t, srv, pool); err != nil {
		t.Fatalf("valid certificate: %v", err)
	}

	c.Advance(31 * 24 * time.Hour)

	if err := dial(t, srv, pool); err == nil {
		t.Fatal("handshake with an expired CERT.DP.TLS")
	}
}

func TestTLS12SignatureAlgorithm(t *testing.T) {
	cfg := es9plus.TLSConfig(tls.Certificate{})
	if got := cfg.Certificates[0].SupportedSignatureAlgorithms; len(got) != 1 || got[0] != tls.ECDSAWithP256AndSHA256 {
		t.Fatalf("SupportedSignatureAlgorithms = %v", got)
	}

	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not found")
	}

	srv, _ := tlsServer(t, time.Now)

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, openssl, "s_client", "-connect", strings.TrimPrefix(srv.URL, "https://"), "-tls1_2", // #nosec G204
		"-sigalgs", "ECDSA+SHA384:ECDSA+SHA512:ECDSA+SHA256", "-servername", smdpAddress)
	cmd.Stdin = strings.NewReader("")

	out, err := cmd.CombinedOutput()
	if err != nil && !errors.Is(err, context.DeadlineExceeded) && !strings.Contains(string(out), "Peer signature type") {
		t.Fatalf("openssl: %v: %s", err, out)
	}

	if !strings.Contains(string(out), "Peer signature type: ecdsa_secp256r1_sha256") &&
		!strings.Contains(string(out), "Peer signature type: ECDSA") {
		t.Fatalf("server signature:\n%s", out)
	}

	if strings.Contains(string(out), "SHA384") || strings.Contains(string(out), "SHA512") {
		t.Fatalf("server signed with SHA-384 or SHA-512:\n%s", out)
	}
}
