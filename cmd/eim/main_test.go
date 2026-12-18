package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ellanetworks/esim/internal/config"
	"github.com/ellanetworks/esim/internal/eim/esipa"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
	"github.com/ellanetworks/esim/internal/signer"
)

const ciCert = "../../internal/pki/testdata/variant_o/CERT_CI_SIG_NIST.pem"

func writeKey(t *testing.T, dir string) string {
	t.Helper()

	path := filepath.Join(dir, "eim.key")

	var stdout, stderr bytes.Buffer
	if err := run([]string{"keys", "generate", "-out", path}, &stdout, &stderr); err != nil {
		t.Fatal(err, stderr.String())
	}

	return path
}

func writeTLS(t *testing.T, dir string) (string, string) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "eim.example.com"}, DNSNames: []string{"eim.example.com"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}

	certPath, keyPath := filepath.Join(dir, "esipa.crt"), filepath.Join(dir, "esipa.key")

	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	return certPath, keyPath
}

func freePort(t *testing.T) int {
	t.Helper()

	var lc net.ListenConfig

	l, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()

	return l.Addr().(*net.TCPAddr).Port
}

func TestStartRejectsNonP256ESipaKey(t *testing.T) {
	t.Parallel()

	path, cert := writeConfig(t, freePort(t), freePort(t))

	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(filepath.Dir(cert), "esipa.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	if err := run([]string{"start", "-config", path}, &stdout, &stderr); err == nil || !strings.Contains(err.Error(), "ESipa TLS certificate") {
		t.Fatalf("start with a P-384 ESipa key = %v", err)
	}
}

func writeConfig(t *testing.T, apiPort, esipaPort int) (string, string) {
	t.Helper()

	dir := t.TempDir()
	key := writeKey(t, dir)
	cert, tlsKey := writeTLS(t, dir)
	path := filepath.Join(dir, "eim.yaml")

	ci, err := filepath.Abs(ciCert)
	if err != nil {
		t.Fatal(err)
	}

	yaml := fmt.Sprintf(`db:
  path: %s
encryption:
  key:
    file:
      path: %s
api:
  address: 127.0.0.1
  port: %d
eim:
  id: eim.example.com
esipa:
  address: 127.0.0.1
  port: %d
  tls:
    cert: %s
    key: %s
signing:
  file:
    path: %s
trust:
  ci_certificates: [%s]
`, filepath.Join(dir, "eim.db"), filepath.Join(dir, "encryption.key"), apiPort, esipaPort, cert, tlsKey, key, ci)

	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}

	return path, cert
}

func TestUsage(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer

	for _, args := range [][]string{nil, {"keys"}, {"config-data"}, {"unknown"}} {
		if err := run(args, &stdout, &stderr); !errors.Is(err, errUsage) {
			t.Errorf("%v: %v", args, err)
		}
	}
}

func TestKeysGenerate(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := writeKey(t, dir)

	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, %v", info.Mode(), err)
	}

	s, err := signer.LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := signer.P256PublicKey(s.Public()); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	if err := run([]string{"keys", "generate", "-out", path}, &stdout, &stderr); err == nil {
		t.Fatal("overwrote an existing key without -force")
	}

	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}

	if err := run([]string{"keys", "generate", "-out", path, "-force"}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}

	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode after -force %v, %v", info.Mode(), err)
	}

	if err := run([]string{"keys", "generate"}, &stdout, &stderr); err == nil {
		t.Fatal("keys generate without -out")
	}
}

func TestConfigDataExport(t *testing.T) {
	t.Parallel()

	path, cert := writeConfig(t, 6000, 6001)

	cfg, err := config.LoadEIM(path)
	if err != nil {
		t.Fatal(err)
	}

	key, err := signer.LoadFile(cfg.Signing.File.Path)
	if err != nil {
		t.Fatal(err)
	}

	spki, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	if err := run([]string{"config-data", "export", "-config", path, "-association-token", "-trusted-tls-certificate", cert},
		&stdout, &stderr); err != nil {
		t.Fatal(err, stderr.String())
	}

	der, err := hex.DecodeString(strings.TrimSpace(stdout.String()))
	if err != nil {
		t.Fatal(err)
	}

	data, err := rspasn1.DecodeEimConfigurationData(der)
	if err != nil {
		t.Fatal(err)
	}

	switch {
	case data.EimID != "eim.example.com" || data.EimFQDN != nil || *data.EimIDType != rspasn1.EimIDTypeFQDN:
		t.Fatalf("identity %+v", data)
	case *data.CounterValue != 0 || *data.AssociationToken != rspasn1.RequestAssociationToken:
		t.Fatalf("counter %d, token %d", *data.CounterValue, *data.AssociationToken)
	case !bytes.Equal(data.EimPublicKey, spki) || data.TrustedCertificateTLS == nil:
		t.Fatal("eimPublicKey or trustedCertificateTls")
	case data.EimSupportedProtocol == nil || data.EimSupportedProtocol.At(rspasn1.EimRetrieveHTTPS) != 1:
		t.Fatalf("eimSupportedProtocol %+v", data.EimSupportedProtocol)
	case !data.IndirectProfileDownload:
		t.Fatal("indirectProfileDownload is not set")
	}

	out := filepath.Join(t.TempDir(), "request.der")
	if err := run([]string{"config-data", "export", "-config", path, "-format", "der", "-add-initial-eim-request", "-out", out},
		&stdout, &stderr); err != nil {
		t.Fatal(err)
	}

	if _, err := rspasn1.DecodeAddInitialEimRequest(read(t, out)); err != nil {
		t.Fatal(err)
	}

	if err := run([]string{"config-data", "export", "-config", path, "-format", "pem"}, &stdout, &stderr); err == nil {
		t.Fatal("accepted -format pem")
	}

	if err := run([]string{"config-data", "export", "-config", path, "-counter-value", "8388607"}, &stdout, &stderr); err == nil {
		t.Fatal("accepted a counter value that leaves no package to sign")
	}

	if err := run([]string{"config-data", "export", "-config", path, "extra"}, &stdout, &stderr); err == nil {
		t.Fatal("accepted an extra argument")
	}
}

func read(t *testing.T, path string) []byte {
	t.Helper()

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	return b
}

func TestStart(t *testing.T) {
	t.Parallel()

	apiPort, esipaPort := freePort(t), freePort(t)
	path, _ := writeConfig(t, apiPort, esipaPort)

	cfg, err := config.LoadEIM(path)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)

	go func() { done <- start(ctx, cfg, slog.New(slog.DiscardHandler)) }()

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec

	var resp *http.Response

	for range 100 {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("https://127.0.0.1:%d%s", esipaPort, esipa.PathASN1), nil)
		req.Header.Set("Content-Type", esipa.ContentTypeASN1)

		if resp, err = client.Do(req); err == nil {
			break
		}

		time.Sleep(20 * time.Millisecond)
	}

	if err != nil {
		t.Fatal(err)
	}

	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest || resp.Header.Get("X-Admin-Protocol") != esipa.AdminProtocol {
		t.Fatalf("ESipa: HTTP %d", resp.StatusCode)
	}

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/api/v1/status", apiPort), nil)

	status, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}

	_ = status.Body.Close()

	if status.StatusCode != http.StatusOK {
		t.Fatalf("API status: HTTP %d", status.StatusCode)
	}

	cancel()

	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
