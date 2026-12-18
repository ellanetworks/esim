package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"flag"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ellanetworks/esim/internal/config"
	"github.com/ellanetworks/esim/internal/labpki"
)

const (
	testdata = "../../internal/pki/testdata/variant_o/"
	ciCert   = testdata + "CERT_CI_SIG_NIST.pem"
	ciKey    = testdata + "SK_CI_SIG_NIST.pem"
	fqdn     = "smdp.lab.example"
)

func runLabCerts(t *testing.T, args ...string) (string, error) {
	t.Helper()

	var stdout, stderr bytes.Buffer

	err := labCerts(args, &stdout, &stderr)

	return stdout.String(), err
}

func mintLab(t *testing.T, extra ...string) string {
	t.Helper()

	dir := t.TempDir()

	if _, err := runLabCerts(t, append([]string{"-fqdn", fqdn, "-ci-cert", ciCert, "-ci-key", ciKey, "-out", dir}, extra...)...); err != nil {
		t.Fatal(err)
	}

	return dir
}

func TestLabCerts(t *testing.T) {
	dir := t.TempDir()

	out, err := runLabCerts(t, "-fqdn", fqdn, "-ci-cert", ciCert, "-ci-key", ciKey, "-out", dir, "-days", "30",
		"-crl-url", "http://crl.lab.example/ci.crl")
	if err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"dpauth", "dppb", "dptls"} {
		if !strings.Contains(out, filepath.Join(dir, name+".key")) {
			t.Errorf("output does not name %s: %s", name, out)
		}

		info, err := os.Stat(filepath.Join(dir, name+".key"))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s.key mode %v, %v", name, info.Mode(), err)
		}
	}

	if _, err := loadES9Plus(es9Config(dir, fqdn, "dptls")); err != nil {
		t.Fatalf("loadES9Plus with lab certificates: %v", err)
	}

	_, err = runLabCerts(t, "-fqdn", fqdn, "-ci-cert", ciCert, "-ci-key", ciKey, "-out", dir)
	if !errors.Is(err, labpki.ErrExists) || !strings.Contains(err.Error(), "-force") {
		t.Fatalf("second run = %v, want a refusal that names -force", err)
	}

	if err := os.Chmod(filepath.Join(dir, "dppb.key"), 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := runLabCerts(t, "-fqdn", fqdn, "-ci-cert", ciCert, "-ci-key", ciKey, "-out", dir, "-force"); err != nil {
		t.Fatalf("-force: %v", err)
	}

	if info, err := os.Stat(filepath.Join(dir, "dppb.key")); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("overwritten dppb.key mode %v, %v", info.Mode(), err)
	}
}

func TestLabCertsErrors(t *testing.T) {
	base := []string{"-ci-cert", ciCert, "-ci-key", ciKey, "-out", t.TempDir()}

	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"no fqdn":      {base, "needs -fqdn"},
		"invalid fqdn": {append([]string{"-fqdn", "bad name/../x"}, base...), "fully qualified domain name"},
		"single label": {append([]string{"-fqdn", "smdp"}, base...), "fully qualified domain name"},
		"no days":      {append([]string{"-fqdn", fqdn, "-days", "0"}, base...), "-days"},
		"bad oid":      {append([]string{"-fqdn", fqdn, "-oid", "1.x"}, base...), "object identifier"},
		"bad crl url":  {append([]string{"-fqdn", fqdn, "-crl-url", "crl.lab.example"}, base...), "CRL URL"},
		"missing ci":   {[]string{"-fqdn", fqdn, "-ci-cert", "none.pem", "-ci-key", ciKey}, "none.pem"},
		"unknown flag": {[]string{"-unknown"}, "unknown"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := runLabCerts(t, tc.args...); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("labCerts = %v, want %q", err, tc.want)
			}
		})
	}

	if _, err := runLabCerts(t, "-h"); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("-h = %v, want flag.ErrHelp", err)
	}
}

func TestParseOID(t *testing.T) {
	oid, err := parseOID("2.999.10")
	if err != nil || !oid.Equal(asn1.ObjectIdentifier{2, 999, 10}) {
		t.Fatalf("parseOID = %v, %v", oid, err)
	}

	for _, bad := range []string{"", "2", "2..1", "2.-1", "a.b"} {
		if _, err := parseOID(bad); err == nil {
			t.Errorf("parseOID(%q) succeeded", bad)
		}
	}
}

func es9Config(dir, address, tlsName string) config.Config {
	key := func(name string) config.SigningKey {
		return config.SigningKey{
			Type: config.KeyTypeFile, File: config.KeyFile{Path: filepath.Join(dir, name+".key")},
			Certificate: filepath.Join(dir, name+".pem"),
		}
	}

	return config.Config{
		SMDP:    &config.SMDP{Address: address, CICertificates: []string{ciCert}},
		Signing: &config.Signing{DPAuth: key("dpauth"), DPPb: key("dppb")},
		ES9Plus: &config.ES9Plus{Port: 8443, TLS: &config.TLS{
			Cert: filepath.Join(dir, tlsName+".pem"), Key: filepath.Join(dir, tlsName+".key"),
		}},
	}
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()

	b, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(to, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func selfSignedTLS(t *testing.T, dir string) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: fqdn}, DNSNames: []string{fqdn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(dir, "self.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(dir, "self.key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLoadES9PlusChecksTheTLSCertificate(t *testing.T) {
	dir := mintLab(t)

	otherOID := mintLab(t, "-oid", "2.999.11")
	copyFile(t, filepath.Join(otherOID, "dptls.pem"), filepath.Join(dir, "oid.pem"))
	copyFile(t, filepath.Join(otherOID, "dptls.key"), filepath.Join(dir, "oid.key"))

	otherOrg := mintLab(t, "-organization", "Someone Else")
	copyFile(t, filepath.Join(otherOrg, "dptls.pem"), filepath.Join(dir, "org.pem"))
	copyFile(t, filepath.Join(otherOrg, "dptls.key"), filepath.Join(dir, "org.key"))

	selfSignedTLS(t, dir)

	for name, tc := range map[string]struct {
		address, tls, want string
	}{
		"self-signed":         {fqdn, "self", "CERT.DP.TLS"},
		"CERT.DPauth as TLS":  {fqdn, "dpauth", "CERT.DP.TLS"},
		"another SM-DP+ OID":  {fqdn, "oid", "SM-DP+ OID"},
		"another subject":     {fqdn, "org", "subject"},
		"another SM-DP+ host": {"other.lab.example", "dptls", "SM-DP+ address"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := loadES9Plus(es9Config(dir, tc.address, tc.tls)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("loadES9Plus = %v, want %q", err, tc.want)
			}
		})
	}

	if _, err := loadES9Plus(es9Config(dir, fqdn+":8443", "dptls")); err != nil {
		t.Fatalf("loadES9Plus with a port in the address: %v", err)
	}
}

func TestLoadES2Plus(t *testing.T) {
	dir := mintLab(t)
	selfSignedTLS(t, dir)

	var lc net.ListenConfig

	cfg := es9Config(dir, fqdn, "dptls")
	if e, err := loadES2Plus(t.Context(), &lc, cfg); err != nil || e != nil {
		t.Fatalf("loadES2Plus without es2plus = %v %v", e, err)
	}

	cfg.ES2Plus = &config.ES2Plus{Address: netip.MustParseAddr("127.0.0.1"), TLS: &config.TLS{
		Cert: filepath.Join(dir, "self.pem"), Key: filepath.Join(dir, "self.key"),
	}}
	if _, err := loadES2Plus(t.Context(), &lc, cfg); err == nil || !strings.Contains(err.Error(), "client authentication") {
		t.Fatalf("loadES2Plus with a server-only certificate = %v", err)
	}

	cfg.ES2Plus.TLS = &config.TLS{Cert: filepath.Join(dir, "dptls.pem"), Key: filepath.Join(dir, "dptls.key")}

	e, err := loadES2Plus(t.Context(), &lc, cfg)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = e.Listener.Close() }()

	if e.Certificate.Leaf == nil || e.Listener.Addr().(*net.TCPAddr).Port == 0 {
		t.Fatalf("loadES2Plus = %+v", e)
	}
}
