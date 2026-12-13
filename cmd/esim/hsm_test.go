package main

import (
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ellanetworks/esim/internal/config"
	"github.com/ellanetworks/esim/internal/encryption"
	"github.com/ellanetworks/esim/internal/encryption/softhsmtest"
	"github.com/ellanetworks/esim/internal/signer"
)

func TestMain(m *testing.M) {
	code := m.Run()

	softhsmtest.Remove()
	os.Exit(code)
}

func hsmPublicKey(t *testing.T, tok *softhsmtest.Token, label, dir string) string {
	t.Helper()

	curve, err := asn1.Marshal(signer.OIDNamedCurveP256)
	if err != nil {
		t.Fatal(err)
	}

	tok.EC(t, label, curve)

	s, err := signer.LoadPKCS11(encryption.PKCS11Config{
		Library: tok.Library, TokenLabel: tok.Label, PINFile: tok.PINFile, KeyLabel: label,
	})
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = s.Close() }()

	der, err := x509.MarshalPKIXPublicKey(s.Public())
	if err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(dir, label+".pub")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}

	return path
}

func TestLabCertsForAnHSMDPPbKey(t *testing.T) {
	tok := softhsmtest.Open(t)
	dir := t.TempDir()
	pub := hsmPublicKey(t, tok, "ella-esim-dppb", t.TempDir())

	out, err := runLabCerts(t, "-fqdn", fqdn, "-ci-cert", ciCert, "-ci-key", ciKey, "-out", dir, "-dppb-public-key", pub)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := os.Stat(filepath.Join(dir, "dppb.key")); !errors.Is(err, os.ErrNotExist) || strings.Contains(out, "dppb.key") {
		t.Fatalf("dppb.key written: %v, %s", err, out)
	}

	cfg := es9Config(dir, fqdn, "dptls")
	cfg.Signing.DPPb = config.SigningKey{
		Type: config.KeyTypePKCS11, Certificate: filepath.Join(dir, "dppb.pem"),
		PKCS11: &config.PKCS11Token{Library: tok.Library, TokenLabel: tok.Label, PINFile: tok.PINFile, KeyLabel: "ella-esim-dppb"},
	}

	es9, err := loadES9Plus(cfg)
	if err != nil {
		t.Fatalf("loadES9Plus with an HSM DPpb key: %v", err)
	}

	if es9.Credentials.KeyAgreement == nil {
		t.Fatal("no HSM key agreement")
	}

	if err := es9.Credentials.Close(); err != nil {
		t.Fatal(err)
	}

	hsmPublicKey(t, tok, "other", t.TempDir())

	cfg.Signing.DPPb.PKCS11.KeyLabel = "other"

	if _, err := loadES9Plus(cfg); !errors.Is(err, signer.ErrKeyMismatch) {
		t.Fatalf("loadES9Plus with another HSM key = %v, want ErrKeyMismatch", err)
	}
}

func TestLabCertsRefusesABadDPPbPublicKey(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.pub")

	if err := os.WriteFile(bad, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := runLabCerts(t, "-fqdn", fqdn, "-ci-cert", ciCert, "-ci-key", ciKey, "-out", dir, "-dppb-public-key", bad); err == nil ||
		!strings.Contains(err.Error(), "-dppb-public-key") {
		t.Fatalf("labCerts = %v", err)
	}
}
