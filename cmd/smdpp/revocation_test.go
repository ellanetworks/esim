package main

import (
	"crypto/x509"
	"encoding/pem"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ellanetworks/esim/internal/pki"
	"github.com/ellanetworks/esim/internal/signer"
)

func TestStartRevocation(t *testing.T) {
	dir := mintLab(t)
	logger := slog.New(slog.DiscardHandler)

	cfg := es9Config(dir, fqdn, "dptls")
	cfg.SMDP.CRLFiles = []string{filepath.Join(dir, "ci.crl")}

	es9, err := loadES9Plus(cfg)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = es9.Credentials.Close() })

	if err := startRevocation(t.Context(), cfg, es9, logger); err != nil {
		t.Fatalf("lab CRL: %v", err)
	}

	if err := es9.Credentials.CheckCertificates(time.Now()); err != nil {
		t.Fatalf("own certificates with the lab CRL: %v", err)
	}

	ci, err := pki.ParseCertificate(readPEM(t, ciCert))
	if err != nil {
		t.Fatal(err)
	}

	key, err := signer.LoadFile(ciKey)
	if err != nil {
		t.Fatal(err)
	}

	revoked := filepath.Join(t.TempDir(), "revoked.crl")
	now := time.Now()

	der, err := pki.CreateCRL(pki.CRLTemplate{
		URLs: pki.CRLURLs(ci), Number: big.NewInt(now.Unix() + 1), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour),
		Revoked: []x509.RevocationListEntry{{SerialNumber: es9.Credentials.DPAuth.Certificate.SerialNumber, RevocationTime: now.Add(-time.Minute)}},
	}, ci, key)
	if err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(revoked, der, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg.SMDP.CRLFiles = []string{revoked}

	es9Revoked, err := loadES9Plus(cfg)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = es9Revoked.Credentials.Close() })

	if err := startRevocation(t.Context(), cfg, es9Revoked, logger); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("revoked DPauth = %v", err)
	}
}

func readPEM(t *testing.T, path string) []byte {
	t.Helper()

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	block, _ := pem.Decode(b)
	if block == nil {
		t.Fatalf("%s: no PEM block", path)
	}

	return block.Bytes
}
