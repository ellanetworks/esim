package main

import (
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/ellanetworks/esim/internal/config"
	"github.com/ellanetworks/esim/internal/es9plus"
	"github.com/ellanetworks/esim/internal/server"
)

func TestKeyLoads(t *testing.T) {
	cert := func(serial int64) *x509.Certificate {
		return &x509.Certificate{SerialNumber: big.NewInt(serial), NotAfter: time.Date(2030, 1, 2, 0, 0, 0, 0, time.UTC)}
	}

	cfg := config.Config{
		Signing: &config.Signing{
			DPAuth: config.SigningKey{Type: config.KeyTypeFile, File: config.KeyFile{Path: "/keys/dpauth.pem"}},
			DPPb: config.SigningKey{Type: config.KeyTypePKCS11, PKCS11: &config.PKCS11Token{
				TokenLabel: "ella", KeyLabel: "dppb", PINFile: "/secret/pin",
			}},
		},
		ES9Plus:  &config.ES9Plus{TLS: &config.TLS{Key: "/keys/tls.key"}},
		Platform: config.Platform{API: config.API{TLS: &config.TLS{Key: "/keys/api.key"}}},
	}
	es9 := &server.ES9Plus{
		Credentials: &es9plus.Credentials{
			DPAuth: es9plus.Credential{Certificate: cert(0x1a)}, DPPb: es9plus.Credential{Certificate: cert(0x2b)},
		},
		TLS: &tls.Config{Certificates: []tls.Certificate{{Leaf: cert(0x3c)}}},
	}

	got := keyLoads(cfg, &tls.Config{Certificates: []tls.Certificate{{}}}, es9)
	want := []string{
		"SK.DPauth loaded from file /keys/dpauth.pem, certificate serial 1A, not after 2030-01-02",
		`SK.DPpb loaded from PKCS#11 token "ella", key "dppb", certificate serial 2B, not after 2030-01-02`,
		"SK.DP.TLS loaded from file /keys/tls.key, certificate serial 3C, not after 2030-01-02",
		"API TLS key loaded from file /keys/api.key",
	}

	if !slices.Equal(got, want) {
		t.Fatalf("keyLoads = %q", got)
	}

	if got := keyLoads(config.Config{}, nil, nil); len(got) != 0 {
		t.Fatalf("keyLoads without keys = %q", got)
	}
}
