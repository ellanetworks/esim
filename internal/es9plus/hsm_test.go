package es9plus_test

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/asn1"
	"os"
	"testing"

	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/encryption"
	"github.com/ellanetworks/esim/internal/encryption/softhsmtest"
	"github.com/ellanetworks/esim/internal/es9plus"
	"github.com/ellanetworks/esim/internal/euiccsim"
	"github.com/ellanetworks/esim/internal/signer"
)

func TestMain(m *testing.M) {
	code := m.Run()

	softhsmtest.Remove()
	os.Exit(code)
}

func hsmConfig(t *testing.T) *encryption.PKCS11Config {
	t.Helper()

	tok := softhsmtest.Open(t)

	curve, err := asn1.Marshal(signer.OIDNamedCurveP256)
	if err != nil {
		t.Fatal(err)
	}

	tok.EC(t, "ella-esim-dppb", curve)

	return &encryption.PKCS11Config{Library: tok.Library, TokenLabel: tok.Label, PINFile: tok.PINFile, KeyLabel: "ella-esim-dppb"}
}

func hsmPublicKey(t *testing.T, cfg encryption.PKCS11Config) *ecdsa.PublicKey {
	t.Helper()

	s, err := signer.LoadPKCS11(cfg)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = s.Close() }()

	pub, ok := s.Public().(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("public key %T", s.Public())
	}

	return pub
}

func TestDownloadWithAnHSMDPPbKey(t *testing.T) {
	e := newEnv(t, options{hsm: hsmConfig(t)})
	code := e.order("", "")

	res, f, err := e.lpa(euiccsim.BindingJSON).Download(t.Context(), code, "")
	if err != nil || f != nil {
		t.Fatalf("Download: %v %v", f, err)
	}

	if !bytes.Equal(res.UPP, e.storedUPP()) {
		t.Fatal("the decrypted UPP differs from the stored UPP")
	}

	if s := e.state(); s != db.StateInstalled {
		t.Fatalf("state = %s, want installed", s)
	}

	if k := e.creds.SessionKeys; k != es9plus.SessionKeysHSM && k != es9plus.SessionKeysMemory {
		t.Fatalf("session keys %q", k)
	}
}

func TestHSMFailureFailsTheRequest(t *testing.T) {
	e := newEnv(t, options{hsm: hsmConfig(t)})
	code := e.order("", "")

	l := e.lpa(euiccsim.BindingJSON)
	s := authenticated(t, l, matchingID(t, code))

	if err := e.creds.DPPb.Signer.(*signer.PKCS11Signer).Close(); err != nil {
		t.Fatal(err)
	}

	if _, f, err := l.GetBoundProfilePackage(t.Context(), s, ""); err == nil && f == nil {
		t.Fatal("GetBoundProfilePackage succeeded with a closed HSM session")
	}

	if len(e.rec.Messages(t, "ES9+ function failed")) == 0 {
		t.Fatal("the HSM failure is not logged")
	}
}
