package labpki_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ellanetworks/esim/internal/labpki"
	"github.com/ellanetworks/esim/internal/pki"
	"github.com/ellanetworks/esim/internal/signer"
)

const testdata = "../pki/testdata/variant_o/"

func ci(t *testing.T) (*x509.Certificate, *signer.FileSigner) {
	t.Helper()

	der, err := os.ReadFile(testdata + "CERT_CI_SIG_NIST.der")
	if err != nil {
		t.Fatal(err)
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	key, err := signer.LoadFile(testdata + "SK_CI_SIG_NIST.pem")
	if err != nil {
		t.Fatal(err)
	}

	return cert, key
}

func TestMintedCertificatesFollowTheProfile(t *testing.T) {
	ciCert, ciKey := ci(t)
	now := time.Now()

	set, err := labpki.Mint(labpki.Request{
		FQDN: "smdp.lab.example", Organization: "Ella Lab", SMDPOID: labpki.DefaultSMDPOID,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), CI: ciCert, CIKey: ciKey,
	})
	if err != nil {
		t.Fatal(err)
	}

	store := pki.NewStore()
	if _, err := store.Add(ciCert.Raw); err != nil {
		t.Fatal(err)
	}

	for role, issued := range map[pki.Role]labpki.Issued{pki.RoleDPAuth: set.DPAuth, pki.RoleDPPb: set.DPPb, pki.RoleDPTLS: set.DPTLS} {
		chain, err := store.VerifyServerCertificate(issued.Certificate.Raw, role, now)
		if err != nil {
			t.Fatalf("%s: %v", role, err)
		}

		if !chain.SMDPOID.Equal(labpki.DefaultSMDPOID) {
			t.Fatalf("%s: SM-DP+ OID %s", role, chain.SMDPOID)
		}
	}

	if err := pki.CheckDPCertificatePair(set.DPAuth.Certificate, set.DPPb.Certificate); err != nil {
		t.Fatal(err)
	}

	if err := pki.CheckDPTLSSubject(set.DPTLS.Certificate, set.DPAuth.Certificate); err != nil {
		t.Fatal(err)
	}

	if err := set.DPTLS.Certificate.VerifyHostname("smdp.lab.example"); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	if err := set.Write(dir, false); err != nil {
		t.Fatal(err)
	}

	key, err := signer.LoadFile(filepath.Join(dir, "dppb.key"))
	if err != nil {
		t.Fatal(err)
	}

	if err := signer.MatchesCertificate(key, set.DPPb.Certificate); err != nil {
		t.Fatal(err)
	}

	info, err := os.Stat(filepath.Join(dir, "dpauth.key"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %v, %v", info.Mode(), err)
	}
}

func TestMintRejectsIncompleteRequests(t *testing.T) {
	ciCert, ciKey := ci(t)
	now := time.Now()

	for name, r := range map[string]labpki.Request{
		"no FQDN":           {Organization: "O", SMDPOID: labpki.DefaultSMDPOID, NotBefore: now, NotAfter: now.Add(time.Hour), CI: ciCert, CIKey: ciKey},
		"no CI":             {FQDN: "a.b", Organization: "O", SMDPOID: labpki.DefaultSMDPOID, NotBefore: now, NotAfter: now.Add(time.Hour)},
		"inverted validity": {FQDN: "a.b", Organization: "O", SMDPOID: labpki.DefaultSMDPOID, NotBefore: now, NotAfter: now, CI: ciCert, CIKey: ciKey},
	} {
		if _, err := labpki.Mint(r); err == nil {
			t.Errorf("%s: minted", name)
		}
	}
}

func mint(t *testing.T, crlURLs ...string) *labpki.Set {
	t.Helper()

	ciCert, ciKey := ci(t)
	now := time.Now()

	set, err := labpki.Mint(labpki.Request{
		FQDN: "smdp.lab.example", Organization: "Ella Lab", SMDPOID: labpki.DefaultSMDPOID, CRLURLs: crlURLs,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), CI: ciCert, CIKey: ciKey,
	})
	if err != nil {
		t.Fatal(err)
	}

	return set
}

func testCI(t *testing.T) *x509.Certificate {
	t.Helper()

	cert, _ := ci(t)

	return cert
}

func TestCRLDistributionPoints(t *testing.T) {
	if got, want := mint(t).DPAuth.Certificate.CRLDistributionPoints, pki.CRLURLs(testCI(t)); len(want) == 0 || !slices.Equal(got, want) {
		t.Fatalf("cRLDistributionPoints without a URL = %v", got)
	}

	set := mint(t, "http://crl.lab.example/ci.crl")

	for _, i := range []labpki.Issued{set.DPAuth, set.DPPb, set.DPTLS} {
		if got := i.Certificate.CRLDistributionPoints; len(got) != 1 || got[0] != "http://crl.lab.example/ci.crl" {
			t.Fatalf("cRLDistributionPoints = %v", got)
		}
	}

	if err := pki.CheckDPCertificatePair(set.DPAuth.Certificate, set.DPPb.Certificate); err != nil {
		t.Fatal(err)
	}

	ciCert, ciKey := ci(t)

	for _, bad := range []string{"crl.lab.example", "ftp://crl.lab.example/ci.crl", "http://"} {
		if _, err := labpki.Mint(labpki.Request{
			FQDN: "a.b", Organization: "O", SMDPOID: labpki.DefaultSMDPOID, CRLURLs: []string{bad}, NotBefore: time.Now(),
			NotAfter: time.Now().Add(time.Hour), CI: ciCert, CIKey: ciKey,
		}); err == nil {
			t.Errorf("%q: minted", bad)
		}
	}
}

func TestWriteRefusesToOverwrite(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "dptls.key")

	if err := os.WriteFile(existing, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := mint(t).Write(dir, false); !errors.Is(err, labpki.ErrExists) {
		t.Fatalf("Write over an existing file = %v, want ErrExists", err)
	}

	if b, err := os.ReadFile(existing); err != nil || string(b) != "keep" {
		t.Fatalf("the existing file changed: %q %v", b, err)
	}

	if _, err := os.Stat(filepath.Join(dir, "dpauth.key")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a file was written before the refusal: %v", err)
	}
}

func TestWriteForceRestrictsKeys(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "dpauth.key")

	if err := os.WriteFile(existing, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.Chmod(existing, 0o644); err != nil {
		t.Fatal(err)
	}

	set := mint(t)
	if err := set.Write(dir, true); err != nil {
		t.Fatal(err)
	}

	info, err := os.Stat(existing)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("overwritten key mode %v, %v", info.Mode(), err)
	}

	key, err := signer.LoadFile(existing)
	if err != nil {
		t.Fatal(err)
	}

	if err := signer.MatchesCertificate(key, set.DPAuth.Certificate); err != nil {
		t.Fatal(err)
	}
}

func TestCRL(t *testing.T) {
	ciCert, ciKey := ci(t)
	urls := []string{"http://ci.test.example.com/CRL-1.crl", "http://ci.test.example.com/CRL-2.crl"}
	set := mint(t, urls...)

	crl, err := pki.ParseCRL(set.CRL, ciCert)
	if err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(crl.URLs, urls) || len(crl.List.RevokedCertificateEntries) != 0 {
		t.Fatalf("CRL URLs %v, entries %d", crl.URLs, len(crl.List.RevokedCertificateEntries))
	}

	for _, i := range []labpki.Issued{set.DPAuth, set.DPPb, set.DPTLS} {
		if !crl.Covers(i.Certificate) || crl.Revoked(i.Certificate) {
			t.Fatalf("%s: covered %t, revoked %t", i.Certificate.Subject, crl.Covers(i.Certificate), crl.Revoked(i.Certificate))
		}
	}

	dir := t.TempDir()
	if err := set.Write(dir, false); err != nil {
		t.Fatal(err)
	}

	store := pki.NewStore()
	if _, err := store.Add(ciCert.Raw); err != nil {
		t.Fatal(err)
	}

	checker, err := pki.NewCRLChecker(store, []string{filepath.Join(dir, "ci.crl")}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}

	store.SetRevocationChecker(checker)

	if _, err := store.VerifyServerCertificate(set.DPAuth.Certificate.Raw, pki.RoleDPAuth, time.Now()); err != nil {
		t.Fatal(err)
	}

	ov3, err := os.ReadFile("../pki/testdata/variant_ov3/CERT_CI_SIG_NIST.der")
	if err != nil {
		t.Fatal(err)
	}

	ov3CI, err := x509.ParseCertificate(ov3)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := labpki.Mint(labpki.Request{
		FQDN: "a.b", Organization: "O", SMDPOID: labpki.DefaultSMDPOID, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
		CI: ov3CI, CIKey: ciKey,
	}); err == nil || !strings.Contains(err.Error(), "CRL URL") {
		t.Fatalf("CI without cRLDistributionPoints = %v", err)
	}
}

func TestCRLCoversSGP26V15EUM(t *testing.T) {
	ciCert, ciKey := ci(t)

	crl, err := pki.ParseCRL(mint(t).CRL, ciCert)
	if err != nil {
		t.Fatal(err)
	}

	if want := append(pki.CRLURLs(ciCert), "http://ci.test.example.com/CRL-B.crl"); !slices.Equal(crl.URLs, want) {
		t.Fatalf("CRL URLs %v, want %v", crl.URLs, want)
	}

	eumKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(0x12345678), Subject: pkix.Name{CommonName: "EUM Test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		CRLDistributionPoints: []string{"http://ci.test.example.com/CRL-B.crl"},
	}, ciCert, &eumKey.PublicKey, ciKey)
	if err != nil {
		t.Fatal(err)
	}

	eum, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	if !crl.Covers(eum) {
		t.Fatal("the CRL does not cover an SGP.26 v1.5 EUM")
	}

	explicit, err := pki.ParseCRL(mint(t, "http://crl.lab.example/ci.crl").CRL, ciCert)
	if err != nil {
		t.Fatal(err)
	}

	if explicit.Covers(eum) {
		t.Fatal("a CRL with explicit URLs covers the SGP.26 v1.5 EUM")
	}
}
