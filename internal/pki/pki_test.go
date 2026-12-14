package pki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ellanetworks/esim/internal/signer"
)

var testNow = time.Date(2025, 3, 1, 0, 0, 0, 0, time.UTC)

const testEID = "89049032123451234512345678901235"

const (
	skiCIO   = "F54172BDF98A95D65CBEB88A38A1C11D800A85C3"
	skiCIOv3 = "4EDAE3194DC176026458A5A6E121C8A8EC09CC6A"
)

var allVariants = []Variant{VariantO, VariantOv3}

func verifyChain(t *testing.T, s *Store, euicc, eum []byte, now time.Time) (*EUICCChain, error) {
	t.Helper()

	ski := mustHex(t, skiCIO)
	if cert, err := x509.ParseCertificate(eum); err == nil {
		ski = cert.AuthorityKeyId
	}

	return s.VerifyEUICCChain(euicc, eum, ski, allVariants, now)
}

func readFixture(t *testing.T, parts ...string) []byte {
	t.Helper()

	b, err := os.ReadFile(filepath.Join(append([]string{"testdata"}, parts...)...))
	if err != nil {
		t.Fatal(err)
	}

	return b
}

func parseFixture(t *testing.T, parts ...string) *x509.Certificate {
	t.Helper()

	cert, err := x509.ParseCertificate(readFixture(t, parts...))
	if err != nil {
		t.Fatal(err)
	}

	return cert
}

func newTestStore(t *testing.T) *Store {
	t.Helper()

	s := NewStore()

	if _, err := s.LoadFile(filepath.Join("testdata", "variant_o", "CERT_CI_SIG_NIST.pem")); err != nil {
		t.Fatalf("load Variant O CI: %v", err)
	}

	if _, err := s.LoadFile(filepath.Join("testdata", "variant_ov3", "CERT_CI_SIG_NIST.der")); err != nil {
		t.Fatalf("load Variant Ov3 CI: %v", err)
	}

	return s
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()

	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}

	return b
}

func wantCertError(t *testing.T, err error, role Role, target error) {
	t.Helper()

	var certErr *CertificateError
	if !errors.As(err, &certErr) {
		t.Fatalf("error %v is not a *CertificateError", err)
	}

	if certErr.Role != role || !errors.Is(err, target) {
		t.Fatalf("error %v: role %s, want %s with %v", err, certErr.Role, role, target)
	}
}

func TestStoreLoadAndLookup(t *testing.T) {
	s := newTestStore(t)

	if n := len(s.CIs()); n != 2 {
		t.Fatalf("store has %d CIs, want 2", n)
	}

	ci, ok := s.Lookup(mustHex(t, "F54172BDF98A95D65CBEB88A38A1C11D800A85C3"))
	if !ok || ci.Certificate.Subject.CommonName != "Test CI" {
		t.Fatalf("Lookup(Variant O CI) = %v, %t", ci, ok)
	}

	if _, ok := s.Lookup(mustHex(t, "C0BC70BA36929D43B467FF57570530E57AB8FCD8")); ok {
		t.Fatal("Lookup found the Brainpool CI")
	}

	_, err := s.Add(readFixture(t, "variant_o", "CERT_CI_SIG_NIST.der"))
	wantCertError(t, err, RoleCI, ErrDuplicateCI)
}

func TestStoreRejects(t *testing.T) {
	s := NewStore()

	_, err := s.Add(readFixture(t, "variant_o", "CERT_EUM_SIG_NIST.der"))
	wantCertError(t, err, RoleCI, ErrIssuerMismatch)

	_, err = s.Add([]byte{0x30, 0x00})
	wantCertError(t, err, RoleCI, ErrMalformedCertificate)

	if _, err := s.AddPEM([]byte("no PEM here")); !errors.Is(err, ErrMalformedCertificate) {
		t.Fatalf("AddPEM = %v, want ErrMalformedCertificate", err)
	}

	if _, err := s.LoadFile(filepath.Join("testdata", "missing.pem")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LoadFile = %v, want ErrNotExist", err)
	}

	if len(s.CIs()) != 0 {
		t.Fatalf("store has %d CIs after failures", len(s.CIs()))
	}
}

func TestStoreSelect(t *testing.T) {
	s := newTestStore(t)
	varO := mustHex(t, "F54172BDF98A95D65CBEB88A38A1C11D800A85C3")
	varOv3 := mustHex(t, "4EDAE3194DC176026458A5A6E121C8A8EC09CC6A")
	brainpool := mustHex(t, "C0BC70BA36929D43B467FF57570530E57AB8FCD8")

	ci, err := s.Select([][]byte{brainpool, varOv3, varO}, nil)
	if err != nil || !bytes.Equal(ci.SKI, varOv3) {
		t.Fatalf("Select follows eUICC priority: got %v, %v", ci, err)
	}

	onlyO := func(ci *CI) bool { return bytes.Equal(ci.SKI, varO) }

	ci, err = s.Select([][]byte{brainpool, varOv3, varO}, onlyO)
	if err != nil || !bytes.Equal(ci.SKI, varO) {
		t.Fatalf("Select with filter: got %v, %v", ci, err)
	}

	for name, list := range map[string][][]byte{
		"empty":         nil,
		"only unknown":  {brainpool},
		"filtered away": {varOv3},
	} {
		if _, err := s.Select(list, onlyO); !errors.Is(err, ErrNoCommonCI) {
			t.Errorf("%s: Select = %v, want ErrNoCommonCI", name, err)
		}
	}
}

func TestVerifyEUICCChainVariantO(t *testing.T) {
	s := newTestStore(t)

	chain, err := s.VerifyEUICCChain(
		readFixture(t, "variant_o", "CERT_EUICC_SIG_NIST.der"),
		readFixture(t, "variant_o", "CERT_EUM_SIG_NIST.der"),
		mustHex(t, skiCIO),
		[]Variant{VariantO},
		testNow,
	)
	if err != nil {
		t.Fatalf("VerifyEUICCChain: %v", err)
	}

	if chain.EID != testEID || chain.Variant != VariantO {
		t.Fatalf("EID %s variant %s, want %s variant O", chain.EID, chain.Variant, testEID)
	}

	if !bytes.Equal(chain.CI.SKI, mustHex(t, "F54172BDF98A95D65CBEB88A38A1C11D800A85C3")) {
		t.Fatalf("CI SKI %X", chain.CI.SKI)
	}
}

func TestVerifyEUICCChainVariantOv3(t *testing.T) {
	s := newTestStore(t)

	chain, err := s.VerifyEUICCChain(
		readFixture(t, "variant_ov3", "CERT_EUICC_SIG_NIST.der"),
		readFixture(t, "variant_ov3", "CERT_EUM_SIG_NIST.der"),
		mustHex(t, skiCIOv3),
		[]Variant{VariantOv3},
		testNow,
	)
	if err != nil {
		t.Fatalf("VerifyEUICCChain: %v", err)
	}

	if chain.EID != testEID || chain.Variant != VariantOv3 {
		t.Fatalf("EID %s variant %s, want %s variant Ov3", chain.EID, chain.Variant, testEID)
	}
}

func TestVerifyEUICCChainFixtureFailures(t *testing.T) {
	s := newTestStore(t)
	euiccO := readFixture(t, "variant_o", "CERT_EUICC_SIG_NIST.der")
	eumO := readFixture(t, "variant_o", "CERT_EUM_SIG_NIST.der")
	eumOv3 := readFixture(t, "variant_ov3", "CERT_EUM_SIG_NIST.der")

	for _, tc := range []struct {
		name        string
		euicc, eum  []byte
		now         time.Time
		role        Role
		want        error
		store       *Store
		wantCurveID string
	}{
		{name: "eUICC under another EUM", euicc: euiccO, eum: eumOv3, now: testNow, role: RoleEUICC, want: ErrIssuerMismatch},
		{name: "EUM given as eUICC", euicc: eumO, eum: eumO, now: testNow, role: RoleEUICC, want: ErrIssuerMismatch},
		{name: "CI expired", euicc: euiccO, eum: eumO, now: time.Date(2060, 1, 1, 0, 0, 0, 0, time.UTC), role: RoleCI, want: ErrExpired},
		{name: "EUM not yet valid", euicc: euiccO, eum: eumO, now: time.Date(2024, 6, 4, 9, 48, 0, 0, time.UTC), role: RoleEUM, want: ErrNotYetValid},
		{name: "eUICC not yet valid", euicc: euiccO, eum: eumO, now: time.Date(2024, 6, 4, 9, 49, 0, 0, time.UTC), role: RoleEUICC, want: ErrNotYetValid},
		{name: "unknown CI", euicc: euiccO, eum: eumO, now: testNow, role: RoleCI, want: ErrUnknownCI, store: NewStore()},
		{name: "garbage eUICC", euicc: []byte{0x30, 0x03, 0x02, 0x01, 0x01}, eum: eumO, now: testNow, role: RoleEUICC, want: ErrMalformedCertificate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := s
			if tc.store != nil {
				store = tc.store
			}

			_, err := verifyChain(t, store, tc.euicc, tc.eum, tc.now)
			wantCertError(t, err, tc.role, tc.want)

			if tc.wantCurveID != "" {
				var curveErr *signer.UnsupportedCurveError
				if !errors.As(err, &curveErr) || curveErr.Curve != tc.wantCurveID {
					t.Fatalf("curve error %v, want %s", err, tc.wantCurveID)
				}
			}
		})
	}
}

func TestVerifyServerCertificatesVariantO(t *testing.T) {
	s := newTestStore(t)
	ciSKI := mustHex(t, "F54172BDF98A95D65CBEB88A38A1C11D800A85C3")

	for name, tc := range map[string]struct {
		file string
		role Role
	}{
		"DPauth": {file: "CERT_S_SM_DPauth_VARO_SIG_NIST.der", role: RoleDPAuth},
		"DPpb":   {file: "CERT_S_SM_DPpb_VARO_SIG_NIST.der", role: RoleDPPb},
		"DPtls":  {file: "CERT_S_SM_DP_VARO_TLS_NIST.der", role: RoleDPTLS},
		"DStls":  {file: "CERT_S_SM_DS_VARO_TLS_NIST.der", role: RoleDSTLS},
	} {
		chain, err := s.VerifyServerCertificate(readFixture(t, "variant_o", tc.file), tc.role, testNow)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}

		if !bytes.Equal(chain.CI.SKI, ciSKI) {
			t.Errorf("%s: chains to CI %X", name, chain.CI.SKI)
		}
	}
}

func TestVerifyServerCertificatesWithKeys(t *testing.T) {
	s := newTestStore(t)

	for key, cert := range map[string]string{
		"SK_S_SM_DPauth_VARO_SIG_NIST.pem": "CERT_S_SM_DPauth_VARO_SIG_NIST.der",
		"SK_S_SM_DPpb_SIG_NIST.pem":        "CERT_S_SM_DPpb_VARO_SIG_NIST.der",
	} {
		role := RoleDPAuth
		if key == "SK_S_SM_DPpb_SIG_NIST.pem" {
			role = RoleDPPb
		}

		chain, err := s.VerifyServerCertificate(readFixture(t, "variant_o", cert), role, testNow)
		if err != nil {
			t.Fatalf("%s: %v", cert, err)
		}

		k, err := signer.LoadFile(filepath.Join("testdata", "variant_o", key))
		if err != nil {
			t.Fatal(err)
		}

		if err := signer.MatchesCertificate(k, chain.Certificate); err != nil {
			t.Fatalf("%s does not match %s: %v", key, cert, err)
		}
	}
}

func TestVerifyServerCertificateSGP26InvalidCases(t *testing.T) {
	s := newTestStore(t)

	for _, tc := range []struct {
		file   string
		role   Role
		want   error
		curve  string
		detail string
	}{
		{file: "CERT_S_SM_DPauth_INV_SIGN_NIST_VARO.der", role: RoleDPAuth, want: ErrInvalidSignature},
		{file: "CERT_S_SM_DPauth_INV_SIGN_BRP_VARO.der", role: RoleDPAuth, want: signer.ErrUnsupportedCurve, curve: "brainpoolP256r1"},
		{file: "CERT_S_SM_DPauth_INV_CURVE_NIST192_VARO.der", role: RoleDPAuth, want: signer.ErrUnsupportedCurve, curve: "P-192"},
		{file: "CERT_S_SM_DPauth_INV_CURVE_BRP192_VARO.der", role: RoleDPAuth, want: signer.ErrUnsupportedCurve, curve: "brainpoolP192r1"},
		{file: "CERT_S_SM_DPpb_INV_SIGN_NIST_VARO.der", role: RoleDPPb, want: ErrInvalidSignature},
		{file: "CERT_S_SM_DPpb_INV_CURVE_NIST192_VARO.der", role: RoleDPPb, want: signer.ErrUnsupportedCurve, curve: "P-192"},
		{file: "CERT_S_SM_DPpb_INV_CURVE_BRP192_VARO.der", role: RoleDPPb, want: signer.ErrUnsupportedCurve, curve: "brainpoolP192r1"},
		{file: "CERT_S_SM_DP_TLS_INV_CURVE_VARO.der", role: RoleDPTLS, want: signer.ErrUnsupportedCurve, curve: "P-384"},
		{file: "CERT_S_SM_DP_TLS_INV_EXT_KEY_USAGE_VARO.der", role: RoleDPTLS, want: ErrExtKeyUsage},
		{file: "CERT_S_SM_DP_TLS_INV_CRITICAL_EXT_VARO.der", role: RoleDPTLS, want: ErrExtKeyUsage},
		{file: "CERT_S_SM_DP_TLS_INV_SIGN_NIST_VARO.der", role: RoleDPTLS, want: ErrInvalidSignature},
		{file: "CERT_S_SM_DP_TLS_INV_CERT_POL_VARO.der", role: RoleDPTLS, want: ErrPolicy, detail: OIDRoleDPAuthV2.String()},
		{file: "CERT_S_SM_DP_TLS_INV_KEY_USAGE_VARO.der", role: RoleDPTLS, want: ErrKeyUsage, detail: "{keyAgreement}"},
		{file: "CERT_S_SM_DP_TLS_EXPIRED_VARO.der", role: RoleDPTLS, want: ErrExpired},
		{file: "CERT_S_SM_DS_TLS_INV_CURVE_VARO.der", role: RoleDSTLS, want: signer.ErrUnsupportedCurve, curve: "P-384"},
		{file: "CERT_S_SM_DS_TLS_INV_EXT_KEY_USAGE_VARO.der", role: RoleDSTLS, want: ErrExtKeyUsage},
		{file: "CERT_S_SM_DS_TLS_INV_CRITICAL_EXT_VARO.der", role: RoleDSTLS, want: ErrExtKeyUsage},
		{file: "CERT_S_SM_DS_TLS_INV_SIGN_NIST_VARO.der", role: RoleDSTLS, want: ErrInvalidSignature},
		{file: "CERT_S_SM_DS_TLS_INV_CERT_POL_VARO.der", role: RoleDSTLS, want: ErrPolicy, detail: OIDRoleDPAuthV2.String()},
		{file: "CERT_S_SM_DS_TLS_INV_KEY_USAGE_VARO.der", role: RoleDSTLS, want: ErrKeyUsage, detail: "{keyAgreement}"},
		{file: "CERT_S_SM_DS_TLS_EXPIRED_VARO.der", role: RoleDSTLS, want: ErrExpired},
	} {
		t.Run(tc.file, func(t *testing.T) {
			_, err := s.VerifyServerCertificate(readFixture(t, "invalid", tc.file), tc.role, testNow)
			wantCertError(t, err, tc.role, tc.want)

			if tc.curve != "" {
				var curveErr *signer.UnsupportedCurveError
				if !errors.As(err, &curveErr) || curveErr.Curve != tc.curve {
					t.Fatalf("curve error %v, want %s", err, tc.curve)
				}
			}

			if !strings.Contains(err.Error(), tc.detail) {
				t.Fatalf("error %q does not mention %q", err, tc.detail)
			}
		})
	}
}

func TestVerifyServerCertificateOtherFailures(t *testing.T) {
	s := newTestStore(t)
	dpAuth := readFixture(t, "variant_o", "CERT_S_SM_DPauth_VARO_SIG_NIST.der")

	_, err := s.VerifyServerCertificate(dpAuth, RoleDPPb, testNow)
	wantCertError(t, err, RoleDPPb, ErrPolicy)

	_, err = s.VerifyServerCertificate(dpAuth, RoleDPTLS, testNow)
	wantCertError(t, err, RoleDPTLS, ErrPolicy)

	_, err = s.VerifyServerCertificate(dpAuth, RoleDPAuth, time.Date(2027, 7, 1, 0, 0, 0, 0, time.UTC))
	wantCertError(t, err, RoleDPAuth, ErrExpired)

	_, err = NewStore().VerifyServerCertificate(dpAuth, RoleDPAuth, testNow)
	wantCertError(t, err, RoleDPAuth, ErrUnknownCI)

	if _, err := s.VerifyServerCertificate(dpAuth, RoleEUICC, testNow); err == nil {
		t.Fatal("VerifyServerCertificate accepted the eUICC role")
	}
}

type minter struct {
	t      *testing.T
	ci     *x509.Certificate
	ciKey  *signer.FileSigner
	eum    *x509.Certificate
	eumKey *signer.FileSigner
	euicc  *x509.Certificate
}

func newMinter(t *testing.T) *minter {
	t.Helper()

	load := func(name string) *signer.FileSigner {
		k, err := signer.LoadFile(filepath.Join("testdata", "variant_o", name))
		if err != nil {
			t.Fatal(err)
		}

		return k
	}

	return &minter{
		t:      t,
		ci:     parseFixture(t, "variant_o", "CERT_CI_SIG_NIST.der"),
		ciKey:  load("SK_CI_SIG_NIST.pem"),
		eum:    parseFixture(t, "variant_o", "CERT_EUM_SIG_NIST.der"),
		eumKey: load("SK_EUM_SIG_NIST.pem"),
		euicc:  parseFixture(t, "variant_o", "CERT_EUICC_SIG_NIST.der"),
	}
}

func policyExtension(t *testing.T, oid asn1.ObjectIdentifier, critical bool) pkix.Extension {
	t.Helper()

	value, err := asn1.Marshal([]struct{ Policy asn1.ObjectIdentifier }{{oid}})
	if err != nil {
		t.Fatal(err)
	}

	return pkix.Extension{Id: oidExtPolicies, Critical: critical, Value: value}
}

func (m *minter) euiccTemplate() *x509.Certificate {
	return &x509.Certificate{
		SerialNumber:    big.NewInt(42),
		Subject:         m.euicc.Subject,
		NotBefore:       m.euicc.NotBefore,
		NotAfter:        m.euicc.NotAfter,
		KeyUsage:        x509.KeyUsageDigitalSignature,
		SubjectKeyId:    m.euicc.SubjectKeyId,
		ExtraExtensions: []pkix.Extension{policyExtension(m.t, OIDRoleEUICCV2, true)},
	}
}

func (m *minter) eumTemplate() *x509.Certificate {
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(43),
		RawSubject:            m.eum.RawSubject,
		NotBefore:             m.eum.NotBefore,
		NotAfter:              m.eum.NotAfter,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
		SubjectKeyId:          m.eum.SubjectKeyId,
		ExtraExtensions:       []pkix.Extension{policyExtension(m.t, OIDRoleEUMV2, true)},
	}

	for _, e := range m.eum.Extensions {
		if e.Id.Equal(oidExtNameConstr) {
			tmpl.ExtraExtensions = append(tmpl.ExtraExtensions, e)
		}
	}

	return tmpl
}

func (m *minter) issue(tmpl, parent *x509.Certificate, pub any, key *signer.FileSigner) []byte {
	m.t.Helper()

	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, key)
	if err != nil {
		m.t.Fatalf("CreateCertificate: %v", err)
	}

	return der
}

func (m *minter) mintEUICC(edit func(*x509.Certificate)) []byte {
	tmpl := m.euiccTemplate()
	if edit != nil {
		edit(tmpl)
	}

	return m.issue(tmpl, m.eum, m.euicc.PublicKey, m.eumKey)
}

func (m *minter) mintEUM(edit func(*x509.Certificate)) []byte {
	tmpl := m.eumTemplate()
	if edit != nil {
		edit(tmpl)
	}

	return m.issue(tmpl, m.ci, m.eum.PublicKey, m.ciKey)
}

func withoutExtension(exts []pkix.Extension, oid asn1.ObjectIdentifier) []pkix.Extension {
	var out []pkix.Extension

	for _, e := range exts {
		if !e.Id.Equal(oid) {
			out = append(out, e)
		}
	}

	return out
}

func TestVerifyEUICCChainMintedVariantO(t *testing.T) {
	s := newTestStore(t)
	m := newMinter(t)
	realEUM := readFixture(t, "variant_o", "CERT_EUM_SIG_NIST.der")

	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	otherSigner, err := signer.ParsePEM(marshalKey(t, otherKey))
	if err != nil {
		t.Fatal(err)
	}

	fakeEUM, fakeCI := *m.eum, *m.ci
	fakeEUM.PublicKey, fakeCI.PublicKey = &otherKey.PublicKey, &otherKey.PublicKey

	for _, tc := range []struct {
		name  string
		euicc []byte
		eum   []byte
		role  Role
		want  error
	}{
		{name: "baseline", euicc: m.mintEUICC(nil), eum: m.mintEUM(nil)},
		{name: "EID outside the EUM EIN", role: RoleEUICC, want: ErrEIDNotPermitted, euicc: m.mintEUICC(func(c *x509.Certificate) {
			c.Subject.SerialNumber = "89049033123451234512345678901235"
		})},
		{name: "EID too short", role: RoleEUICC, want: ErrInvalidEID, euicc: m.mintEUICC(func(c *x509.Certificate) {
			c.Subject.SerialNumber = "890490321234512345"
		})},
		{name: "EID not decimal", role: RoleEUICC, want: ErrInvalidEID, euicc: m.mintEUICC(func(c *x509.Certificate) {
			c.Subject.SerialNumber = "8904903212345123451234567890123A"
		})},
		{name: "EID missing", role: RoleEUICC, want: ErrInvalidEID, euicc: m.mintEUICC(func(c *x509.Certificate) {
			c.Subject.SerialNumber = ""
		})},
		{name: "organization not permitted", role: RoleEUICC, want: ErrNameConstraints, euicc: m.mintEUICC(func(c *x509.Certificate) {
			c.Subject.Organization = []string{"Other EUM"}
		})},
		{name: "organization missing", role: RoleEUICC, want: ErrNameConstraints, euicc: m.mintEUICC(func(c *x509.Certificate) {
			c.Subject.Organization = nil
		})},
		{name: "eUICC v3 policy in Variant O", role: RoleEUICC, want: ErrPolicy, euicc: m.mintEUICC(func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{policyExtension(t, OIDRoleEUICC, true)}
		})},
		{name: "eUICC policy not critical", role: RoleEUICC, want: ErrPolicy, euicc: m.mintEUICC(func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{policyExtension(t, OIDRoleEUICCV2, false)}
		})},
		{name: "eUICC policy missing", role: RoleEUICC, want: ErrPolicy, euicc: m.mintEUICC(func(c *x509.Certificate) {
			c.ExtraExtensions = nil
		})},
		{name: "eUICC key agreement", role: RoleEUICC, want: ErrKeyUsage, euicc: m.mintEUICC(func(c *x509.Certificate) {
			c.KeyUsage = x509.KeyUsageKeyAgreement
		})},
		{name: "eUICC extra key usage", role: RoleEUICC, want: ErrKeyUsage, euicc: m.mintEUICC(func(c *x509.Certificate) {
			c.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageKeyAgreement
		})},
		{name: "eUICC is a CA", role: RoleEUICC, want: ErrBasicConstraints, euicc: m.mintEUICC(func(c *x509.Certificate) {
			c.BasicConstraintsValid, c.IsCA = true, true
		})},
		{name: "eUICC expired", role: RoleEUICC, want: ErrExpired, euicc: m.mintEUICC(func(c *x509.Certificate) {
			c.NotBefore, c.NotAfter = time.Date(2024, 7, 1, 0, 0, 0, 0, time.UTC), time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
		})},
		{name: "eUICC unknown critical extension", role: RoleEUICC, want: ErrUnhandledCriticalExtension, euicc: m.mintEUICC(func(c *x509.Certificate) {
			c.ExtraExtensions = append(c.ExtraExtensions, pkix.Extension{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Critical: true, Value: []byte{0x05, 0x00}})
		})},
		{name: "eUICC signed by another key", role: RoleEUICC, want: ErrInvalidSignature, euicc: m.issue(m.euiccTemplate(), &fakeEUM, m.euicc.PublicKey, otherSigner)},
		{name: "EUM pathLen 1 in Variant O", role: RoleEUM, want: ErrBasicConstraints, eum: m.mintEUM(func(c *x509.Certificate) {
			c.MaxPathLen, c.MaxPathLenZero = 1, false
		})},
		{name: "EUM not a CA", role: RoleEUM, want: ErrBasicConstraints, eum: m.mintEUM(func(c *x509.Certificate) {
			c.IsCA, c.MaxPathLenZero = false, false
		})},
		{name: "EUM digital signature", role: RoleEUM, want: ErrKeyUsage, eum: m.mintEUM(func(c *x509.Certificate) {
			c.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature
		})},
		{name: "EUM unknown policy", role: RoleEUM, want: ErrPolicy, eum: m.mintEUM(func(c *x509.Certificate) {
			c.ExtraExtensions = append(withoutExtension(c.ExtraExtensions, oidExtPolicies), policyExtension(t, OIDRoleDPAuthV2, true))
		})},
		{name: "EUM without name constraints", role: RoleEUICC, want: ErrNameConstraints, eum: m.mintEUM(func(c *x509.Certificate) {
			c.ExtraExtensions = withoutExtension(c.ExtraExtensions, oidExtNameConstr)
		})},
		{name: "EUM signed by another key", role: RoleEUM, want: ErrInvalidSignature, eum: m.issue(m.eumTemplate(), &fakeCI, m.eum.PublicKey, otherSigner)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			euicc, eum := tc.euicc, tc.eum
			if euicc == nil {
				euicc = readFixture(t, "variant_o", "CERT_EUICC_SIG_NIST.der")
			}

			if eum == nil {
				eum = realEUM
			}

			chain, err := s.VerifyEUICCChain(euicc, eum, mustHex(t, skiCIO), []Variant{VariantO}, testNow)
			if tc.want == nil {
				if err != nil {
					t.Fatalf("VerifyEUICCChain: %v", err)
				}

				if chain.EID != testEID {
					t.Fatalf("EID %s", chain.EID)
				}

				return
			}

			wantCertError(t, err, tc.role, tc.want)
		})
	}
}

func TestVerifyEUICCChainMintedVariantOv3EINs(t *testing.T) {
	s := newTestStore(t)
	ci := parseFixture(t, "variant_ov3", "CERT_CI_SIG_NIST.der")
	eum := parseFixture(t, "variant_ov3", "CERT_EUM_SIG_NIST.der")
	euicc := readFixture(t, "variant_ov3", "CERT_EUICC_SIG_NIST.der")

	ciKey, err := signer.LoadFile(filepath.Join("testdata", "variant_ov3", "SK_CI_SIG_NIST.pem"))
	if err != nil {
		t.Fatal(err)
	}

	m := &minter{t: t}
	nameConstraintsWithEIN := mustHex(t, "3032a030302ea42c302a31153013060355040a0c0c52535020546573742045554d3111300f060355040513083839303439303332")

	mint := func(eins []string, extra ...pkix.Extension) []byte {
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(44),
			RawSubject:            eum.RawSubject,
			NotBefore:             eum.NotBefore,
			NotAfter:              eum.NotAfter,
			KeyUsage:              x509.KeyUsageCertSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
			MaxPathLen:            1,
			SubjectKeyId:          eum.SubjectKeyId,
			ExtraExtensions:       append([]pkix.Extension{policyExtension(t, OIDRoleEUM, true)}, extra...),
		}

		if eins != nil {
			value, err := asn1.Marshal(eins)
			if err != nil {
				t.Fatal(err)
			}

			tmpl.ExtraExtensions = append(tmpl.ExtraExtensions, pkix.Extension{Id: OIDPermittedEINs, Value: value})
		}

		hasNC := false

		for _, e := range tmpl.ExtraExtensions {
			hasNC = hasNC || e.Id.Equal(oidExtNameConstr)
		}

		if !hasNC {
			for _, e := range eum.Extensions {
				if e.Id.Equal(oidExtNameConstr) {
					tmpl.ExtraExtensions = append(tmpl.ExtraExtensions, e)
				}
			}
		}

		return m.issue(tmpl, ci, eum.PublicKey, ciKey)
	}

	for _, tc := range []struct {
		name string
		eum  []byte
		want error
	}{
		{name: "fixture", eum: eum.Raw},
		{name: "minted baseline", eum: mint([]string{"89049032"})},
		{name: "second EIN matches", eum: mint([]string{"89001012", "890490"})},
		{name: "EIN does not match", eum: mint([]string{"89049099"}), want: ErrEIDNotPermitted},
		{name: "no permitted EINs", eum: mint(nil), want: ErrEIDNotPermitted},
		{name: "EIN only in name constraints", eum: mint(nil, pkix.Extension{Id: oidExtNameConstr, Critical: true, Value: nameConstraintsWithEIN}), want: ErrEIDNotPermitted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain, err := s.VerifyEUICCChain(euicc, tc.eum, mustHex(t, skiCIOv3), []Variant{VariantOv3}, testNow)
			if tc.want == nil {
				if err != nil || chain.Variant != VariantOv3 || chain.EID != testEID {
					t.Fatalf("VerifyEUICCChain = %+v, %v", chain, err)
				}

				return
			}

			wantCertError(t, err, RoleEUICC, tc.want)
		})
	}
}

func marshalKey(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()

	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}

	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
}
