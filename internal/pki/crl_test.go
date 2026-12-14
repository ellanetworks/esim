package pki

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/ellanetworks/esim/internal/signer"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

const (
	crl1 = "http://ci.test.example.com/CRL-1.crl"
	crl2 = "http://ci.test.example.com/CRL-2.crl"
)

func ciKey(t *testing.T, variant string) crypto.Signer {
	t.Helper()

	key, err := signer.LoadFile(filepath.Join("testdata", variant, "SK_CI_SIG_NIST.pem"))
	if err != nil {
		t.Fatal(err)
	}

	return key
}

func revoked(serials ...*big.Int) []x509.RevocationListEntry {
	var out []x509.RevocationListEntry

	for _, s := range serials {
		out = append(out, x509.RevocationListEntry{SerialNumber: s, RevocationTime: testNow.Add(-2 * time.Hour)})
	}

	return out
}

func sgp26CRL(t *testing.T, edit func(*CRLTemplate), urls ...string) []byte {
	t.Helper()

	tmpl := CRLTemplate{
		URLs: urls, Number: big.NewInt(2024), ThisUpdate: testNow.Add(-time.Hour), NextUpdate: testNow.Add(1095 * 24 * time.Hour),
	}

	if edit != nil {
		edit(&tmpl)
	}

	der, err := createCRL(tmpl, parseFixture(t, "variant_o", "CERT_CI_SIG_NIST.der"), ciKey(t, "variant_o"), true)
	if err != nil {
		t.Fatal(err)
	}

	return der
}

func TestCreateCRLAuthorityKeyIdentifierNotCritical(t *testing.T) {
	ci := parseFixture(t, "variant_o", "CERT_CI_SIG_NIST.der")

	tmpl := CRLTemplate{URLs: []string{crl1}, Number: big.NewInt(1), ThisUpdate: testNow.Add(-time.Hour), NextUpdate: testNow.Add(time.Hour)}

	der, err := CreateCRL(tmpl, ci, ciKey(t, "variant_o"))
	if err != nil {
		t.Fatal(err)
	}

	list, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatalf("the standard library: %v", err)
	}

	i := slices.IndexFunc(list.Extensions, func(e pkix.Extension) bool { return e.Id.Equal(oidExtAuthorityKeyID) })
	if i < 0 || list.Extensions[i].Critical {
		t.Fatalf("authority key identifier = %+v", list.Extensions)
	}

	for name, der := range map[string][]byte{"non-critical": der, "critical": sgp26CRL(t, nil, crl1)} {
		crl, err := ParseCRL(der, ci)
		if err != nil {
			t.Fatalf("%s authority key identifier: %v", name, err)
		}

		if !slices.Equal(crl.List.AuthorityKeyId, ci.SubjectKeyId) {
			t.Fatalf("%s authority key identifier = %X", name, crl.List.AuthorityKeyId)
		}
	}
}

func TestParseCRLSGP26(t *testing.T) {
	ci := parseFixture(t, "variant_o", "CERT_CI_SIG_NIST.der")
	eum := parseFixture(t, "variant_o", "CERT_EUM_SIG_NIST.der")
	dpAuth := parseFixture(t, "variant_o", "CERT_S_SM_DPauth_VARO_SIG_NIST.der")

	der := sgp26CRL(t, nil, crl1)

	if _, err := x509.ParseRevocationList(der); err == nil {
		t.Fatal("the standard library parsed a CRL with a critical authority key identifier")
	}

	crl, err := ParseCRL(der, ci)
	if err != nil {
		t.Fatal(err)
	}

	if crl.List.Number.Int64() != 2024 || !slices.Equal(crl.URLs, []string{crl1}) || !crl.List.NextUpdate.Equal(testNow.Add(1095*24*time.Hour)) {
		t.Fatalf("number %s, URLs %v, nextUpdate %s", crl.List.Number, crl.URLs, crl.List.NextUpdate)
	}

	if !crl.Covers(ci) || !crl.Covers(dpAuth) || crl.Covers(eum) {
		t.Fatalf("covers CI %t, DPauth %t, EUM %t", crl.Covers(ci), crl.Covers(dpAuth), crl.Covers(eum))
	}

	if crl.Revoked(ci) || crl.Revoked(dpAuth) {
		t.Fatal("an empty CRL lists a certificate")
	}

	expDate, err := asn1.Marshal(eum.NotAfter.UTC())
	if err != nil {
		t.Fatal(err)
	}

	crl, err = ParseCRL(sgp26CRL(t, func(c *CRLTemplate) {
		c.Revoked = revoked(eum.SerialNumber)
		c.Revoked[0].ExtraExtensions = []pkix.Extension{{Id: oidRSPExpDate, Critical: true, Value: expDate}}
	}, crl2), ci)
	if err != nil {
		t.Fatalf("critical id-rsp-expDate entry extension: %v", err)
	}

	if !crl.Covers(eum) || !crl.Revoked(eum) || crl.Revoked(ci) {
		t.Fatalf("EUM covered %t, revoked %t", crl.Covers(eum), crl.Revoked(eum))
	}
}

func TestParseCRLStandardLibrary(t *testing.T) {
	ci := parseFixture(t, "variant_o", "CERT_CI_SIG_NIST.der")
	eum := parseFixture(t, "variant_o", "CERT_EUM_SIG_NIST.der")

	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(7), ThisUpdate: testNow.Add(-time.Hour), NextUpdate: testNow.Add(time.Hour),
		RevokedCertificateEntries: revoked(eum.SerialNumber),
		ExtraExtensions:           []pkix.Extension{{Id: oidExtIssuingDP, Critical: true, Value: issuingDP(t, crl2)}},
	}, ci, ciKey(t, "variant_o"))
	if err != nil {
		t.Fatal(err)
	}

	if _, err := x509.ParseRevocationList(der); err != nil {
		t.Fatalf("the standard library: %v", err)
	}

	crl, err := ParseCRL(der, ci)
	if err != nil {
		t.Fatal(err)
	}

	if !crl.Revoked(eum) || crl.List.Number.Int64() != 7 {
		t.Fatalf("revoked %t, number %s", crl.Revoked(eum), crl.List.Number)
	}
}

func issuingDP(t *testing.T, urls ...string) []byte {
	t.Helper()

	der, err := crlExtensions(CRLTemplate{URLs: urls, Number: big.NewInt(0)}, &x509.Certificate{}, false)
	if err != nil {
		t.Fatal(err)
	}

	return der[2].Value
}

func TestParseCRLRejects(t *testing.T) {
	ci := parseFixture(t, "variant_o", "CERT_CI_SIG_NIST.der")
	ciOv3 := parseFixture(t, "variant_ov3", "CERT_CI_SIG_NIST.der")
	unknown := pkix.Extension{Id: asn1.ObjectIdentifier{2, 999, 1}, Critical: true, Value: []byte{5, 0}}

	withoutIDP, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: testNow, NextUpdate: testNow.Add(time.Hour),
	}, ci, ciKey(t, "variant_o"))
	if err != nil {
		t.Fatal(err)
	}

	otherIssuer, err := CreateCRL(CRLTemplate{URLs: []string{crl1}, Number: big.NewInt(1), ThisUpdate: testNow, NextUpdate: testNow.Add(time.Hour)},
		ciOv3, ciKey(t, "variant_ov3"))
	if err != nil {
		t.Fatal(err)
	}

	badSignature, err := CreateCRL(CRLTemplate{URLs: []string{crl1}, Number: big.NewInt(1), ThisUpdate: testNow, NextUpdate: testNow.Add(time.Hour)},
		ci, ciKey(t, "variant_ov3"))
	if err != nil {
		t.Fatal(err)
	}

	for name, der := range map[string][]byte{
		"other issuer":                  otherIssuer,
		"bad signature":                 badSignature,
		"no issuing distribution point": withoutIDP,
		"unknown critical extension":    sgp26CRL(t, func(c *CRLTemplate) { c.ExtraExtensions = []pkix.Extension{unknown} }, crl1),
		"delta CRL": sgp26CRL(t, func(c *CRLTemplate) {
			c.ExtraExtensions = []pkix.Extension{{Id: oidExtDeltaCRL, Critical: true, Value: []byte{2, 1, 1}}}
		}, crl1),
		"partial CRL": sgp26CRL(t, func(c *CRLTemplate) {
			c.ExtraExtensions = []pkix.Extension{{Id: oidRSPPartialCRL, Value: []byte{2, 1, 1}}}
		}, crl1),
		"unknown critical entry extension": sgp26CRL(t, func(c *CRLTemplate) {
			c.Revoked = revoked(big.NewInt(1))
			c.Revoked[0].ExtraExtensions = []pkix.Extension{unknown}
		}, crl1),
		"no nextUpdate": withoutNextUpdate(t),
		"truncated":     sgp26CRL(t, nil, crl1)[:40],
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseCRL(der, ci); !errors.Is(err, ErrInvalidCRL) {
				t.Fatalf("ParseCRL = %v, want ErrInvalidCRL", err)
			}
		})
	}
}

func withoutNextUpdate(t *testing.T) []byte {
	t.Helper()

	return sgp26CRL(t, func(c *CRLTemplate) { c.NextUpdate = time.Time{} }, crl1)
}

func TestParseIssuingDP(t *testing.T) {
	idp := func(fields func(b *cryptobyte.Builder)) []byte {
		var b cryptobyte.Builder

		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1(cbasn1.Tag(0).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) {
				b.AddASN1(cbasn1.Tag(0).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) {
					b.AddASN1(cbasn1.Tag(6).ContextSpecific(), func(b *cryptobyte.Builder) { b.AddBytes([]byte(crl1)) })
				})
			})
			fields(b)
		})

		return b.BytesOrPanic()
	}
	flag := func(tag uint8) func(b *cryptobyte.Builder) {
		return func(b *cryptobyte.Builder) {
			b.AddASN1(cbasn1.Tag(tag).ContextSpecific(), func(b *cryptobyte.Builder) { b.AddUint8(0xff) })
		}
	}

	c := &CRL{}
	if err := c.parseIssuingDP(idp(flag(2))); err != nil || !c.caOnly || c.userOnly {
		t.Fatalf("onlyContainsCACerts: %v, %+v", err, c)
	}

	if c.Covers(parseFixture(t, "variant_o", "CERT_S_SM_DPauth_VARO_SIG_NIST.der")) {
		t.Fatal("a CA-only CRL covers an end-entity certificate")
	}

	for name, value := range map[string][]byte{
		"indirect":        idp(flag(4)),
		"attribute certs": idp(flag(5)),
		"some reasons": idp(func(b *cryptobyte.Builder) {
			b.AddASN1(cbasn1.Tag(3).ContextSpecific(), func(b *cryptobyte.Builder) { b.AddBytes([]byte{0, 0x80}) })
		}),
	} {
		if err := (&CRL{}).parseIssuingDP(value); !errors.Is(err, ErrInvalidCRL) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestDecodeCRL(t *testing.T) {
	der := sgp26CRL(t, nil, crl1)
	other := sgp26CRL(t, nil, crl2)

	var b cryptobyte.Builder

	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) { b.AddBytes(der) })
	segmented := b.BytesOrPanic()

	b = cryptobyte.Builder{}
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) { b.AddBytes(der); b.AddBytes(other) })
	twoSegments := b.BytesOrPanic()

	b64 := base64.StdEncoding.EncodeToString(der)

	for name, data := range map[string][]byte{
		"DER":            der,
		"PEM":            pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}),
		"base64":         []byte(b64 + "\n"),
		"wrapped base64": []byte(b64[:64] + "\r\n" + b64[64:]),
		"segmented":      segmented,
		"segmented, b64": []byte(base64.StdEncoding.EncodeToString(segmented)),
	} {
		got, err := DecodeCRL(data)
		if err != nil || !slices.Equal(got, der) {
			t.Errorf("%s: %v", name, err)
		}
	}

	for name, data := range map[string][]byte{"two segments": twoSegments, "not base64": []byte("not a CRL"), "trailing": append(slices.Clone(der), 0)} {
		if _, err := DecodeCRL(data); !errors.Is(err, ErrInvalidCRL) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

type crlServer struct {
	t        *testing.T
	mu       sync.Mutex
	bodies   map[string][]byte
	requests map[string]int
}

func (s *crlServer) set(u string, der []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if der == nil {
		delete(s.bodies, u)

		return
	}

	s.bodies[u] = []byte(base64.StdEncoding.EncodeToString(der))
}

func (s *crlServer) count(u string) int {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.requests[u]
}

func (s *crlServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	u := "http://" + r.Host + r.URL.Path
	s.requests[u]++

	body, ok := s.bodies[u]
	if !ok {
		http.NotFound(w, r)

		return
	}

	_, _ = w.Write(body)
}

type redirect struct{ target *url.URL }

func (r redirect) RoundTrip(req *http.Request) (*http.Response, error) {
	out := req.Clone(req.Context())
	out.URL.Scheme, out.URL.Host = r.target.Scheme, r.target.Host
	out.Host = req.URL.Host

	return http.DefaultTransport.RoundTrip(out)
}

func newCRLEnv(t *testing.T) (*Store, *CRLChecker, *crlServer) {
	t.Helper()

	cs := &crlServer{t: t, bodies: map[string][]byte{}, requests: map[string]int{}}
	srv := httptest.NewServer(cs)
	t.Cleanup(srv.Close)

	target, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}

	s := newTestStore(t)

	c, err := NewCRLChecker(s, nil, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}

	c.client = &http.Client{Transport: redirect{target: target}}
	s.SetRevocationChecker(c)

	return s, c, cs
}

func verifyO(t *testing.T, s *Store, now time.Time) error {
	t.Helper()

	_, err := s.VerifyEUICCChain(readFixture(t, "variant_o", "CERT_EUICC_SIG_NIST.der"), readFixture(t, "variant_o", "CERT_EUM_SIG_NIST.der"),
		mustHex(t, skiCIO), []Variant{VariantO}, now)

	return err
}

func TestCRLCheckerEUICCChain(t *testing.T) {
	ci := parseFixture(t, "variant_o", "CERT_CI_SIG_NIST.der")
	eum := parseFixture(t, "variant_o", "CERT_EUM_SIG_NIST.der")

	s, _, cs := newCRLEnv(t)
	cs.set(crl1, sgp26CRL(t, nil, crl1))
	cs.set(crl2, sgp26CRL(t, nil, crl2))

	if err := verifyO(t, s, testNow); err != nil {
		t.Fatalf("nothing revoked: %v", err)
	}

	for _, tc := range []struct {
		name string
		url  string
		der  []byte
		role Role
		want error
	}{
		{"EUM revoked", crl2, sgp26CRL(t, func(c *CRLTemplate) { c.Revoked = revoked(eum.SerialNumber) }, crl2), RoleEUM, ErrRevoked},
		{"CI revoked", crl1, sgp26CRL(t, func(c *CRLTemplate) { c.Revoked = revoked(ci.SerialNumber) }, crl1), RoleCI, ErrRevoked},
		{"EUM CRL missing", crl2, nil, RoleEUM, ErrCRLUnavailable},
		{"CI CRLs missing", "", nil, RoleCI, ErrCRLUnavailable},
		{"EUM CRL for another URL", crl2, sgp26CRL(t, nil, crl1), RoleEUM, ErrCRLUnavailable},
		{"EUM CRL stale", crl2, sgp26CRL(t, func(c *CRLTemplate) { c.NextUpdate = testNow.Add(-time.Minute) }, crl2), RoleEUM, ErrCRLUnavailable},
		{"EUM CRL not yet issued", crl2, sgp26CRL(t, func(c *CRLTemplate) { c.ThisUpdate = testNow.Add(time.Hour) }, crl2), RoleEUM, ErrCRLUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _, cs := newCRLEnv(t)
			cs.set(crl1, sgp26CRL(t, nil, crl1))
			cs.set(crl2, sgp26CRL(t, nil, crl2))

			if tc.url == "" {
				cs.set(crl1, nil)
				cs.set(crl2, nil)
			} else {
				cs.set(tc.url, tc.der)
			}

			wantCertError(t, verifyO(t, s, testNow), tc.role, tc.want)
		})
	}
}

func TestCRLCheckerServerCertificate(t *testing.T) {
	dpAuth := parseFixture(t, "variant_o", "CERT_S_SM_DPauth_VARO_SIG_NIST.der")

	s, _, cs := newCRLEnv(t)
	cs.set(crl1, sgp26CRL(t, func(c *CRLTemplate) { c.Revoked = revoked(dpAuth.SerialNumber) }, crl1))

	_, err := s.VerifyServerCertificate(dpAuth.Raw, RoleDPAuth, testNow)
	wantCertError(t, err, RoleDPAuth, ErrRevoked)

	if _, err := s.VerifyServerCertificate(readFixture(t, "variant_o", "CERT_S_SM_DPpb_VARO_SIG_NIST.der"), RoleDPPb, testNow); err != nil {
		t.Fatalf("DPpb not revoked: %v", err)
	}

	m := newServerMinter(t)
	withoutDP := m.mint(RoleDPAuth, func(c *x509.Certificate) {
		c.ExtraExtensions = withoutExtension(c.ExtraExtensions, asn1.ObjectIdentifier{2, 5, 29, 31})
	})

	_, err = s.VerifyServerCertificate(withoutDP, RoleDPAuth, testNow)
	wantCertError(t, err, RoleDPAuth, ErrCRLUnavailable)
}

func TestCRLCheckerVariantOv3CIWithoutDistributionPoint(t *testing.T) {
	s, _, cs := newCRLEnv(t)
	cs.set(crl2, func() []byte {
		der, err := CreateCRL(CRLTemplate{URLs: []string{crl2}, Number: big.NewInt(1), ThisUpdate: testNow.Add(-time.Hour), NextUpdate: testNow.Add(time.Hour)},
			parseFixture(t, "variant_ov3", "CERT_CI_SIG_NIST.der"), ciKey(t, "variant_ov3"))
		if err != nil {
			t.Fatal(err)
		}

		return der
	}())

	if _, err := s.VerifyEUICCChain(readFixture(t, "variant_ov3", "CERT_EUICC_SIG_NIST.der"), readFixture(t, "variant_ov3", "CERT_EUM_SIG_NIST.der"),
		mustHex(t, skiCIOv3), []Variant{VariantOv3}, testNow); err != nil {
		t.Fatal(err)
	}
}

func TestCRLCheckerRefresh(t *testing.T) {
	s, c, cs := newCRLEnv(t)
	cs.set(crl1, sgp26CRL(t, func(c *CRLTemplate) { c.NextUpdate = testNow.Add(10 * time.Hour) }, crl1))
	cs.set(crl2, sgp26CRL(t, func(c *CRLTemplate) { c.NextUpdate = testNow.Add(30 * time.Minute) }, crl2))

	if err := verifyO(t, s, testNow); err != nil {
		t.Fatal(err)
	}

	if cs.count(crl1) != 1 || cs.count(crl2) != 1 {
		t.Fatalf("requests %d %d", cs.count(crl1), cs.count(crl2))
	}

	wantNextUpdate(t, c, crl2, testNow.Add(30*time.Minute))

	c.Refresh(t.Context(), testNow.Add(10*time.Minute))

	if cs.count(crl1) != 1 || cs.count(crl2) != 1 {
		t.Fatalf("refreshed early: %d %d", cs.count(crl1), cs.count(crl2))
	}

	cs.set(crl2, sgp26CRL(t, func(c *CRLTemplate) { c.Number = big.NewInt(2025); c.NextUpdate = testNow.Add(3 * time.Hour) }, crl2))
	c.Refresh(t.Context(), testNow.Add(30*time.Minute))

	if cs.count(crl1) != 1 || cs.count(crl2) != 2 {
		t.Fatalf("refresh at nextUpdate: %d %d", cs.count(crl1), cs.count(crl2))
	}

	c.Refresh(t.Context(), testNow.Add(time.Hour))

	if cs.count(crl1) != 2 {
		t.Fatalf("hourly refresh: %d", cs.count(crl1))
	}

	wantNextUpdate(t, c, crl2, testNow.Add(3*time.Hour))

	if err := verifyO(t, s, testNow.Add(90*time.Minute)); err != nil {
		t.Fatalf("after refresh: %v", err)
	}

	cs.set(crl2, sgp26CRL(t, func(c *CRLTemplate) { c.NextUpdate = testNow.Add(4 * time.Hour) }, crl2))
	c.Refresh(t.Context(), testNow.Add(3*time.Hour+time.Minute))

	wantCertError(t, verifyO(t, s, testNow.Add(3*time.Hour+time.Minute)), RoleEUM, ErrCRLUnavailable)

	before := cs.count(crl2)

	wantCertError(t, verifyO(t, s, testNow.Add(3*time.Hour+90*time.Second)), RoleEUM, ErrCRLUnavailable)

	if cs.count(crl2) != before {
		t.Fatal("fetched again inside the retry period")
	}

	cs.set(crl2, sgp26CRL(t, func(c *CRLTemplate) { c.Number = big.NewInt(2026); c.NextUpdate = testNow.Add(5 * time.Hour) }, crl2))

	if err := verifyO(t, s, testNow.Add(3*time.Hour+3*time.Minute)); err != nil {
		t.Fatalf("after a newer CRL: %v", err)
	}
}

func TestCRLCheckerFiles(t *testing.T) {
	eum := parseFixture(t, "variant_o", "CERT_EUM_SIG_NIST.der")
	dir := t.TempDir()

	write := func(name string, der []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}

		return path
	}

	files := []string{
		write("crl1.crl", sgp26CRL(t, nil, crl1)),
		write("crl2.crl", sgp26CRL(t, func(c *CRLTemplate) { c.Revoked = revoked(eum.SerialNumber) }, crl2)),
	}

	s := newTestStore(t)

	c, err := NewCRLChecker(s, files, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}

	c.client = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Error("fetched a CRL that a file provides")

		return nil, io.EOF
	})}
	s.SetRevocationChecker(c)

	wantCertError(t, verifyO(t, s, testNow), RoleEUM, ErrRevoked)
	wantNextUpdate(t, c, crl1, testNow.Add(1095*24*time.Hour))

	if err := os.WriteFile(files[1], pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: sgp26CRL(t, func(c *CRLTemplate) {
		c.Number = big.NewInt(2025)
	}, crl2)}), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.Chtimes(files[1], time.Now(), time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}

	c.Refresh(t.Context(), testNow)

	if err := verifyO(t, s, testNow); err != nil {
		t.Fatalf("after the file was replaced: %v", err)
	}

	unknown, err := CreateCRL(CRLTemplate{URLs: []string{crl1}, Number: big.NewInt(1), ThisUpdate: testNow, NextUpdate: testNow.Add(time.Hour)},
		parseFixture(t, "variant_o", "CERT_EUM_SIG_NIST.der"), ciKey(t, "variant_o"))
	if err != nil {
		t.Fatal(err)
	}

	if _, err := NewCRLChecker(s, []string{write("unknown.crl", unknown)}, slog.New(slog.DiscardHandler)); !errors.Is(err, ErrInvalidCRL) {
		t.Fatalf("CRL of an unknown issuer = %v", err)
	}
}

func TestCRLCheckerNextUpdateWithoutCRL(t *testing.T) {
	s, c, _ := newCRLEnv(t)

	wantCertError(t, verifyO(t, s, testNow), RoleCI, ErrCRLUnavailable)
	wantNextUpdate(t, c, crl1, time.Unix(0, 0))
}

func wantNextUpdate(t *testing.T, c *CRLChecker, u string, want time.Time) {
	t.Helper()

	if got := testutil.ToFloat64(c.expiry.WithLabelValues(u)); got != float64(want.Unix()) {
		t.Fatalf("next update of %s = %v, want %v", u, got, want.Unix())
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
