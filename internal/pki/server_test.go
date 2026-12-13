package pki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"slices"
	"testing"

	"github.com/ellanetworks/esim/internal/signer"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

type generalName struct {
	dns string
	oid asn1.ObjectIdentifier
}

func sanExtension(t *testing.T, names ...generalName) pkix.Extension {
	t.Helper()

	var b cryptobyte.Builder

	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		for _, n := range names {
			if n.oid == nil {
				b.AddASN1(cbasn1.Tag(2).ContextSpecific(), func(b *cryptobyte.Builder) { b.AddBytes([]byte(n.dns)) })
				continue
			}

			der, err := asn1.Marshal(n.oid)
			if err != nil {
				t.Fatal(err)
			}

			b.AddASN1(cbasn1.Tag(8).ContextSpecific(), func(b *cryptobyte.Builder) { b.AddBytes(der[2:]) })
		}
	})

	value, err := b.Bytes()
	if err != nil {
		t.Fatal(err)
	}

	return pkix.Extension{Id: oidExtSubjectAltName, Value: value}
}

var testSMDPOID = asn1.ObjectIdentifier{2, 999, 10}

type serverMinter struct {
	t     *testing.T
	ci    *x509.Certificate
	ciKey *signer.FileSigner
	key   *ecdsa.PrivateKey
}

func newServerMinter(t *testing.T) *serverMinter {
	t.Helper()

	ciKey, err := signer.LoadFile("testdata/variant_o/SK_CI_SIG_NIST.pem")
	if err != nil {
		t.Fatal(err)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	return &serverMinter{t: t, ci: parseFixture(t, "variant_o", "CERT_CI_SIG_NIST.der"), ciKey: ciKey, key: key}
}

func (m *serverMinter) mint(role Role, edit func(*x509.Certificate)) []byte {
	m.t.Helper()

	fixture := map[Role]string{
		RoleDPAuth: "CERT_S_SM_DPauth_VARO_SIG_NIST.der",
		RoleDPPb:   "CERT_S_SM_DPpb_VARO_SIG_NIST.der",
		RoleDPTLS:  "CERT_S_SM_DP_VARO_TLS_NIST.der",
	}[role]
	base := parseFixture(m.t, "variant_o", fixture)

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(77),
		Subject:      base.Subject,
		NotBefore:    base.NotBefore,
		NotAfter:     base.NotAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		SubjectKeyId: []byte{1, 2, 3, 4},
	}

	for _, e := range base.Extensions {
		if e.Id.Equal(oidExtPolicies) || e.Id.Equal(oidExtSubjectAltName) || e.Id.Equal(oidExtExtKeyUsage) || e.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 31}) {
			tmpl.ExtraExtensions = append(tmpl.ExtraExtensions, e)
		}
	}

	if edit != nil {
		edit(tmpl)
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, m.ci, &m.key.PublicKey, m.ciKey)
	if err != nil {
		m.t.Fatalf("CreateCertificate: %v", err)
	}

	return der
}

func replaceExtension(exts []pkix.Extension, e pkix.Extension) []pkix.Extension {
	return append(withoutExtension(exts, e.Id), e)
}

func TestVerifyServerCertificateMinted(t *testing.T) {
	s := newTestStore(t)
	m := newServerMinter(t)

	tlsSAN := func(names ...generalName) func(*x509.Certificate) {
		return func(c *x509.Certificate) {
			c.ExtraExtensions = replaceExtension(c.ExtraExtensions, sanExtension(t, names...))
		}
	}

	for _, tc := range []struct {
		name string
		role Role
		der  []byte
		want error
	}{
		{name: "DPauth baseline", role: RoleDPAuth, der: m.mint(RoleDPAuth, nil)},
		{name: "DPauth without subjectAltName", role: RoleDPAuth, want: ErrSubjectAltName, der: m.mint(RoleDPAuth, func(c *x509.Certificate) {
			c.ExtraExtensions = withoutExtension(c.ExtraExtensions, oidExtSubjectAltName)
		})},
		{name: "DPauth subjectAltName with dNSName", role: RoleDPAuth, want: ErrSubjectAltName, der: m.mint(RoleDPAuth, func(c *x509.Certificate) {
			c.ExtraExtensions = replaceExtension(c.ExtraExtensions, sanExtension(t, generalName{oid: testSMDPOID}, generalName{dns: "smdp.example.com"}))
		})},
		{name: "DPpb subjectAltName without registeredID", role: RoleDPPb, want: ErrSubjectAltName, der: m.mint(RoleDPPb, func(c *x509.Certificate) {
			c.ExtraExtensions = replaceExtension(c.ExtraExtensions, sanExtension(t, generalName{dns: "smdp.example.com"}))
		})},
		{name: "DPpb two registeredIDs", role: RoleDPPb, want: ErrSubjectAltName, der: m.mint(RoleDPPb, func(c *x509.Certificate) {
			c.ExtraExtensions = replaceExtension(c.ExtraExtensions, sanExtension(t, generalName{oid: testSMDPOID}, generalName{oid: asn1.ObjectIdentifier{2, 999, 11}}))
		})},
		{name: "TLS baseline", role: RoleDPTLS, der: m.mint(RoleDPTLS, nil)},
		{name: "TLS without certificate policies", role: RoleDPTLS, der: m.mint(RoleDPTLS, func(c *x509.Certificate) {
			c.ExtraExtensions = withoutExtension(c.ExtraExtensions, oidExtPolicies)
		})},
		{name: "TLS with DPauth policy, not critical", role: RoleDPTLS, want: ErrPolicy, der: m.mint(RoleDPTLS, func(c *x509.Certificate) {
			c.ExtraExtensions = replaceExtension(c.ExtraExtensions, policyExtension(t, OIDRoleDPAuthV2, false))
		})},
		{name: "TLS policy critical", role: RoleDPTLS, want: ErrPolicy, der: m.mint(RoleDPTLS, func(c *x509.Certificate) {
			c.ExtraExtensions = replaceExtension(c.ExtraExtensions, policyExtension(t, OIDRoleDPTLSV2, true))
		})},
		{name: "TLS wildcard dNSName matching commonName", role: RoleDPTLS, der: m.mint(RoleDPTLS, func(c *x509.Certificate) {
			c.Subject.CommonName = "*.example.com"
			tlsSAN(generalName{dns: "smdp.example.com"}, generalName{dns: "*.example.com"}, generalName{oid: testSMDPOID})(c)
		})},
		{name: "TLS commonName in other case", role: RoleDPTLS, der: m.mint(RoleDPTLS, func(c *x509.Certificate) {
			c.Subject.CommonName = "TestSMDPplus1.Example.com"
		})},
		{name: "TLS commonName not a dNSName", role: RoleDPTLS, want: ErrSubjectAltName, der: m.mint(RoleDPTLS, func(c *x509.Certificate) {
			c.Subject.CommonName = "other.example.com"
		})},
		{name: "TLS without dNSName", role: RoleDPTLS, want: ErrSubjectAltName, der: m.mint(RoleDPTLS, tlsSAN(generalName{oid: testSMDPOID}))},
		{name: "TLS without registeredID", role: RoleDPTLS, want: ErrSubjectAltName, der: m.mint(RoleDPTLS, tlsSAN(generalName{dns: "testsmdpplus1.example.com"}))},
		{name: "TLS two registeredIDs", role: RoleDPTLS, want: ErrSubjectAltName, der: m.mint(RoleDPTLS, tlsSAN(
			generalName{dns: "testsmdpplus1.example.com"}, generalName{oid: testSMDPOID}, generalName{oid: asn1.ObjectIdentifier{2, 999, 11}},
		))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain, err := s.VerifyServerCertificate(tc.der, tc.role, testNow)
			if tc.want == nil {
				if err != nil {
					t.Fatalf("VerifyServerCertificate: %v", err)
				}

				if !chain.SMDPOID.Equal(testSMDPOID) {
					t.Fatalf("SM-DP+ OID %s", chain.SMDPOID)
				}

				return
			}

			wantCertError(t, err, tc.role, tc.want)
		})
	}
}

func TestCheckDPCertificatePair(t *testing.T) {
	auth := parseFixture(t, "variant_o", "CERT_S_SM_DPauth_VARO_SIG_NIST.der")
	pb := parseFixture(t, "variant_o", "CERT_S_SM_DPpb_VARO_SIG_NIST.der")
	tls := parseFixture(t, "variant_o", "CERT_S_SM_DP_VARO_TLS_NIST.der")
	m := newServerMinter(t)

	if err := CheckDPCertificatePair(auth, pb); err != nil {
		t.Fatalf("SGP.26 pair: %v", err)
	}

	mintPb := func(edit func(*x509.Certificate)) *x509.Certificate {
		cert, err := x509.ParseCertificate(m.mint(RoleDPPb, edit))
		if err != nil {
			t.Fatal(err)
		}

		return cert
	}

	if err := CheckDPCertificatePair(auth, mintPb(nil)); err != nil {
		t.Fatalf("pair differing in serial and key: %v", err)
	}

	for name, other := range map[string]*x509.Certificate{
		"other subject":   mintPb(func(c *x509.Certificate) { c.Subject.CommonName = "Other name" }),
		"TLS certificate": tls,
		"other SM-DP+ OID": mintPb(func(c *x509.Certificate) {
			c.ExtraExtensions = replaceExtension(c.ExtraExtensions, sanExtension(t, generalName{oid: asn1.ObjectIdentifier{2, 999, 11}}))
		}),
		"no CRL distribution points": mintPb(func(c *x509.Certificate) {
			c.ExtraExtensions = withoutExtension(c.ExtraExtensions, asn1.ObjectIdentifier{2, 5, 29, 31})
		}),
		"policies not critical": mintPb(func(c *x509.Certificate) {
			c.ExtraExtensions = replaceExtension(c.ExtraExtensions, policyExtension(t, OIDRoleDPPbV2, false))
		}),
		"other issuer": func() *x509.Certificate {
			c := *pb

			c.RawIssuer = append([]byte{}, auth.RawSubject...)

			return &c
		}(),
		"other key algorithm parameters": func() *x509.Certificate {
			c := *pb
			c.RawSubjectPublicKeyInfo = slices.Clone(c.RawSubjectPublicKeyInfo)
			i := bytes.Index(c.RawSubjectPublicKeyInfo, []byte{0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07})
			c.RawSubjectPublicKeyInfo[i+7] ^= 1

			return &c
		}(),
	} {
		if err := CheckDPCertificatePair(auth, other); !errors.Is(err, ErrDPCertificateMismatch) {
			t.Errorf("%s: CheckDPCertificatePair = %v, want ErrDPCertificateMismatch", name, err)
		}
	}
}

func TestCheckDPTLSSubject(t *testing.T) {
	auth := parseFixture(t, "variant_o", "CERT_S_SM_DPauth_VARO_SIG_NIST.der")
	tls := parseFixture(t, "variant_o", "CERT_S_SM_DP_VARO_TLS_NIST.der")
	m := newServerMinter(t)

	if err := CheckDPTLSSubject(tls, auth); err != nil {
		t.Fatalf("SGP.26 TLS and DPauth: %v", err)
	}

	for name, subject := range map[string]pkix.Name{
		"other organization":   {Organization: []string{"Other"}, CommonName: "testsmdpplus1.example.com"},
		"extra country":        {Country: []string{"US"}, Organization: []string{"ACME"}, CommonName: "testsmdpplus1.example.com"},
		"missing organization": {CommonName: "testsmdpplus1.example.com"},
	} {
		cert, err := x509.ParseCertificate(m.mint(RoleDPTLS, func(c *x509.Certificate) { c.Subject = subject }))
		if err != nil {
			t.Fatal(err)
		}

		if err := CheckDPTLSSubject(cert, auth); !errors.Is(err, ErrDPCertificateMismatch) {
			t.Errorf("%s: CheckDPTLSSubject = %v, want ErrDPCertificateMismatch", name, err)
		}
	}

	cert, err := x509.ParseCertificate(m.mint(RoleDPTLS, func(c *x509.Certificate) {
		c.Subject = pkix.Name{Organization: []string{" acme "}, CommonName: "testsmdpplus1.example.com"}
	}))
	if err != nil {
		t.Fatal(err)
	}

	if err := CheckDPTLSSubject(cert, auth); err != nil {
		t.Fatalf("organization differing in case and spaces: %v", err)
	}
}

func TestCIKeyUsage(t *testing.T) {
	ci := parseFixture(t, "variant_o", "CERT_CI_SIG_NIST.der")

	ciKey, err := signer.LoadFile("testdata/variant_o/SK_CI_SIG_NIST.pem")
	if err != nil {
		t.Fatal(err)
	}

	mint := func(usage x509.KeyUsage) []byte {
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(5),
			Subject:               ci.Subject,
			NotBefore:             ci.NotBefore,
			NotAfter:              ci.NotAfter,
			KeyUsage:              usage,
			BasicConstraintsValid: true,
			IsCA:                  true,
			MaxPathLen:            -1,
			SubjectKeyId:          ci.SubjectKeyId,
			ExtraExtensions:       []pkix.Extension{policyExtension(t, OIDRoleCI, true)},
		}

		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, ci.PublicKey, ciKey)
		if err != nil {
			t.Fatal(err)
		}

		return der
	}

	for name, usage := range map[string]x509.KeyUsage{
		"keyCertSign only":        x509.KeyUsageCertSign,
		"keyCertSign and cRLSign": x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	} {
		if _, err := NewStore().Add(mint(usage)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	for name, usage := range map[string]x509.KeyUsage{
		"cRLSign only":                     x509.KeyUsageCRLSign,
		"keyCertSign and digitalSignature": x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	} {
		_, err := NewStore().Add(mint(usage))
		wantCertError(t, err, RoleCI, ErrKeyUsage)

		if !bytes.Contains([]byte(err.Error()), []byte("want {keyCertSign}")) {
			t.Errorf("%s: error %q does not name the key usages", name, err)
		}
	}
}

func TestKeyUsageString(t *testing.T) {
	for usage, want := range map[x509.KeyUsage]string{
		0:                             "none",
		x509.KeyUsageDigitalSignature: "{digitalSignature}",
		x509.KeyUsageCertSign | x509.KeyUsageCRLSign: "{keyCertSign, cRLSign}",
		x509.KeyUsageKeyAgreement | 1<<12:            "{keyAgreement, unknown(4096)}",
	} {
		if got := keyUsageString(usage); got != want {
			t.Errorf("keyUsageString(%d) = %q, want %q", usage, got, want)
		}
	}
}

func TestSGP26BrainpoolNotYetSupported(t *testing.T) {
	s := newTestStore(t)
	euiccO := readFixture(t, "variant_o", "CERT_EUICC_SIG_NIST.der")
	eumO := readFixture(t, "variant_o", "CERT_EUM_SIG_NIST.der")

	check := func(t *testing.T, err error, role Role) {
		t.Helper()

		wantCertError(t, err, role, signer.ErrUnsupportedCurve)

		var curveErr *signer.UnsupportedCurveError
		if !errors.As(err, &curveErr) || curveErr.Curve != "brainpoolP256r1" {
			t.Fatalf("error %v, want brainpoolP256r1", err)
		}
	}

	t.Run("CERT_CI_SIG_BRP", func(t *testing.T) {
		_, err := NewStore().Add(readFixture(t, "variant_o", "CERT_CI_SIG_BRP.der"))
		check(t, err, RoleCI)
	})

	t.Run("CERT_EUM_SIG_BRP", func(t *testing.T) {
		_, err := s.VerifyEUICCChain(euiccO, readFixture(t, "variant_o", "CERT_EUM_SIG_BRP.der"), mustHex(t, skiCIO), allVariants, testNow)
		check(t, err, RoleEUM)
	})

	t.Run("CERT_EUICC_SIG_BRP", func(t *testing.T) {
		_, err := s.VerifyEUICCChain(readFixture(t, "variant_o", "CERT_EUICC_SIG_BRP.der"), eumO, mustHex(t, skiCIO), allVariants, testNow)
		check(t, err, RoleEUICC)
	})

	t.Run("CERT_S_SM_DPauth_VARO_SIG_BRP", func(t *testing.T) {
		_, err := s.VerifyServerCertificate(readFixture(t, "variant_o", "CERT_S_SM_DPauth_VARO_SIG_BRP.der"), RoleDPAuth, testNow)
		check(t, err, RoleDPAuth)
	})
}
