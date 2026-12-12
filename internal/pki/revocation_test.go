package pki

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"testing"
	"time"
)

type fakeRevocation struct {
	revoked []*x509.Certificate
	err     error
	calls   []string
}

func (f *fakeRevocation) CheckRevocation(cert, issuer *x509.Certificate, _ time.Time) error {
	if !bytes.Equal(cert.RawIssuer, issuer.RawSubject) {
		return fmt.Errorf("issuer %q passed for %q", issuer.Subject, cert.Subject)
	}

	f.calls = append(f.calls, cert.Subject.CommonName)

	if f.err != nil {
		return f.err
	}

	for _, r := range f.revoked {
		if r.Equal(cert) {
			return fmt.Errorf("%w: serial %s", ErrRevoked, cert.SerialNumber)
		}
	}

	return nil
}

func TestRevocationEUICCChain(t *testing.T) {
	euiccDER := readFixture(t, "variant_o", "CERT_EUICC_SIG_NIST.der")
	eumDER := readFixture(t, "variant_o", "CERT_EUM_SIG_NIST.der")
	ci := parseFixture(t, "variant_o", "CERT_CI_SIG_NIST.der")
	eum := parseFixture(t, "variant_o", "CERT_EUM_SIG_NIST.der")
	euicc := parseFixture(t, "variant_o", "CERT_EUICC_SIG_NIST.der")

	verify := func(rc RevocationChecker) error {
		s := newTestStore(t)
		s.SetRevocationChecker(rc)

		_, err := s.VerifyEUICCChain(euiccDER, eumDER, mustHex(t, skiCIO), []Variant{VariantO}, testNow)

		return err
	}

	good := &fakeRevocation{}
	if err := verify(good); err != nil {
		t.Fatalf("nothing revoked: %v", err)
	}

	if want := []string{"Test CI", "EUM Test", "Test eUICC"}; fmt.Sprint(good.calls) != fmt.Sprint(want) {
		t.Fatalf("checked %v, want %v", good.calls, want)
	}

	for _, tc := range []struct {
		name    string
		revoked *x509.Certificate
		role    Role
	}{
		{name: "CI", revoked: ci, role: RoleCI},
		{name: "EUM", revoked: eum, role: RoleEUM},
		{name: "eUICC", revoked: euicc, role: RoleEUICC},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wantCertError(t, verify(&fakeRevocation{revoked: []*x509.Certificate{tc.revoked}}), tc.role, ErrRevoked)
		})
	}

	unavailable := errors.New("CRL unavailable")
	wantCertError(t, verify(&fakeRevocation{err: unavailable}), RoleCI, unavailable)
}

func TestRevocationServerCertificate(t *testing.T) {
	ci := parseFixture(t, "variant_o", "CERT_CI_SIG_NIST.der")
	dpAuthDER := readFixture(t, "variant_o", "CERT_S_SM_DPauth_VARO_SIG_NIST.der")
	dpAuth := parseFixture(t, "variant_o", "CERT_S_SM_DPauth_VARO_SIG_NIST.der")
	tlsDER := readFixture(t, "variant_o", "CERT_S_SM_DP_VARO_TLS_NIST.der")
	tls := parseFixture(t, "variant_o", "CERT_S_SM_DP_VARO_TLS_NIST.der")

	for _, tc := range []struct {
		name    string
		der     []byte
		role    Role
		revoked *x509.Certificate
		want    Role
	}{
		{name: "DPauth revoked", der: dpAuthDER, role: RoleDPAuth, revoked: dpAuth, want: RoleDPAuth},
		{name: "TLS revoked", der: tlsDER, role: RoleDPTLS, revoked: tls, want: RoleDPTLS},
		{name: "CI revoked", der: dpAuthDER, role: RoleDPAuth, revoked: ci, want: RoleCI},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestStore(t)
			s.SetRevocationChecker(&fakeRevocation{revoked: []*x509.Certificate{tc.revoked}})

			_, err := s.VerifyServerCertificate(tc.der, tc.role, testNow)
			wantCertError(t, err, tc.want, ErrRevoked)
		})
	}

	s := newTestStore(t)
	s.SetRevocationChecker(&fakeRevocation{revoked: []*x509.Certificate{tls}})

	if _, err := s.VerifyServerCertificate(dpAuthDER, RoleDPAuth, testNow); err != nil {
		t.Fatalf("other certificate revoked: %v", err)
	}

	s.SetRevocationChecker(nil)

	if _, err := s.VerifyServerCertificate(tlsDER, RoleDPTLS, testNow); err != nil {
		t.Fatalf("no checker: %v", err)
	}
}
