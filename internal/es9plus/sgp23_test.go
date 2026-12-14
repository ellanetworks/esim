package es9plus_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"net"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/euiccsim"
	"github.com/ellanetworks/esim/internal/pki"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
	"github.com/ellanetworks/esim/internal/signer"
	"github.com/ellanetworks/esim/internal/upp"
)

const (
	eventMatchingID = "EVENT-12345-FGHIJ-67890"
	unknownMID      = "UNKWN-12345-FGHIJ-67890"
)

var (
	oidCertificatePolicies = asn1.ObjectIdentifier{2, 5, 29, 32}
	oidNameConstraints     = asn1.ObjectIdentifier{2, 5, 29, 30}
)

func randomTransactionID(t *testing.T) []byte {
	t.Helper()

	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}

	return b
}

// SGP.23 v1.16 section 4.3.12.2.1
func TestInitiateAuthenticationIsUnique(t *testing.T) {
	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			e := newEnv(t, options{})
			l := e.lpa(b.binding)

			s1, f, err := l.InitiateAuthentication(t.Context(), smdpAddress)
			if f != nil || err != nil {
				t.Fatal(f, err)
			}

			s2, f, err := l.InitiateAuthentication(t.Context(), smdpAddress)
			if f != nil || err != nil {
				t.Fatal(f, err)
			}

			if bytes.Equal(s1.TransactionID, s2.TransactionID) {
				t.Fatal("two sessions share a transactionId")
			}

			if bytes.Equal(s1.ServerChallenge(), s2.ServerChallenge()) {
				t.Fatal("two sessions share a serverChallenge")
			}
		})
	}
}

// SGP.23 v1.16 section 4.3.12.2.1
func TestInitiateAuthenticationSVN(t *testing.T) {
	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			for _, svn := range []rspasn1.VersionType{{0, 0, 0}, {100, 0, 0}} {
				e := newEnv(t, options{})
				l := e.lpa(b.binding)
				l.EUICC.SVN = svn

				_, f, err := l.InitiateAuthentication(t.Context(), smdpAddress)
				expectFailure(t, b.binding, f, err, "8.8.3", "3.1", rspasn1.InitiateAuthenticationErrorEUICCVersionNotSupp)
			}

			for _, svn := range []rspasn1.VersionType{{2, 2, 1}, {2, 2, 2}, {2, 3, 0}} {
				e := newEnv(t, options{})
				e.order(e.eid, "")
				l := e.lpa(b.binding)
				l.EUICC.SVN = svn

				if _, f, err := l.Download(t.Context(), defaultSMDPCode, ""); f != nil || err != nil {
					t.Fatalf("SVN %s: %v %v", svn, f, err)
				}

				if e.state() != db.StateInstalled {
					t.Fatalf("SVN %s: state = %s", svn, e.state())
				}
			}
		})
	}
}

// SGP.23 v1.16 section 4.3.12.2.1
func TestUnavailableServerAuthCertificate(t *testing.T) {
	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			e := newEnv(t, options{})
			l := e.lpa(b.binding)
			l.EUICC.VerificationCIs = [][]byte{bytes.Repeat([]byte{3}, 20), bytes.Repeat([]byte{4}, 20)}

			_, f, err := l.InitiateAuthentication(t.Context(), smdpAddress)
			expectFailure(t, b.binding, f, err, "8.8.4", "3.7", rspasn1.InitiateAuthenticationErrorCIPKNotSupported)
		})
	}
}

type useCase struct {
	name       string
	matchingID string
	eid        bool
	sent       string
	empty      bool
	cc         bool
}

func useCases() []useCase {
	return []useCase{
		{name: "01 default SM-DP+", eid: true, empty: true},
		{name: "02 default SM-DP+ with confirmation code", eid: true, empty: true, cc: true},
		{name: "05 SM-DS", matchingID: eventMatchingID, eid: true, sent: eventMatchingID},
		{name: "06 SM-DS with confirmation code", matchingID: eventMatchingID, eid: true, sent: eventMatchingID, cc: true},
		{name: "08 activation code", eid: true, sent: "ABCDE-12345-FGHIJ-67890"},
		{name: "09 activation code with confirmation code", eid: true, sent: "ABCDE-12345-FGHIJ-67890", cc: true},
		{name: "11 activation code without EID", sent: "ABCDE-12345-FGHIJ-67890"},
		{name: "12 activation code without EID with confirmation code", sent: "ABCDE-12345-FGHIJ-67890", cc: true},
		{name: "14 default SM-DP+ with MatchingID omitted", eid: true},
		{name: "15 SM-DS with MatchingID omitted", matchingID: eventMatchingID, eid: true},
		{name: "16 SM-DS with empty MatchingID", matchingID: eventMatchingID, eid: true, empty: true},
		{name: "17 activation code with MatchingID omitted", eid: true},
		{name: "18 activation code with empty MatchingID", eid: true, empty: true},
	}
}

func (e *env) useCaseOrder(uc useCase) {
	e.t.Helper()

	mid := uc.matchingID
	if mid == "" {
		mid = "ABCDE-12345-FGHIJ-67890"
	}

	eid, cc := "", ""
	if uc.eid {
		eid = e.eid
	}

	if uc.cc {
		cc = testCC
	}

	e.orderFor(testICCID, mid, eid, cc)
}

func installAndNotify(t *testing.T, e *env, l *euiccsim.LPA, s *euiccsim.Session, cc string) {
	t.Helper()

	bound, f, err := l.GetBoundProfilePackage(t.Context(), s, cc)
	if f != nil || err != nil {
		t.Fatal(f, err)
	}

	res, err := l.Install(s, bound)
	if err != nil || !bytes.Equal(res.UPP, e.storedUPP()) {
		t.Fatalf("Install: %v", err)
	}

	if f, err := l.HandleNotification(t.Context(), &rspasn1.PendingNotification{ProfileInstallationResult: res.PIR}); f != nil || err != nil {
		t.Fatal(f, err)
	}

	if e.state() != db.StateInstalled {
		t.Fatalf("state = %s, want installed", e.state())
	}
}

// SGP.23 v1.16 section 4.3.14.2.1
func TestAuthenticateClientUseCases(t *testing.T) {
	for _, b := range bindings {
		for _, uc := range useCases() {
			t.Run(b.name+" "+uc.name, func(t *testing.T) {
				e := newEnv(t, options{})
				e.useCaseOrder(uc)
				l := e.lpa(b.binding)
				l.EmptyMatchingID = uc.empty

				s := authenticated(t, l, uc.sent)

				if s.CCRequired != uc.cc {
					t.Fatalf("ccRequiredFlag = %t, want %t", s.CCRequired, uc.cc)
				}

				if s.BPPEUICCOtpk != nil {
					t.Fatal("smdpSigned2 carries bppEuiccOtpk on the first attempt")
				}

				if got := upp.DecodeICCID(s.ProfileMetadata.ICCID[:]); got != testICCID {
					t.Fatalf("profileMetadata ICCID = %s", got)
				}

				cc := ""
				if uc.cc {
					cc = testCC
				}

				installAndNotify(t, e, l, s, cc)
			})
		}
	}
}

// SGP.23 v1.16 section 4.3.14.2.1
func TestDefaultSMDPSecondAttemptAfterInvalidMatchingID(t *testing.T) {
	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			e := newEnv(t, options{})
			e.order(e.eid, "")
			l := e.lpa(b.binding)

			_, f, err := l.Download(t.Context(), defaultSMDPCode+unknownMID, "")
			expectFailure(t, b.binding, f, err, "8.2.6", "3.8", rspasn1.AuthenticateClientErrorMatchingIDRefused)

			l.EmptyMatchingID = true

			installAndNotify(t, e, l, authenticated(t, l, ""), "")
		})
	}
}

// SGP.23 v1.16 section 4.3.14.2.1
func TestExtendedUICCCapability(t *testing.T) {
	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			e := newEnv(t, options{})
			e.order(e.eid, "")
			l := e.lpa(b.binding)
			l.EUICC.Capability = euiccsim.Capabilities(1, 2, 4, 8, 100)

			if _, f, err := l.Download(t.Context(), defaultSMDPCode, ""); f != nil || err != nil {
				t.Fatal(f, err)
			}

			if e.state() != db.StateInstalled {
				t.Fatalf("state = %s", e.state())
			}
		})
	}
}

type minter struct {
	t      *testing.T
	ci     *x509.Certificate
	ciKey  signer.Signer
	eum    *x509.Certificate
	eumKey signer.Signer
	euicc  *x509.Certificate
}

func newMinter(t *testing.T) *minter {
	t.Helper()

	parse := func(name string) *x509.Certificate {
		c, err := x509.ParseCertificate(read(t, pkiData+name))
		if err != nil {
			t.Fatal(err)
		}

		return c
	}

	load := func(name string) signer.Signer {
		k, err := signer.LoadFile(pkiData + name)
		if err != nil {
			t.Fatal(err)
		}

		return k
	}

	return &minter{
		t: t, ci: parse("CERT_CI_SIG_NIST.der"), ciKey: load("SK_CI_SIG_NIST.pem"), eum: parse("CERT_EUM_SIG_NIST.der"),
		eumKey: load("SK_EUM_SIG_NIST.pem"), euicc: parse("CERT_EUICC_SIG_NIST.der"),
	}
}

func (m *minter) policy(oid asn1.ObjectIdentifier) pkix.Extension {
	value, err := asn1.Marshal([]struct{ Policy asn1.ObjectIdentifier }{{oid}})
	if err != nil {
		m.t.Fatal(err)
	}

	return pkix.Extension{Id: oidCertificatePolicies, Critical: true, Value: value}
}

func (m *minter) issue(tmpl, parent *x509.Certificate, pub any, key crypto.Signer) []byte {
	m.t.Helper()

	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, key)
	if err != nil {
		m.t.Fatal(err)
	}

	return der
}

func (m *minter) mintEUM(edit func(*x509.Certificate)) []byte {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(43), RawSubject: m.eum.RawSubject, NotBefore: m.eum.NotBefore, NotAfter: m.eum.NotAfter,
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true, MaxPathLenZero: true,
		SubjectKeyId: m.eum.SubjectKeyId, ExtraExtensions: []pkix.Extension{m.policy(pki.OIDRoleEUMV2)},
	}

	for _, ext := range m.eum.Extensions {
		if ext.Id.Equal(oidNameConstraints) {
			tmpl.ExtraExtensions = append(tmpl.ExtraExtensions, ext)
		}
	}

	if edit != nil {
		edit(tmpl)
	}

	return m.issue(tmpl, m.ci, m.eum.PublicKey, m.ciKey)
}

func (m *minter) mintEUICC(edit func(*x509.Certificate)) []byte {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42), Subject: m.euicc.Subject, NotBefore: m.euicc.NotBefore, NotAfter: m.euicc.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, SubjectKeyId: m.euicc.SubjectKeyId,
		ExtraExtensions: []pkix.Extension{m.policy(pki.OIDRoleEUICCV2)},
	}

	if edit != nil {
		edit(tmpl)
	}

	return m.issue(tmpl, m.eum, m.euicc.PublicKey, m.eumKey)
}

func (m *minter) eumUnderUnknownCI() []byte {
	m.t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		m.t.Fatal(err)
	}

	parent := *m.ci
	parent.PublicKey, parent.SubjectKeyId = &key.PublicKey, bytes.Repeat([]byte{9}, 20)

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(44), RawSubject: m.eum.RawSubject, NotBefore: m.eum.NotBefore, NotAfter: m.eum.NotAfter,
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true, MaxPathLenZero: true,
		SubjectKeyId: m.eum.SubjectKeyId, ExtraExtensions: []pkix.Extension{m.policy(pki.OIDRoleEUMV2)},
	}

	return m.issue(tmpl, &parent, m.eum.PublicKey, key)
}

func corruptSignature(der []byte) []byte {
	out := bytes.Clone(der)
	out[len(out)-1] ^= 0xff

	return out
}

func expired(c *x509.Certificate) {
	c.NotBefore = time.Date(2015, 1, 13, 0, 0, 0, 0, time.UTC)
	c.NotAfter = time.Date(2016, 1, 13, 0, 0, 0, 0, time.UTC)
}

func TestMintedEUICCChainDownloads(t *testing.T) {
	m := newMinter(t)
	e := newEnv(t, options{})
	e.order(e.eid, "")
	l := e.lpa(euiccsim.BindingJSON)
	l.EUICC.Certificate, l.EUICC.EUM = m.mintEUICC(nil), m.mintEUM(nil)

	if _, f, err := l.Download(t.Context(), defaultSMDPCode, ""); f != nil || err != nil {
		t.Fatal(f, err)
	}
}

// SGP.23 v1.16 section 4.3.14.2.2
func TestAuthenticateClientCertificateErrors(t *testing.T) {
	m := newMinter(t)
	fixtureEUM, fixtureEUICC := read(t, pkiData+"CERT_EUM_SIG_NIST.der"), read(t, pkiData+"CERT_EUICC_SIG_NIST.der")

	for _, tc := range []struct {
		name            string
		euicc, eum      []byte
		subject, reason string
		code            int64
	}{
		{
			"1 EUM cA false", fixtureEUICC, m.mintEUM(func(c *x509.Certificate) { c.IsCA, c.MaxPathLenZero = false, false }),
			"8.1.2", "6.1", rspasn1.AuthenticateClientErrorEUMCertificateInvalid,
		},
		{
			"1 EUM pathLenConstraint 1", fixtureEUICC, m.mintEUM(func(c *x509.Certificate) { c.MaxPathLen, c.MaxPathLenZero = 1, false }),
			"8.1.2", "6.1", rspasn1.AuthenticateClientErrorEUMCertificateInvalid,
		},
		{"1 EUM policy id-rspRole-ci", fixtureEUICC, m.mintEUM(func(c *x509.Certificate) {
			c.ExtraExtensions[0] = m.policy(pki.OIDRoleCI)
		}), "8.1.2", "6.1", rspasn1.AuthenticateClientErrorEUMCertificateInvalid},
		{"1 EUM key usage dataEncipherment", fixtureEUICC, m.mintEUM(func(c *x509.Certificate) {
			c.KeyUsage = x509.KeyUsageDataEncipherment
		}), "8.1.2", "6.1", rspasn1.AuthenticateClientErrorEUMCertificateInvalid},
		{"1 EUM signature", fixtureEUICC, corruptSignature(fixtureEUM), "8.1.2", "6.1", rspasn1.AuthenticateClientErrorEUMCertificateInvalid},
		{"2 EUM expired", fixtureEUICC, m.mintEUM(expired), "8.1.2", "6.3", rspasn1.AuthenticateClientErrorEUMCertificateExpired},
		{"3 eUICC policy id-rspRole-ci", m.mintEUICC(func(c *x509.Certificate) {
			c.ExtraExtensions[0] = m.policy(pki.OIDRoleCI)
		}), fixtureEUM, "8.1.3", "6.1", rspasn1.AuthenticateClientErrorEUICCCertificateInvalid},
		{"3 eUICC key usage dataEncipherment", m.mintEUICC(func(c *x509.Certificate) {
			c.KeyUsage = x509.KeyUsageDataEncipherment
		}), fixtureEUM, "8.1.3", "6.1", rspasn1.AuthenticateClientErrorEUICCCertificateInvalid},
		{"3 eUICC signature", corruptSignature(fixtureEUICC), fixtureEUM, "8.1.3", "6.1", rspasn1.AuthenticateClientErrorEUICCCertificateInvalid},
		{
			"3 eUICC organization", m.mintEUICC(func(c *x509.Certificate) { c.Subject.Organization = []string{"ERRORNAME"} }), fixtureEUM,
			"8.1.3", "6.1", rspasn1.AuthenticateClientErrorEUICCCertificateInvalid,
		},
		{
			"3 eUICC serial number", m.mintEUICC(func(c *x509.Certificate) { c.Subject.SerialNumber = "89299000112341234012345678901353" }),
			fixtureEUM, "8.1.3", "6.1", rspasn1.AuthenticateClientErrorEUICCCertificateInvalid,
		},
		{"4 eUICC expired", m.mintEUICC(expired), fixtureEUM, "8.1.3", "6.3", rspasn1.AuthenticateClientErrorEUICCCertificateExpired},
		{"7 unknown CI", fixtureEUICC, m.eumUnderUnknownCI(), "8.11.1", "3.9", rspasn1.AuthenticateClientErrorCIPKUnknown},
	} {
		for _, b := range bindings {
			t.Run(b.name+" "+tc.name, func(t *testing.T) {
				e := newEnv(t, options{})
				e.order(e.eid, "")
				l := e.lpa(b.binding)
				l.EUICC.Certificate, l.EUICC.EUM = tc.euicc, tc.eum

				_, f, err := l.Download(t.Context(), defaultSMDPCode, "")
				expectFailure(t, b.binding, f, err, tc.subject, tc.reason, tc.code)

				if e.state() != db.StateReleased {
					t.Fatalf("state = %s", e.state())
				}
			})
		}
	}
}

// SGP.23 v1.16 section 4.3.14.2.2
func TestAuthenticateClientSessionErrors(t *testing.T) {
	for _, b := range bindings {
		t.Run(b.name+" 6 invalid serverChallenge", func(t *testing.T) {
			e := newEnv(t, options{})
			e.order(e.eid, "")
			l := e.lpa(b.binding)
			l.EUICC.CorruptStep = "serverChallenge"

			_, f, err := l.Download(t.Context(), defaultSMDPCode, "")
			expectFailure(t, b.binding, f, err, "8.1", "6.1", rspasn1.AuthenticateClientErrorEUICCSignatureInvalid)
		})

		t.Run(b.name+" 9 unknown transactionId in the transport layer", func(t *testing.T) {
			e := newEnv(t, options{})
			e.order(e.eid, "")
			l := e.lpa(b.binding)

			s, f, err := l.InitiateAuthentication(t.Context(), smdpAddress)
			if f != nil || err != nil {
				t.Fatal(f, err)
			}

			l.EUICC.SignedTransactionID = s.TransactionID
			s.TransactionID = randomTransactionID(t)

			f, err = l.AuthenticateClient(t.Context(), s, "")
			expectFailure(t, b.binding, f, err, "8.10.1", "3.9", rspasn1.AuthenticateClientErrorInvalidTransactionID)
		})

		t.Run(b.name+" 10 unknown transactionId in euiccSigned1", func(t *testing.T) {
			e := newEnv(t, options{})
			e.order(e.eid, "")
			l := e.lpa(b.binding)
			l.EUICC.SignedTransactionID = randomTransactionID(t)

			_, f, err := l.Download(t.Context(), defaultSMDPCode, "")
			expectFailure(t, b.binding, f, err, "8.10.1", "3.9", rspasn1.AuthenticateClientErrorInvalidTransactionID)
		})
	}
}

// SGP.23 v1.16 section 4.3.14.2.2
func TestAuthenticateClientMatchingIDErrors(t *testing.T) {
	for _, b := range bindings {
		for _, tc := range []struct {
			name, orderMID string
		}{
			{"11 default SM-DP+", "ABCDE-12345-FGHIJ-67890"},
			{"12 activation code", "ABCDE-12345-FGHIJ-67890"},
			{"13 SM-DS", eventMatchingID},
		} {
			t.Run(b.name+" "+tc.name, func(t *testing.T) {
				e := newEnv(t, options{})
				e.orderFor(testICCID, tc.orderMID, e.eid, "")

				_, f, err := e.lpa(b.binding).Download(t.Context(), defaultSMDPCode+unknownMID, "")
				expectFailure(t, b.binding, f, err, "8.2.6", "3.8", rspasn1.AuthenticateClientErrorMatchingIDRefused)

				if e.state() != db.StateReleased {
					t.Fatalf("state = %s", e.state())
				}
			})
		}
	}
}

func postponedAttempt(t *testing.T, l *euiccsim.LPA, mid, cc string) (*euiccsim.Session, *rspasn1.BoundProfilePackage) {
	t.Helper()

	s := authenticated(t, l, mid)

	bound, f, err := l.GetBoundProfilePackage(t.Context(), s, cc)
	if f != nil || err != nil {
		t.Fatal(f, err)
	}

	if f, err := l.CancelSession(t.Context(), s, rspasn1.CancelReasonPostponed); f != nil || err != nil {
		t.Fatal(f, err)
	}

	bpp, err := rspasn1.DecodeBoundProfilePackage(bound)
	if err != nil {
		t.Fatal(err)
	}

	return s, bpp
}

// SGP.23 v1.16 section 4.3.14.2.6
func TestAuthenticateClientRetryReusesOtPK(t *testing.T) {
	for _, b := range bindings {
		for _, uc := range []useCase{
			{name: "01 default SM-DP+", eid: true},
			{name: "02 SM-DS", matchingID: eventMatchingID, eid: true, sent: eventMatchingID},
			{name: "03 activation code", eid: true, sent: "ABCDE-12345-FGHIJ-67890"},
			{name: "04 activation code without EID", sent: "ABCDE-12345-FGHIJ-67890"},
		} {
			t.Run(b.name+" "+uc.name, func(t *testing.T) {
				e := newEnv(t, options{})
				e.useCaseOrder(uc)
				l := e.lpa(b.binding)

				first, _ := postponedAttempt(t, l, uc.sent, "")

				retry := authenticated(t, l, uc.sent)
				if !bytes.Equal(retry.BPPEUICCOtpk, first.OtPK()) {
					t.Fatal("smdpSigned2 does not carry the otPK.EUICC.ECKA of the previous attempt")
				}

				installAndNotify(t, e, l, retry, "")
			})
		}
	}
}

// SGP.23 v1.16 section 4.3.13.2.4
func TestGetBoundProfilePackageRetryReusesOtPK(t *testing.T) {
	for _, b := range bindings {
		for _, tc := range []struct {
			name    string
			cc      string
			newOtPK bool
		}{
			{name: "01 same otPK"},
			{name: "02 same otPK with confirmation code", cc: testCC},
			{name: "05 otPK rejected by the eUICC", newOtPK: true},
			{name: "06 otPK rejected by the eUICC with confirmation code", cc: testCC, newOtPK: true},
		} {
			t.Run(b.name+" "+tc.name, func(t *testing.T) {
				e := newEnv(t, options{})
				e.order(e.eid, tc.cc)
				l := e.lpa(b.binding)

				_, first := postponedAttempt(t, l, "", tc.cc)

				if tc.newOtPK {
					l = e.lpa(b.binding)
				}

				retry := authenticated(t, l, "")
				if retry.BPPEUICCOtpk == nil || retry.CCRequired != (tc.cc != "") {
					t.Fatalf("retry smdpSigned2: bppEuiccOtpk %x, ccRequiredFlag %t", retry.BPPEUICCOtpk, retry.CCRequired)
				}

				bound, f, err := l.GetBoundProfilePackage(t.Context(), retry, tc.cc)
				if f != nil || err != nil {
					t.Fatal(f, err)
				}

				second, err := rspasn1.DecodeBoundProfilePackage(bound)
				if err != nil {
					t.Fatal(err)
				}

				if !bytes.Equal(second.InitialiseSecureChannel.TransactionID, retry.TransactionID) {
					t.Fatal("the retried BPP carries another transactionId")
				}

				if same := bytes.Equal(second.InitialiseSecureChannel.SmdpOtpk, first.InitialiseSecureChannel.SmdpOtpk); same == tc.newOtPK {
					t.Fatalf("otPK.DP.ECKA reused = %t, want %t", same, !tc.newOtPK)
				}

				res, err := l.Install(retry, bound)
				if err != nil || !bytes.Equal(res.UPP, e.storedUPP()) {
					t.Fatalf("Install: %v", err)
				}
			})
		}
	}
}

// SGP.23 v1.16 section 4.3.13.2.10
func TestGetBoundProfilePackageTransactionIDErrors(t *testing.T) {
	for _, b := range bindings {
		t.Run(b.name+" 02 transport layer", func(t *testing.T) {
			e := newEnv(t, options{})
			e.order(e.eid, "")
			l := e.lpa(b.binding)
			s := authenticated(t, l, "")

			l.EUICC.SignedTransactionID = s.TransactionID
			bad := *s
			bad.TransactionID = randomTransactionID(t)

			_, f, err := l.GetBoundProfilePackage(t.Context(), &bad, "")
			expectFailure(t, b.binding, f, err, "8.10.1", "3.9", rspasn1.GetBoundProfilePackageErrorInvalidTransactionID)
		})

		t.Run(b.name+" 03 euiccSigned2", func(t *testing.T) {
			e := newEnv(t, options{})
			e.order(e.eid, "")
			l := e.lpa(b.binding)
			s := authenticated(t, l, "")

			l.EUICC.SignedTransactionID = randomTransactionID(t)

			_, f, err := l.GetBoundProfilePackage(t.Context(), s, "")
			expectFailure(t, b.binding, f, err, "8.10.1", "3.9", rspasn1.GetBoundProfilePackageErrorInvalidTransactionID)
		})
	}
}

func (e *env) otherNotification(op int, seq int64) *rspasn1.PendingNotification {
	e.t.Helper()

	var iccid rspasn1.ICCID
	copy(iccid[:], upp.EncodeICCID(testICCID))

	m := rspasn1.NotificationMetadata{
		SeqNumber: seq, ProfileManagementOperation: rspasn1.NotificationEvent(op), NotificationAddress: smdpAddress, ICCID: &iccid,
	}

	der, err := m.Encode()
	if err != nil {
		e.t.Fatal(err)
	}

	sig, err := signer.SignPlain(e.euiccSK, der)
	if err != nil {
		e.t.Fatal(err)
	}

	return &rspasn1.PendingNotification{OtherSignedNotification: &rspasn1.OtherSignedNotification{
		TBSOtherNotification: m, EUICCNotificationSignature: sig, EUICCCertificate: e.euicc, EUMCertificate: e.eum,
	}}
}

// SGP.23 v1.16 section 4.3.15.2.1
func TestHandleNotificationOtherNotifications(t *testing.T) {
	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			e := newEnv(t, options{})
			e.order(e.eid, "")
			l := e.lpa(b.binding)

			if _, f, err := l.Download(t.Context(), defaultSMDPCode, ""); f != nil || err != nil {
				t.Fatal(f, err)
			}

			_, f, err := l.Download(t.Context(), defaultSMDPCode, "")
			expectFailure(t, b.binding, f, err, "8.1.1", "3.8", rspasn1.AuthenticateClientErrorEIDMismatch)

			for i, op := range []int{rspasn1.NotificationInstall, rspasn1.NotificationEnable, rspasn1.NotificationDisable, rspasn1.NotificationDelete} {
				if f, err := l.HandleNotification(t.Context(), e.otherNotification(op, int64(100+i))); f != nil || err != nil {
					t.Fatalf("operation %d: %v %v", op, f, err)
				}

				expectAudit(t, e, "handle_notification", "received with sequence number", testICCID)
			}

			if n := len(auditDetails(t, e, "handle_notification")); n < 5 {
				t.Fatalf("%d notification audit events, want 5", n)
			}
		})
	}
}

// SGP.23 v1.16 section 4.3.15.2.1
func TestHandleNotificationUnknownTransactionID(t *testing.T) {
	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			e := newEnv(t, options{})
			e.order(e.eid, "")
			l := e.lpa(b.binding)
			s := authenticated(t, l, "")

			bound, f, err := l.GetBoundProfilePackage(t.Context(), s, "")
			if f != nil || err != nil {
				t.Fatal(f, err)
			}

			res, err := l.Install(s, bound)
			if err != nil {
				t.Fatal(err)
			}

			data := res.PIR.Data
			data.TransactionID, data.Raw = randomTransactionID(t), nil

			der, err := data.Encode()
			if err != nil {
				t.Fatal(err)
			}

			sig, err := signer.SignPlain(e.euiccSK, der)
			if err != nil {
				t.Fatal(err)
			}

			data.Raw = der
			pir := &rspasn1.ProfileInstallationResult{Data: data, EUICCSignPIR: sig}

			if f, err := l.HandleNotification(t.Context(), &rspasn1.PendingNotification{ProfileInstallationResult: pir}); f != nil || err != nil {
				t.Fatal(f, err)
			}

			if e.state() != db.StateDownloaded {
				t.Fatalf("state = %s, want downloaded", e.state())
			}

			installAndNotify(t, e, l, authenticated(t, l, ""), "")
		})
	}
}

// SGP.23 v1.16 section 4.3.15.2.1
func TestHandleNotificationInstallationErrors(t *testing.T) {
	for _, tc := range []struct {
		seq    string
		reason int64
	}{
		{"04", 1},
		{"05", 2},
		{"06", 4},
		{"07", 5},
		{"08", 6},
		{"09", 7},
		{"10", 8},
		{"11", 9},
		{"12", 10},
		{"13", 11},
		{"14", 12},
		{"15", 13},
		{"16", 14},
		{"17", 15},
		{"18", 127},
	} {
		for _, b := range bindings {
			t.Run(b.name+" "+tc.seq, func(t *testing.T) {
				e := newEnv(t, options{})
				e.order(e.eid, "")
				l := e.lpa(b.binding)
				l.EUICC.InstallErr = tc.reason

				res, f, err := l.Download(t.Context(), defaultSMDPCode, "")
				if f != nil || err != nil {
					t.Fatal(f, err)
				}

				if res.PIR.Data.Error == nil || res.PIR.Data.Error.ErrorReason != tc.reason {
					t.Fatalf("PIR error = %+v", res.PIR.Data.Error)
				}

				if e.state() != db.StateError {
					t.Fatalf("state = %s, want error", e.state())
				}

				l.EUICC.InstallErr = 0

				_, f, err = l.Download(t.Context(), defaultSMDPCode, "")
				expectFailure(t, b.binding, f, err, "8.1.1", "3.8", rspasn1.AuthenticateClientErrorEIDMismatch)
			})
		}
	}
}

// SGP.23 v1.16 section 4.3.16.2.1
// SGP.23 v1.16 section 4.3.16.2.2
func TestCancelSessionReasons(t *testing.T) {
	for _, stage := range []string{"after AuthenticateClient", "after GetBoundProfilePackage"} {
		for _, tc := range []struct {
			name   string
			reason int64
			retry  bool
			bpp    bool
		}{
			{"end user rejection", rspasn1.CancelReasonEndUserRejection, false, false},
			{"postponed", rspasn1.CancelReasonPostponed, true, false},
			{"timeout", rspasn1.CancelReasonTimeout, true, false},
			{"PPR not allowed", rspasn1.CancelReasonPPRNotAllowed, false, false},
			{"metadata mismatch", rspasn1.CancelReasonMetadataMismatch, false, true},
			{"load BPP execution error", rspasn1.CancelReasonLoadBPPExecutionError, false, true},
			{"undefined", rspasn1.CancelReasonUndefined, false, false},
		} {
			afterBPP := stage == "after GetBoundProfilePackage"
			if tc.bpp && !afterBPP {
				continue
			}

			for _, b := range bindings {
				t.Run(b.name+" "+stage+" "+tc.name, func(t *testing.T) {
					e := newEnv(t, options{})
					e.order(e.eid, "")
					l := e.lpa(b.binding)
					s := authenticated(t, l, "")

					if afterBPP {
						if _, f, err := l.GetBoundProfilePackage(t.Context(), s, ""); f != nil || err != nil {
							t.Fatal(f, err)
						}
					}

					if f, err := l.CancelSession(t.Context(), s, tc.reason); f != nil || err != nil {
						t.Fatal(f, err)
					}

					if !tc.retry {
						if e.state() != db.StateError {
							t.Fatalf("state = %s, want error", e.state())
						}

						_, f, err := l.Download(t.Context(), defaultSMDPCode, "")
						expectFailure(t, b.binding, f, err, "8.1.1", "3.8", rspasn1.AuthenticateClientErrorEIDMismatch)

						return
					}

					installAndNotify(t, e, l, authenticated(t, l, ""), "")
				})
			}
		}
	}
}

// SGP.23 v1.16 section 4.3.16.2.1
// SGP.23 v1.16 section 4.3.16.2.2
func TestCancelSessionErrors(t *testing.T) {
	for _, afterBPP := range []bool{false, true} {
		for _, tc := range []struct {
			name            string
			subject, reason string
			code            int64
			keepsSession    bool
			setup           func(*testing.T, *euiccsim.LPA, *euiccsim.Session) *euiccsim.Session
		}{
			{
				"unknown transactionId in the transport layer", "8.10.1", "3.9", rspasn1.CancelSessionErrorInvalidTransactionID, true,
				func(t *testing.T, l *euiccsim.LPA, s *euiccsim.Session) *euiccsim.Session {
					l.EUICC.SignedTransactionID = s.TransactionID
					bad := *s
					bad.TransactionID = randomTransactionID(t)

					return &bad
				},
			},
			{
				"unknown transactionId in euiccCancelSessionSigned", "8.10.1", "3.9", rspasn1.CancelSessionErrorInvalidTransactionID, true,
				func(t *testing.T, l *euiccsim.LPA, s *euiccsim.Session) *euiccsim.Session {
					l.EUICC.SignedTransactionID = randomTransactionID(t)
					return s
				},
			},
			{
				"invalid eUICC signature", "8.1", "6.1", rspasn1.CancelSessionErrorEUICCSignatureInvalid, false,
				func(_ *testing.T, l *euiccsim.LPA, s *euiccsim.Session) *euiccsim.Session {
					l.EUICC.CorruptStep = "euiccCancelSessionSignature"
					return s
				},
			},
			{
				"invalid smdpOid", "8.8", "3.10", rspasn1.CancelSessionErrorUndefined, false,
				func(_ *testing.T, l *euiccsim.LPA, s *euiccsim.Session) *euiccsim.Session {
					l.EUICC.SignedSMDPOID = asn1.ObjectIdentifier{2, 999, 1}
					return s
				},
			},
		} {
			for _, b := range bindings {
				name := b.name + " after AuthenticateClient " + tc.name
				if afterBPP {
					name = b.name + " after GetBoundProfilePackage " + tc.name
				}

				t.Run(name, func(t *testing.T) {
					e := newEnv(t, options{})
					e.order(e.eid, "")
					l := e.lpa(b.binding)
					s := authenticated(t, l, "")

					if afterBPP {
						if _, f, err := l.GetBoundProfilePackage(t.Context(), s, ""); f != nil || err != nil {
							t.Fatal(f, err)
						}
					}

					f, err := l.CancelSession(t.Context(), tc.setup(t, l, s), rspasn1.CancelReasonPostponed)
					expectFailure(t, b.binding, f, err, tc.subject, tc.reason, tc.code)

					l.EUICC.SignedTransactionID, l.EUICC.CorruptStep, l.EUICC.SignedSMDPOID = nil, "", nil

					if e.state() == db.StateError {
						t.Fatal("the profile went to error")
					}

					if tc.keepsSession {
						if f, err := l.CancelSession(t.Context(), s, rspasn1.CancelReasonPostponed); f != nil || err != nil {
							t.Fatalf("cancel with the right transactionId: %v %v", f, err)
						}
					}

					installAndNotify(t, e, l, authenticated(t, l, ""), "")
				})
			}
		}
	}
}

type recordingConn struct {
	net.Conn
	received bytes.Buffer
}

func (c *recordingConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.received.Write(b[:n])

	return n, err
}

func serverKeyExchangeKey(t *testing.T, received []byte) []byte {
	t.Helper()

	var handshake []byte

	for len(received) >= 5 && received[0] == 22 {
		n := int(received[3])<<8 | int(received[4])
		if len(received) < 5+n {
			break
		}

		handshake = append(handshake, received[5:5+n]...)
		received = received[5+n:]
	}

	for len(handshake) >= 4 {
		n := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
		if len(handshake) < 4+n {
			break
		}

		body := handshake[4 : 4+n]
		if handshake[0] == 12 && len(body) > 4 && body[0] == 3 {
			return bytes.Clone(body[4 : 4+int(body[3])])
		}

		handshake = handshake[4+n:]
	}

	t.Fatal("no ServerKeyExchange in the server flight")

	return nil
}

func (e *env) handshake(t *testing.T, cfg *tls.Config) (tls.ConnectionState, []byte, error) {
	t.Helper()

	raw, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", strings.TrimPrefix(e.srv.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}

	rec := &recordingConn{Conn: raw}
	conn := tls.Client(rec, cfg)

	defer func() { _ = conn.Close() }()

	err = conn.HandshakeContext(t.Context())

	return conn.ConnectionState(), rec.received.Bytes(), err
}

func (e *env) tlsClient(suites ...uint16) *tls.Config {
	pool := x509.NewCertPool()
	pool.AddCert(e.ci)

	return &tls.Config{
		RootCAs: pool, ServerName: smdpAddress, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, CipherSuites: suites,
	}
}

// SGP.23 v1.16 section 4.3.17.1
func TestTLSEphemeralKeysAreNotReused(t *testing.T) {
	e := newEnv(t, options{})

	var keys [][]byte

	for range 2 {
		_, received, err := e.handshake(t, e.tlsClient(tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256))
		if err != nil {
			t.Fatal(err)
		}

		keys = append(keys, serverKeyExchangeKey(t, received))
	}

	if len(keys[0]) != 65 || keys[0][0] != 4 {
		t.Fatalf("ServerKeyExchange key = %x, want an uncompressed P-256 point", keys[0])
	}

	if bytes.Equal(keys[0], keys[1]) {
		t.Fatal("the server reused its ephemeral key")
	}
}

// SGP.23 v1.16 section 4.3.17.1
func TestTLSCipherSuiteSelection(t *testing.T) {
	e := newEnv(t, options{})

	state, _, err := e.handshake(t, e.tlsClient(tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256))
	if err != nil {
		t.Fatal(err)
	}

	if state.CipherSuite != tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 || state.Version != tls.VersionTLS12 {
		t.Fatalf("negotiated %s, version %x", tls.CipherSuiteName(state.CipherSuite), state.Version)
	}

	if _, _, err := e.handshake(t, e.tlsClient(tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384)); err == nil {
		t.Fatal("the server accepted unsupported cipher suites")
	}
}

// SGP.23 v1.16 section 4.3.17.1
func TestTLSRSASignatureAlgorithmsRefused(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not found")
	}

	e := newEnv(t, options{})

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, openssl, "s_client", "-connect", strings.TrimPrefix(e.srv.URL, "https://"), "-tls1_2", // #nosec G204
		"-sigalgs", "RSA+SHA256", "-cipher", "ECDHE-RSA-AES128-GCM-SHA256:AES128-GCM-SHA256", "-servername", smdpAddress)
	cmd.Stdin = strings.NewReader("")

	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "alert") {
		t.Fatalf("openssl: %v:\n%s", err, out)
	}
}
