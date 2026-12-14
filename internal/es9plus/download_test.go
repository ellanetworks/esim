package es9plus_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/db/dbtest"
	"github.com/ellanetworks/esim/internal/encryption"
	"github.com/ellanetworks/esim/internal/es9plus"
	"github.com/ellanetworks/esim/internal/euiccsim"
	"github.com/ellanetworks/esim/internal/labpki"
	"github.com/ellanetworks/esim/internal/logging/logtest"
	"github.com/ellanetworks/esim/internal/pki"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
	"github.com/ellanetworks/esim/internal/signer"
	"github.com/ellanetworks/esim/internal/upp"
	"github.com/prometheus/client_golang/prometheus"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

const (
	pkiData     = "../pki/testdata/variant_o/"
	signerData  = "../signer/testdata/"
	smdpAddress = "smdp.lab.example"
	testICCID   = "89000123456789012341"
	testKi      = "000102030405060708090a0b0c0d0e0f"
	testOPc     = "0102030405060708090a0b0c0d0e0f00"
	otherEID    = "89049032123451234512345678901299"
)

var bindings = []struct {
	name    string
	binding euiccsim.Binding
}{{"json", euiccsim.BindingJSON}, {"asn1", euiccsim.BindingASN1}}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.t
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.t = c.t.Add(d)
}

type env struct {
	t       *testing.T
	db      *db.DB
	path    string
	srv     *httptest.Server
	clock   *clock
	rec     *logtest.Recorder
	spans   *tracetest.SpanRecorder
	metrics *prometheus.Registry
	ci      *x509.Certificate
	store   *pki.Store
	eid     string
	euicc   []byte
	eum     []byte
	euiccSK signer.Signer
	creds   *es9plus.Credentials
}

func read(t *testing.T, path string) []byte {
	t.Helper()

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	return b
}

type options struct {
	maxDownloadAttempts   int
	maxCCAttempts         int
	keyRenewalAttempts    int
	maxSessions           int
	maxInitiatedPerSource int
	rateBurst             int
	hsm                   *encryption.PKCS11Config
}

func newEnv(t *testing.T, opts options) *env {
	t.Helper()

	ctx := t.Context()
	dir := t.TempDir()

	ci, err := pki.ParseCertificate(read(t, pkiData+"CERT_CI_SIG_NIST.der"))
	if err != nil {
		t.Fatal(err)
	}

	ciKey, err := signer.LoadFile(pkiData + "SK_CI_SIG_NIST.pem")
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()

	var dppbPublic *ecdsa.PublicKey

	if opts.hsm != nil {
		dppbPublic = hsmPublicKey(t, *opts.hsm)
	}

	set, err := labpki.Mint(labpki.Request{
		FQDN: smdpAddress, Organization: "Ella Test", SMDPOID: labpki.DefaultSMDPOID, NotBefore: now.Add(-time.Hour),
		NotAfter: now.AddDate(0, 0, 30), CI: ci, CIKey: ciKey, DPPbPublic: dppbPublic,
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := set.Write(dir, false); err != nil {
		t.Fatal(err)
	}

	creds, err := es9plus.LoadCredentials([]string{pkiData + "CERT_CI_SIG_NIST.pem"},
		es9plus.KeyPair{Certificate: filepath.Join(dir, "dpauth.pem"), Key: filepath.Join(dir, "dpauth.key")},
		es9plus.KeyPair{Certificate: filepath.Join(dir, "dppb.pem"), Key: filepath.Join(dir, "dppb.key"), PKCS11: opts.hsm}, now)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = creds.Close() })

	tlsCert, err := tls.LoadX509KeyPair(filepath.Join(dir, "dptls.pem"), filepath.Join(dir, "dptls.key"))
	if err != nil {
		t.Fatal(err)
	}

	if err := creds.CheckTLSCertificate(tlsCert.Leaf, smdpAddress, now); err != nil {
		t.Fatal(err)
	}

	database, err := db.Open(ctx, filepath.Join(dir, "esim.db"))
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = database.Close() })

	dbtest.Unlock(t, database)

	c := &clock{t: now}
	rec := &logtest.Recorder{}
	spans := tracetest.NewSpanRecorder()
	metrics := es9plus.NewMetrics()
	registry := prometheus.NewRegistry()
	registry.MustRegister(metrics.Collectors()...)

	srv := httptest.NewUnstartedServer(es9plus.New(es9plus.Config{
		Address: smdpAddress, Credentials: creds, DB: database, Now: c.Now, Logger: rec.Logger(), Metrics: metrics,
		TracerProvider:      sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(spans)),
		MaxDownloadAttempts: opts.maxDownloadAttempts, MaxCCAttempts: opts.maxCCAttempts, MaxSessions: opts.maxSessions,
		RateBurst: opts.rateBurst, TransportKeyRenewalAttempts: opts.keyRenewalAttempts,
		MaxInitiatedPerSource: opts.maxInitiatedPerSource,
	}).Handler())
	srv.TLS = es9plus.TLSConfig(tlsCert)
	srv.StartTLS()
	t.Cleanup(srv.Close)

	euiccDER, eumDER := read(t, pkiData+"CERT_EUICC_SIG_NIST.der"), read(t, pkiData+"CERT_EUM_SIG_NIST.der")

	chain, err := creds.CIs.VerifyEUICCChain(euiccDER, eumDER, ci.SubjectKeyId, []pki.Variant{pki.VariantO}, now)
	if err != nil {
		t.Fatal(err)
	}

	euiccSK, err := signer.LoadFile(signerData + "SK_EUICC_SIG_NIST.pem")
	if err != nil {
		t.Fatal(err)
	}

	e := &env{
		t: t, db: database, path: filepath.Join(dir, "esim.db"), srv: srv, clock: c, rec: rec, spans: spans, metrics: registry, ci: ci, store: creds.CIs, eid: chain.EID, euicc: euiccDER,
		eum: eumDER, euiccSK: euiccSK, creds: creds,
	}
	if _, err := e.db.CreateProfileType(ctx, testType(), e.clock.Now()); err != nil {
		t.Fatal(err)
	}

	e.createProfile(testICCID, "001010123456789")

	return e
}

func testType() upp.Type {
	return upp.Type{
		Name: "lab", ISIM: true, SUCIScheme: upp.SUCINull, SPN: "Ella", SMSCAddress: "15550100",
		PIN:                  upp.PINPolicy{PIN1Enabled: false, PINAttempts: 3, PUKAttempts: 10},
		AllowFieldTestEUICCs: true,
		Metadata:             upp.Metadata{ServiceProviderName: "Ella", ProfileName: "lab", Notifications: upp.DefaultNotifications(smdpAddress)},
	}
}

func (e *env) createProfile(iccid, imsi string) {
	ctx := e.t.Context()

	ki, _ := hex.DecodeString(testKi)
	if iccid != testICCID {
		copy(ki[len(ki)-4:], iccid[len(iccid)-4:])
	}

	opc, _ := hex.DecodeString(testOPc)
	s := upp.Subscriber{
		ICCID: iccid, IMSI: imsi, MNCLength: 2, Ki: ki, OPc: opc, MSISDN: "15551234", PIN1: "0000", PUK1: "12345678",
	}

	res, err := upp.Build(testType(), s)
	if err != nil {
		e.t.Fatal(err)
	}

	if _, err := e.db.CreateProfile(ctx, db.NewProfile{
		Profile: db.Profile{
			ProfileType: "lab", ICCID: s.ICCID, IMSI: s.IMSI, MNCLength: 2, MSISDN: s.MSISDN, ISIM: testType().ISIM,
		},
		Ki: ki, OPc: opc, UPP: res.Package.Encode(),
		Codes: db.ProfileCodes{PIN1: s.PIN1, PUK1: s.PUK1, PIN2: res.PIN2, PUK2: res.PUK2, ADM1: res.ADM1},
	}, e.clock.Now()); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) order(eid, cc string) string {
	e.t.Helper()

	return e.orderFor(testICCID, "ABCDE-12345-FGHIJ-67890", eid, cc)
}

func (e *env) orderFor(iccid, mid, eid, cc string) string {
	e.t.Helper()

	o := db.NewOrder{ICCID: iccid, MatchingID: mid, EID: eid}

	if cc != "" {
		sum := sha256.Sum256([]byte(cc))
		o.CCHash = sum[:]
	}

	if err := e.db.CreateOrder(e.t.Context(), o, e.clock.Now()); err != nil {
		e.t.Fatal(err)
	}

	return "LPA:1$" + smdpAddress + "$" + mid
}

func (e *env) lpa(binding euiccsim.Binding) *euiccsim.LPA {
	pool := x509.NewCertPool()
	pool.AddCert(e.ci)

	return &euiccsim.LPA{
		BaseURL: e.srv.URL,
		Client: &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs: pool, ServerName: smdpAddress, MinVersion: tls.VersionTLS12,
		}}},
		Binding: binding,
		EUICC: &euiccsim.EUICC{
			EID: e.eid, Certificate: e.euicc, EUM: e.eum, Key: e.euiccSK, CIs: e.store, CISKI: e.ci.SubjectKeyId,
			FreeMemory: 64 << 10, SVN: rspasn1.VersionType{2, 2, 0}, Capability: euiccsim.Capabilities(1, 2, 4, 8),
			Now: e.clock.Now,
		},
	}
}

func (e *env) state() db.ProfileState {
	e.t.Helper()

	p, err := e.db.GetProfile(e.t.Context(), testICCID)
	if err != nil {
		e.t.Fatal(err)
	}

	return p.State
}

func (e *env) storedUPP() []byte {
	e.t.Helper()

	p, err := e.db.ProfileSecrets(e.t.Context(), testICCID)
	if err != nil {
		e.t.Fatal(err)
	}

	return p.UPP
}

func matchingID(t *testing.T, code string) string {
	t.Helper()

	_, mid, _, err := euiccsim.ParseActivationCode(code)
	if err != nil {
		t.Fatal(err)
	}

	return mid
}

func expectFailure(t *testing.T, binding euiccsim.Binding, f *euiccsim.Failure, err error, subject, reason string, code int64) {
	t.Helper()

	if err != nil {
		t.Fatal(err)
	}

	if f == nil {
		t.Fatalf("expected failure %s/%s, got success", subject, reason)
	}

	if binding == euiccsim.BindingJSON && (f.Subject != subject || f.Reason != reason) {
		t.Fatalf("failure = %s, want %s/%s", f, subject, reason)
	}

	if binding == euiccsim.BindingASN1 && f.Code != code {
		t.Fatalf("failure = %s, want code %d", f, code)
	}
}

func TestDownload(t *testing.T) {
	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			e := newEnv(t, options{})
			code := e.order("", "")

			res, f, err := e.lpa(b.binding).Download(t.Context(), code, "")
			if err != nil || f != nil {
				t.Fatalf("Download: %v %v", f, err)
			}

			if res.ICCID != testICCID {
				t.Errorf("ICCID = %s", res.ICCID)
			}

			if !bytes.Equal(res.UPP, e.storedUPP()) {
				t.Fatal("the decrypted UPP differs from the stored UPP")
			}

			if s := e.state(); s != db.StateInstalled {
				t.Fatalf("state = %s, want installed", s)
			}

			o, err := e.db.GetOrder(t.Context(), testICCID)
			if err != nil || o.EID != e.eid {
				t.Fatalf("order EID = %q (%v), want %s", o.EID, err, e.eid)
			}

			logs := e.rec.Records(t)
			for _, secret := range []string{testKi, strings.ToUpper(testKi), testOPc, strings.ToUpper(testOPc)} {
				for _, r := range logs {
					for _, v := range r {
						if s, ok := v.(string); ok && strings.Contains(s, secret) {
							t.Fatalf("a log record contains a secret: %v", r)
						}
					}
				}
			}

			if len(e.rec.Messages(t, "audit event")) < 4 {
				t.Fatal("expected audit events for every step")
			}
		})
	}
}

func TestDownloadWithEIDOrderAndNoMatchingID(t *testing.T) {
	e := newEnv(t, options{})
	e.order(e.eid, "")

	res, f, err := e.lpa(euiccsim.BindingJSON).Download(t.Context(), "LPA:1$"+smdpAddress+"$", "")
	if err != nil || f != nil {
		t.Fatalf("Download: %v %v", f, err)
	}

	if !bytes.Equal(res.UPP, e.storedUPP()) || e.state() != db.StateInstalled {
		t.Fatal("the profile was not installed")
	}
}

func TestConfirmationCode(t *testing.T) {
	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			e := newEnv(t, options{})
			code := e.order("", "1234")
			l := e.lpa(b.binding)
			ctx := t.Context()
			mid := matchingID(t, code)

			s := authenticated(t, l, mid)

			if !s.CCRequired {
				t.Fatal("ccRequiredFlag is not set")
			}

			_, f, err := l.GetBoundProfilePackage(ctx, s, "")
			expectFailure(t, b.binding, f, err, "8.2.7", "2.2", rspasn1.GetBoundProfilePackageErrorConfirmationCodeMissing)

			s = authenticated(t, l, mid)

			_, f, err = l.GetBoundProfilePackage(ctx, s, "9999")
			expectFailure(t, b.binding, f, err, "8.2.7", "3.8", rspasn1.GetBoundProfilePackageErrorConfirmationCodeRefused)

			_, f, err = l.GetBoundProfilePackage(ctx, s, "1234")
			expectFailure(t, b.binding, f, err, "8.10.1", "3.9", rspasn1.GetBoundProfilePackageErrorInvalidTransactionID)

			s = authenticated(t, l, mid)

			bound, f, err := l.GetBoundProfilePackage(ctx, s, "1234")
			if f != nil || err != nil {
				t.Fatal(f, err)
			}

			res, err := l.Install(s, bound)
			if err != nil || !bytes.Equal(res.UPP, e.storedUPP()) {
				t.Fatalf("Install: %v", err)
			}
		})
	}
}

func TestConfirmationCodeRetriesExceeded(t *testing.T) {
	e := newEnv(t, options{maxCCAttempts: 2})
	code := e.order("", "1234")
	l := e.lpa(euiccsim.BindingJSON)
	ctx := t.Context()
	mid := matchingID(t, code)

	_, f, err := l.GetBoundProfilePackage(ctx, authenticated(t, l, mid), "0000")
	expectFailure(t, euiccsim.BindingJSON, f, err, "8.2.7", "3.8", 0)

	_, f, err = l.GetBoundProfilePackage(ctx, authenticated(t, l, mid), "0000")
	expectFailure(t, euiccsim.BindingJSON, f, err, "8.2.7", "6.4", 0)

	if e.state() != db.StateError {
		t.Fatalf("state = %s, want error", e.state())
	}

	s, _, _ := l.InitiateAuthentication(ctx, smdpAddress)
	f, err = l.AuthenticateClient(ctx, s, mid)
	expectFailure(t, euiccsim.BindingJSON, f, err, "8.2", "1.2", 0)
}

func authenticated(t *testing.T, l *euiccsim.LPA, mid string) *euiccsim.Session {
	t.Helper()

	s, f, err := l.InitiateAuthentication(t.Context(), smdpAddress)
	if f != nil || err != nil {
		t.Fatal(f, err)
	}

	if f, err := l.AuthenticateClient(t.Context(), s, mid); f != nil || err != nil {
		t.Fatal(f, err)
	}

	return s
}

func TestBPPReuseOnRetry(t *testing.T) {
	e := newEnv(t, options{})
	code := e.order("", "")
	l := e.lpa(euiccsim.BindingJSON)
	ctx := t.Context()
	mid := matchingID(t, code)

	s1, _, _ := l.InitiateAuthentication(ctx, smdpAddress)
	if f, err := l.AuthenticateClient(ctx, s1, mid); f != nil || err != nil {
		t.Fatal(f, err)
	}

	first, f, err := l.GetBoundProfilePackage(ctx, s1, "")
	if f != nil || err != nil {
		t.Fatal(f, err)
	}

	s2, _, _ := l.InitiateAuthentication(ctx, smdpAddress)
	if f, err := l.AuthenticateClient(ctx, s2, mid); f != nil || err != nil {
		t.Fatal(f, err)
	}

	if !bytes.Equal(s2.BPPEUICCOtpk, s1.OtPK()) {
		t.Fatal("smdpSigned2 does not carry the otPK.EUICC.ECKA of the previous binding")
	}

	second, f, err := l.GetBoundProfilePackage(ctx, s2, "")
	if f != nil || err != nil {
		t.Fatal(f, err)
	}

	b1, _ := rspasn1.DecodeBoundProfilePackage(first)
	b2, _ := rspasn1.DecodeBoundProfilePackage(second)

	if !equalSegments(b1.SequenceOf86, b2.SequenceOf86) || !equalSegments(b1.FirstSequenceOf87, b2.FirstSequenceOf87) {
		t.Fatal("the retried BPP was not reused")
	}

	if bytes.Equal(b1.ISCRaw, b2.ISCRaw) {
		t.Fatal("the retried BPP keeps the old transaction")
	}

	res, err := l.Install(s2, second)
	if err != nil || !bytes.Equal(res.UPP, e.storedUPP()) {
		t.Fatalf("Install: %v", err)
	}

	if f, err := l.HandleNotification(ctx, &rspasn1.PendingNotification{ProfileInstallationResult: res.PIR}); f != nil || err != nil {
		t.Fatal(f, err)
	}

	if e.state() != db.StateInstalled {
		t.Fatalf("state = %s", e.state())
	}
}

func equalSegments(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}

	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			return false
		}
	}

	return true
}

func TestWrongMatchingID(t *testing.T) {
	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			e := newEnv(t, options{})
			e.order("", "")

			_, f, err := e.lpa(b.binding).Download(t.Context(), "LPA:1$"+smdpAddress+"$WRONG-MATCH", "")
			expectFailure(t, b.binding, f, err, "8.2.6", "3.8", rspasn1.AuthenticateClientErrorMatchingIDRefused)

			if e.state() != db.StateReleased {
				t.Fatalf("state = %s", e.state())
			}
		})
	}
}

func TestEIDMismatch(t *testing.T) {
	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			e := newEnv(t, options{})
			code := e.order(otherEID, "")

			_, f, err := e.lpa(b.binding).Download(t.Context(), code, "")
			expectFailure(t, b.binding, f, err, "8.1.1", "3.8", rspasn1.AuthenticateClientErrorEIDMismatch)
		})
	}
}

func TestTooManyAttempts(t *testing.T) {
	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			e := newEnv(t, options{maxDownloadAttempts: 2})
			code := e.order("", "")
			l := e.lpa(b.binding)
			ctx := t.Context()
			mid := matchingID(t, code)

			for range 2 {
				s, _, _ := l.InitiateAuthentication(ctx, smdpAddress)
				if f, err := l.AuthenticateClient(ctx, s, mid); f != nil || err != nil {
					t.Fatal(f, err)
				}
			}

			s, _, _ := l.InitiateAuthentication(ctx, smdpAddress)
			f, err := l.AuthenticateClient(ctx, s, mid)
			expectFailure(t, b.binding, f, err, "8.8.5", "6.4", rspasn1.AuthenticateClientErrorUndefined)

			if e.state() != db.StateError {
				t.Fatalf("state = %s, want error", e.state())
			}

			s, _, _ = l.InitiateAuthentication(ctx, smdpAddress)
			f, err = l.AuthenticateClient(ctx, s, mid)
			expectFailure(t, b.binding, f, err, "8.8.5", "6.4", rspasn1.AuthenticateClientErrorUndefined)
		})
	}
}

func TestBadSignature(t *testing.T) {
	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			e := newEnv(t, options{})
			code := e.order("", "")
			l := e.lpa(b.binding)
			l.EUICC.CorruptStep = "euiccSignature1"

			_, f, err := l.Download(t.Context(), code, "")
			expectFailure(t, b.binding, f, err, "8.1", "6.1", rspasn1.AuthenticateClientErrorEUICCSignatureInvalid)

			l.EUICC.CorruptStep = "euiccSignature2"

			_, f, err = l.Download(t.Context(), code, "")
			expectFailure(t, b.binding, f, err, "8.1", "6.1", rspasn1.GetBoundProfilePackageErrorEUICCSignatureInvalid)

			if e.state() != db.StateReleased {
				t.Fatalf("state = %s", e.state())
			}
		})
	}
}

func TestBadPIRSignatureIsIgnored(t *testing.T) {
	e := newEnv(t, options{})
	code := e.order("", "")
	l := e.lpa(euiccsim.BindingJSON)
	l.EUICC.CorruptStep = "euiccSignPIR"

	if _, f, err := l.Download(t.Context(), code, ""); f != nil || err != nil {
		t.Fatal(f, err)
	}

	if e.state() != db.StateDownloaded {
		t.Fatalf("state = %s, want downloaded", e.state())
	}
}

func TestUnknownTransactionID(t *testing.T) {
	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			e := newEnv(t, options{})
			code := e.order("", "")
			l := e.lpa(b.binding)
			ctx := t.Context()
			mid := matchingID(t, code)

			s, _, _ := l.InitiateAuthentication(ctx, smdpAddress)
			s.TransactionID = bytes.Repeat([]byte{0x42}, 16)

			f, err := l.AuthenticateClient(ctx, s, mid)
			expectFailure(t, b.binding, f, err, "8.10.1", "3.9", rspasn1.AuthenticateClientErrorInvalidTransactionID)
		})
	}
}

func TestExpiredSession(t *testing.T) {
	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			e := newEnv(t, options{})
			code := e.order("", "")
			l := e.lpa(b.binding)
			ctx := t.Context()
			mid := matchingID(t, code)

			s, _, _ := l.InitiateAuthentication(ctx, smdpAddress)
			if f, err := l.AuthenticateClient(ctx, s, mid); f != nil || err != nil {
				t.Fatal(f, err)
			}

			e.clock.Advance(es9plus.DefaultSessionTTL + time.Second)

			_, f, err := l.GetBoundProfilePackage(ctx, s, "")
			expectFailure(t, b.binding, f, err, "8.10.1", "3.9", rspasn1.GetBoundProfilePackageErrorInvalidTransactionID)
		})
	}
}

func TestCancelSession(t *testing.T) {
	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			e := newEnv(t, options{})
			code := e.order("", "")
			l := e.lpa(b.binding)
			ctx := t.Context()
			mid := matchingID(t, code)

			s, _, _ := l.InitiateAuthentication(ctx, smdpAddress)
			if f, err := l.AuthenticateClient(ctx, s, mid); f != nil || err != nil {
				t.Fatal(f, err)
			}

			if f, err := l.CancelSession(ctx, s, rspasn1.CancelReasonPostponed); f != nil || err != nil {
				t.Fatal(f, err)
			}

			if e.state() != db.StateReleased {
				t.Fatalf("state after postponed = %s", e.state())
			}

			_, f, err := l.GetBoundProfilePackage(ctx, s, "")
			expectFailure(t, b.binding, f, err, "8.10.1", "3.9", rspasn1.GetBoundProfilePackageErrorInvalidTransactionID)

			s, _, _ = l.InitiateAuthentication(ctx, smdpAddress)
			if f, err := l.AuthenticateClient(ctx, s, mid); f != nil || err != nil {
				t.Fatal(f, err)
			}

			if f, err := l.CancelSession(ctx, s, rspasn1.CancelReasonEndUserRejection); f != nil || err != nil {
				t.Fatal(f, err)
			}

			if e.state() != db.StateError {
				t.Fatalf("state after end user rejection = %s", e.state())
			}

			f, err = l.CancelSession(ctx, s, rspasn1.CancelReasonEndUserRejection)
			expectFailure(t, b.binding, f, err, "8.10.1", "3.9", rspasn1.CancelSessionErrorInvalidTransactionID)
		})
	}
}

func TestIneligibleEUICC(t *testing.T) {
	e := newEnv(t, options{})
	code := e.order("", "")
	l := e.lpa(euiccsim.BindingJSON)
	l.EUICC.Capability = euiccsim.Capabilities(1, 4)

	_, f, err := l.Download(t.Context(), code, "")
	expectFailure(t, euiccsim.BindingJSON, f, err, "8.2.5", "4.3", 0)

	if e.state() != db.StateError {
		t.Fatalf("state = %s, want error", e.state())
	}
}

func TestInsufficientMemory(t *testing.T) {
	e := newEnv(t, options{})
	code := e.order("", "")
	l := e.lpa(euiccsim.BindingJSON)
	l.EUICC.FreeMemory = 16

	_, f, err := l.Download(t.Context(), code, "")
	expectFailure(t, euiccsim.BindingJSON, f, err, "8.1", "4.8", 0)

	if e.state() != db.StateError {
		t.Fatalf("state = %s, want error", e.state())
	}
}

func TestDuplicateNotificationIsIgnored(t *testing.T) {
	e := newEnv(t, options{})
	code := e.order("", "")
	l := e.lpa(euiccsim.BindingASN1)

	res, f, err := l.Download(t.Context(), code, "")
	if f != nil || err != nil {
		t.Fatal(f, err)
	}

	if f, err := l.HandleNotification(t.Context(), &rspasn1.PendingNotification{ProfileInstallationResult: res.PIR}); f != nil || err != nil {
		t.Fatal(f, err)
	}

	if e.state() != db.StateInstalled {
		t.Fatalf("state = %s", e.state())
	}
}

func TestWrongSMDPAddress(t *testing.T) {
	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			e := newEnv(t, options{})
			_, f, err := e.lpa(b.binding).InitiateAuthentication(t.Context(), "other.example")
			expectFailure(t, b.binding, f, err, "8.8.1", "3.8", rspasn1.InitiateAuthenticationErrorInvalidDPAddress)
		})
	}
}

func TestUnsupportedSVN(t *testing.T) {
	e := newEnv(t, options{})
	l := e.lpa(euiccsim.BindingJSON)
	l.EUICC.SVN = rspasn1.VersionType{1, 0, 0}

	_, f, err := l.InitiateAuthentication(t.Context(), smdpAddress)
	expectFailure(t, euiccsim.BindingJSON, f, err, "8.8.3", "3.1", 0)
}

func TestUnknownCI(t *testing.T) {
	e := newEnv(t, options{})
	l := e.lpa(euiccsim.BindingJSON)
	l.EUICC.CISKI = bytes.Repeat([]byte{1}, 20)

	_, f, err := l.InitiateAuthentication(t.Context(), smdpAddress)
	expectFailure(t, euiccsim.BindingJSON, f, err, "8.8.2", "3.1", 0)
}

func TestTLSCipherSuites(t *testing.T) {
	e := newEnv(t, options{})

	pool := x509.NewCertPool()
	pool.AddCert(e.ci)

	for _, suite := range []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256} {
		cfg := &tls.Config{
			RootCAs: pool, ServerName: smdpAddress, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
			CipherSuites: []uint16{suite},
		}

		conn, err := (&tls.Dialer{Config: cfg}).DialContext(t.Context(), "tcp", strings.TrimPrefix(e.srv.URL, "https://"))
		if err != nil {
			t.Fatalf("%s: %v", tls.CipherSuiteName(suite), err)
		}

		if got := conn.(*tls.Conn).ConnectionState().CipherSuite; got != suite {
			t.Errorf("suite = %s", tls.CipherSuiteName(got))
		}

		_ = conn.Close()
	}

	cfg := &tls.Config{
		RootCAs: pool, ServerName: smdpAddress, MaxVersion: tls.VersionTLS11, MinVersion: tls.VersionTLS10, // #nosec G402
	}

	if conn, err := (&tls.Dialer{Config: cfg}).DialContext(t.Context(), "tcp", strings.TrimPrefix(e.srv.URL, "https://")); err == nil {
		_ = conn.Close()

		t.Fatal("TLS 1.1 was accepted")
	}
}

func TestMissingAdminProtocol(t *testing.T) {
	e := newEnv(t, options{})
	l := e.lpa(euiccsim.BindingJSON)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, e.srv.URL+"/gsma/rsp2/asn1",
		strings.NewReader("\x30\x00"))
	if err != nil {
		t.Fatal(err)
	}

	req.Header.Set("Content-Type", "application/x-gsma-rsp-asn1")

	resp, err := l.Client.Do(req)
	if err != nil {
		t.Fatal(err)
	}

	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d", resp.StatusCode)
	}
}

func TestDownloadFailsWithoutItsAuditLog(t *testing.T) {
	e := newEnv(t, options{})
	code := e.order("", "")
	l := e.lpa(euiccsim.BindingJSON)
	s := authenticated(t, l, matchingID(t, code))

	dbtest.FailAuditLogs(t, e.path)

	if _, f, err := l.GetBoundProfilePackage(t.Context(), s, ""); err != nil || f == nil || f.HTTP != http.StatusInternalServerError {
		t.Fatalf("GetBoundProfilePackage = %v, %v", f, err)
	}

	if e.state() != db.StateReleased {
		t.Fatalf("state = %s", e.state())
	}

	if b, err := e.db.GetOrderBinding(t.Context(), mustOrder(t, e).ID); err == nil {
		t.Fatalf("binding = %+v", b)
	}

	if _, f, err := l.InitiateAuthentication(t.Context(), smdpAddress); err != nil || f == nil || f.HTTP != http.StatusInternalServerError {
		t.Fatalf("InitiateAuthentication = %v, %v", f, err)
	}
}

func mustOrder(t *testing.T, e *env) db.Order {
	t.Helper()

	o, err := e.db.GetOrder(t.Context(), testICCID)
	if err != nil {
		t.Fatal(err)
	}

	return o
}
