package eim_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ellanetworks/esim/internal/config"
	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/eim"
	"github.com/ellanetworks/esim/internal/eim/esipa"
	"github.com/ellanetworks/esim/internal/euiccsim"
	"github.com/ellanetworks/esim/internal/ipasim"
	"github.com/ellanetworks/esim/internal/pki"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
	"github.com/ellanetworks/esim/internal/signer"
)

const (
	pkiData    = "../pki/testdata/variant_o/"
	signerData = "../signer/testdata/"
	eimID      = "eim.example.com"
	otherEimID = "eim2.example.com"
	unknownEID = "89049032123451234512345678901332"
	operator   = "operator"
	smdpAddr   = "smdp.example.com"
)

var (
	iccidA = rspasn1.ICCID{0x98, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf1}
	iccidB = rspasn1.ICCID{0x98, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf2}
	iccidC = rspasn1.ICCID{0x98, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf3}
)

var bindings = []struct {
	name    string
	binding ipasim.Binding
}{
	{"asn1", ipasim.BindingASN1},
	{"json", ipasim.BindingJSON},
}

type env struct {
	t      *testing.T
	dbPath string
	db     *db.DB
	key    *ecdsa.PrivateKey
	cis    *pki.Store
	core   *eim.EIM
	srv    *httptest.Server
	euicc  *ipasim.EUICC
	ipad   *ipasim.IPAd
	eid    string
	ci     *x509.Certificate
	es9    eim.ES9Config
	offset atomic.Int64
	hold   bool
	held   [][]byte
}

func (e *env) now() time.Time {
	return time.Now().Add(time.Duration(e.offset.Load()))
}

func (e *env) advance(d time.Duration) {
	e.offset.Add(int64(d))
}

func read(t *testing.T, path string) []byte {
	t.Helper()

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	return b
}

func tlsCertificate(t *testing.T) tls.Certificate {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: eimID}, DNSNames: []string{eimID}, IPAddresses: []net.IP{net.IPv6loopback, net.IPv4(127, 0, 0, 1)},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func newEnv(t *testing.T, binding ipasim.Binding, associationToken bool) *env {
	t.Helper()

	e := &env{t: t, dbPath: filepath.Join(t.TempDir(), "eim.db"), cis: pki.NewStore()}

	cis, err := e.cis.LoadFile(pkiData + "CERT_CI_SIG_NIST.pem")
	if err != nil {
		t.Fatal(err)
	}

	e.ci = cis[0].Certificate

	if e.key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}

	e.open()

	cert := tlsCertificate(t)
	e.srv = httptest.NewUnstartedServer(esipa.New(esipa.Config{Core: coreProxy{e}}).Handler())
	e.srv.TLS = esipa.TLSConfig(cert, false)
	e.srv.StartTLS()
	t.Cleanup(e.srv.Close)

	euiccDER, eumDER := read(t, pkiData+"CERT_EUICC_SIG_NIST.der"), read(t, pkiData+"CERT_EUM_SIG_NIST.der")

	chain, err := e.cis.VerifyEUICCChain(euiccDER, eumDER, e.ci.SubjectKeyId, []pki.Variant{pki.VariantO}, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	e.eid = chain.EID

	sk, err := signer.LoadFile(signerData + "SK_EUICC_SIG_NIST.pem")
	if err != nil {
		t.Fatal(err)
	}

	e.euicc = &ipasim.EUICC{Base: &euiccsim.EUICC{
		EID: e.eid, Key: sk, Certificate: euiccDER, EUM: eumDER, CISKI: e.ci.SubjectKeyId, FreeMemory: 64 << 10,
		SVN: rspasn1.VersionType{2, 3, 0}, Capability: euiccsim.Capabilities(1, 2),
	}}

	notify := []rspasn1.NotificationConfigurationInformation{{
		ProfileManagementOperation: rspasn1.NamedBits(rspasn1.NotificationEnable, rspasn1.NotificationDisable, rspasn1.NotificationDelete),
		NotificationAddress:        smdpAddr,
	}}

	for _, p := range []ipasim.Profile{
		{ICCID: iccidA, Enabled: true, Class: rspasn1.ProfileClassOperational, Name: "A", FallbackAllowed: true, Notifications: notify},
		{ICCID: iccidB, Class: rspasn1.ProfileClassOperational, Name: "B", Notifications: notify},
		{ICCID: iccidC, Class: rspasn1.ProfileClassOperational, Name: "C", Notifications: notify},
	} {
		if err := e.euicc.InstallProfile(p); err != nil {
			t.Fatal(err)
		}
	}

	data, err := eim.ConfigurationData(eim.ConfigData{
		EIM: config.EIM{ID: eimID, IDType: config.EimIDTypeFQDN}, PublicKey: &e.key.PublicKey, AssociationToken: associationToken,
		TLSCertificate: cert.Leaf.Raw,
	})
	if err != nil {
		t.Fatal(err)
	}

	req, err := (&rspasn1.AddInitialEimRequest{EimConfigurations: []rspasn1.EimConfigurationData{*data}}).Encode()
	if err != nil {
		t.Fatal(err)
	}

	out, err := e.euicc.AddInitialEim(req)
	if err != nil {
		t.Fatal(err)
	}

	if resp, err := rspasn1.DecodeAddInitialEimResponse(out); err != nil || resp.Error != nil || len(resp.Ok) != 1 {
		t.Fatalf("AddInitialEim = %+v, %v", resp, err)
	}

	e.ipad = &ipasim.IPAd{
		EUICC: e.euicc, URL: e.srv.URL, EimID: eimID, HTTP: e.srv.Client(), Binding: binding,
		Capabilities: rspasn1.IpaCapabilities{IpaFeatures: rspasn1.NamedBits(rspasn1.IpaFeatureDirectRspServerCommunication)},
	}

	if err := e.core.RegisterEUICC(t.Context(), e.eid, 0); err != nil {
		t.Fatal(err)
	}

	return e
}

type coreProxy struct{ e *env }

func (p coreProxy) GetEimPackage(ctx context.Context, r *rspasn1.GetEimPackageRequest) (*rspasn1.GetEimPackageResponse, error) {
	return p.e.core.GetEimPackage(ctx, r)
}

func (p coreProxy) ProvideEimPackageResult(ctx context.Context, r *rspasn1.ProvideEimPackageResult) (*rspasn1.ProvideEimPackageResultResponse, error) {
	return p.e.core.ProvideEimPackageResult(ctx, r)
}

func (p coreProxy) InitiateAuthentication(ctx context.Context, r *rspasn1.InitiateAuthenticationRequestEsipa) (*rspasn1.InitiateAuthenticationResponseEsipa, *eim.RelayedStatus, error) {
	return p.e.core.InitiateAuthentication(ctx, r)
}

func (p coreProxy) AuthenticateClient(ctx context.Context, r *rspasn1.AuthenticateClientRequestEsipa) (*rspasn1.AuthenticateClientResponseEsipa, *eim.RelayedStatus, error) {
	return p.e.core.AuthenticateClient(ctx, r)
}

func (p coreProxy) GetBoundProfilePackage(ctx context.Context, r *rspasn1.GetBoundProfilePackageRequestEsipa) (*rspasn1.GetBoundProfilePackageResponseEsipa, *eim.RelayedStatus, error) {
	return p.e.core.GetBoundProfilePackage(ctx, r)
}

func (p coreProxy) CancelSession(ctx context.Context, r *rspasn1.CancelSessionRequestEsipa) (*rspasn1.CancelSessionResponseEsipa, *eim.RelayedStatus, error) {
	return p.e.core.CancelSession(ctx, r)
}

func (p coreProxy) HandleNotification(ctx context.Context, r *rspasn1.HandleNotificationEsipa) error {
	if p.e.hold && r.PendingNotification != nil {
		p.e.held = append(p.e.held, r.PendingNotification)
		return nil
	}

	return p.e.core.HandleNotification(ctx, r)
}

func (e *env) open() {
	e.t.Helper()

	d, err := db.EIM.Open(e.t.Context(), e.dbPath)
	if err != nil {
		e.t.Fatal(err)
	}

	e.db = d
	e.t.Cleanup(func() { _ = d.Close() })
	e.core = eim.New(eim.Config{ID: eimID, DB: d, Signer: e.key, CIs: e.cis, ES9: e.es9, Now: e.now})
}

func (e *env) restart() {
	e.t.Helper()

	if err := e.db.Close(); err != nil {
		e.t.Fatal(err)
	}

	e.open()
}

func (e *env) poll() *ipasim.Step {
	e.t.Helper()

	step, err := e.ipad.Poll(e.t.Context())
	if err != nil {
		e.t.Fatal(err)
	}

	return step
}

func (e *env) firstContact() {
	e.t.Helper()

	if step := e.poll(); step.Outcome != ipasim.OutcomeIpaEuiccData || step.Data == nil || step.Data.Data == nil {
		e.t.Fatalf("first contact: %+v", step)
	}

	m, err := e.db.GetManagedEUICC(e.t.Context(), e.eid)
	if err != nil {
		e.t.Fatal(err)
	}

	if m.EUICCCertificate == nil || m.EUMCertificate == nil || m.IpaCapabilities == nil || m.EUICCInfo2 == nil {
		e.t.Fatalf("IpaEuiccData not stored: %+v", m)
	}

	if step := e.poll(); step.Outcome != ipasim.OutcomeNoPackage {
		e.t.Fatalf("after first contact: %+v", step)
	}
}

func (e *env) run(p db.EimPackage) eim.Outcome {
	e.t.Helper()

	step := e.poll()
	if step.Outcome != ipasim.OutcomeEuiccPackage {
		e.t.Fatalf("package %d: outcome %v", p.ID, step.Outcome)
	}

	return e.outcome(p.ID)
}

func (e *env) outcome(id int64) eim.Outcome {
	e.t.Helper()

	results, err := e.db.ListEimResults(e.t.Context(), id)
	if err != nil || len(results) == 0 {
		e.t.Fatalf("results of package %d: %v, %v", id, results, err)
	}

	o, err := eim.ParseOutcome(results[len(results)-1].Outcome)
	if err != nil {
		e.t.Fatal(err)
	}

	return o
}

func (e *env) state(id int64) db.EimPackageState {
	e.t.Helper()

	p, err := e.db.GetEimPackage(e.t.Context(), id)
	if err != nil {
		e.t.Fatal(err)
	}

	return p.State
}

func (e *env) psmos(psmos ...rspasn1.Psmo) db.EimPackage {
	e.t.Helper()

	p, err := e.core.QueuePSMOs(e.t.Context(), e.eid, psmos, operator)
	if err != nil {
		e.t.Fatal(err)
	}

	return p
}

func (e *env) ecos(ecos ...rspasn1.Eco) db.EimPackage {
	e.t.Helper()

	p, err := e.core.QueueECOs(e.t.Context(), e.eid, ecos, operator)
	if err != nil {
		e.t.Fatal(err)
	}

	return p
}

func (e *env) expectDone(p db.EimPackage, commands ...string) eim.Outcome {
	e.t.Helper()

	o := e.run(p)
	if st := e.state(p.ID); st != db.EimPackageDone || o.Status != eim.StatusExecuted || len(o.Commands) != len(commands) {
		e.t.Fatalf("package %d: state %s, outcome %+v", p.ID, st, o)
	}

	for i, c := range o.Commands {
		if c.Command != commands[i] || !c.OK {
			e.t.Fatalf("package %d command %d: %+v, want %s", p.ID, i, c, commands[i])
		}
	}

	return o
}

func ptr[T any](v T) *T { return &v }

func profile(t *testing.T, u *ipasim.EUICC, iccid rspasn1.ICCID) ipasim.Profile {
	t.Helper()

	for _, p := range u.Profiles() {
		if p.ICCID == iccid {
			return p
		}
	}

	t.Fatalf("profile %X not found", iccid[:])

	return ipasim.Profile{}
}

func TestPSMOs(t *testing.T) {
	t.Parallel()

	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			t.Parallel()

			e := newEnv(t, b.binding, false)
			e.firstContact()

			o := e.expectDone(e.psmos(rspasn1.Psmo{ListProfileInfo: &rspasn1.ProfileInfoListRequest{}}, rspasn1.Psmo{GetRAT: true}),
				"listProfileInfo", "getRAT")
			if o.Commands[0].Profiles == nil || *o.Commands[0].Profiles != 3 {
				t.Fatalf("listProfileInfo: %+v", o.Commands[0])
			}

			e.expectDone(e.psmos(rspasn1.Psmo{Enable: &rspasn1.PsmoEnable{ICCID: iccidB}}), "enable")

			if !profile(t, e.euicc, iccidB).Enabled || profile(t, e.euicc, iccidA).Enabled {
				t.Fatal("profile B is not the enabled profile")
			}

			e.expectDone(e.psmos(rspasn1.Psmo{Disable: &iccidB}), "disable")
			e.expectDone(e.psmos(rspasn1.Psmo{SetFallbackAttribute: &iccidA}), "setFallbackAttribute")
			e.expectDone(e.psmos(rspasn1.Psmo{UnsetFallbackAttribute: true}), "unsetFallbackAttribute")
			e.expectDone(e.psmos(rspasn1.Psmo{SetDefaultDpAddress: ptr(smdpAddr)}), "setDefaultDpAddress")

			if got := e.euicc.DefaultSmdpAddress(); got != smdpAddr {
				t.Fatalf("default SM-DP+ address %q", got)
			}

			e.expectDone(e.psmos(rspasn1.Psmo{ConfigureImmediateEnable: &rspasn1.ConfigureImmediateEnable{
				ImmediateEnableFlag: true, DefaultSmdpAddress: ptr(smdpAddr),
			}}), "configureImmediateEnable")

			if enabled, _ := e.euicc.ImmediateEnable(); !enabled {
				t.Fatal("immediate enable is not configured")
			}

			e.expectDone(e.psmos(rspasn1.Psmo{Delete: &iccidC}), "delete")

			if n := len(e.euicc.Profiles()); n != 2 {
				t.Fatalf("%d profiles after delete", n)
			}

			if step := e.poll(); step.Outcome != ipasim.OutcomeNoPackage {
				t.Fatalf("queue not empty: %+v", step)
			}
		})
	}
}

func TestECOs(t *testing.T) {
	t.Parallel()

	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			t.Parallel()

			e := newEnv(t, b.binding, false)
			e.firstContact()

			other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}

			spki, err := x509.MarshalPKIXPublicKey(&other.PublicKey)
			if err != nil {
				t.Fatal(err)
			}

			e.expectDone(e.ecos(rspasn1.Eco{AddEim: &rspasn1.EimConfigurationData{
				EimID: otherEimID, EimIDType: ptr(rspasn1.EimIDTypeFQDN), CounterValue: ptr(int64(0)), EimPublicKey: spki,
			}}), "addEim")

			o := e.expectDone(e.ecos(rspasn1.Eco{ListEim: true}), "listEim")
			if len(o.Commands[0].EimIDs) != 2 {
				t.Fatalf("listEim: %+v", o.Commands[0])
			}

			e.expectDone(e.ecos(rspasn1.Eco{UpdateEim: &rspasn1.EimConfigurationData{EimID: otherEimID, CounterValue: ptr(int64(10))}}),
				"updateEim")

			if c, _ := e.euicc.CounterValue(otherEimID); c != 10 {
				t.Fatalf("counter of %s on the eUICC: %d", otherEimID, c)
			}

			e.expectDone(e.ecos(rspasn1.Eco{DeleteEim: ptr(otherEimID)}), "deleteEim")

			e.expectDone(e.ecos(rspasn1.Eco{UpdateEim: &rspasn1.EimConfigurationData{EimID: eimID, CounterValue: ptr(int64(1000))}}),
				"updateEim")

			if c, _ := e.euicc.CounterValue(eimID); c != 1000 {
				t.Fatalf("own counter on the eUICC: %d", c)
			}

			m, err := e.db.GetManagedEUICC(t.Context(), e.eid)
			if err != nil || m.CounterValue != 1000 {
				t.Fatalf("own counter in the eIM: %d, %v", m.CounterValue, err)
			}

			p := e.psmos(rspasn1.Psmo{GetRAT: true})
			if *p.CounterValue != 1001 {
				t.Fatalf("next counter %d", *p.CounterValue)
			}

			e.expectDone(p, "getRAT")
		})
	}
}

func TestCounterAcrossRestarts(t *testing.T) {
	t.Parallel()

	e := newEnv(t, ipasim.BindingASN1, false)
	e.firstContact()

	var last int64

	for range 3 {
		p := e.psmos(rspasn1.Psmo{GetRAT: true})
		if *p.CounterValue <= last {
			t.Fatalf("counter %d after %d", *p.CounterValue, last)
		}

		last = *p.CounterValue

		e.restart()
		e.expectDone(p, "getRAT")
	}

	if c, _ := e.euicc.CounterValue(eimID); c != last {
		t.Fatalf("eUICC counter %d, want %d", c, last)
	}
}

func TestReplayRejected(t *testing.T) {
	t.Parallel()

	e := newEnv(t, ipasim.BindingASN1, false)
	e.firstContact()

	p := e.psmos(rspasn1.Psmo{GetRAT: true})
	e.expectDone(p, "getRAT")

	out, err := e.euicc.LoadEuiccPackage(p.DER)
	if err != nil {
		t.Fatal(err)
	}

	res, err := rspasn1.DecodeEuiccPackageResult(out)
	if err != nil {
		t.Fatal(err)
	}

	if res.ErrorSigned == nil || res.ErrorSigned.Data.ErrorCode != rspasn1.EuiccPackageErrorReplay {
		t.Fatalf("replayed package: %+v", res)
	}

	eid, err := eim.ParseEID(e.eid)
	if err != nil {
		t.Fatal(err)
	}

	resp, err := e.core.ProvideEimPackageResult(t.Context(), &rspasn1.ProvideEimPackageResult{
		EID: &eid, Result: rspasn1.EimPackageResult{EuiccPackageResult: res},
	})
	if err != nil || resp.Error != nil {
		t.Fatalf("ProvideEimPackageResult: %+v, %v", resp, err)
	}

	if st := e.state(p.ID); st != db.EimPackageDone {
		t.Fatalf("replay changed the package state to %s", st)
	}

	if o := e.outcome(p.ID); o.Status != eim.StatusErrorSigned || o.ErrorCode == nil || *o.ErrorCode != rspasn1.EuiccPackageErrorReplay {
		t.Fatalf("replay outcome %+v", o)
	}
}

func TestAssociationToken(t *testing.T) {
	t.Parallel()

	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			t.Parallel()

			e := newEnv(t, b.binding, true)
			e.firstContact()

			m, err := e.db.GetManagedEUICC(t.Context(), e.eid)
			if err != nil || m.AssociationToken != nil || m.SigningToken() == nil {
				t.Fatalf("association token not proposed: %+v, %v", m.SigningToken(), err)
			}

			e.expectDone(e.psmos(rspasn1.Psmo{GetRAT: true}), "getRAT")

			if m, err = e.db.GetManagedEUICC(t.Context(), e.eid); err != nil || m.AssociationToken == nil || m.HasProposedToken {
				t.Fatalf("association token not committed: %+v, %v", m.AssociationToken, err)
			}

			wrong := *m.AssociationToken + 100
			if err := e.db.UpdateManagedEUICC(t.Context(), e.eid, db.ManagedEUICCUpdate{SetAssociationToken: true, AssociationToken: &wrong},
				time.Now()); err != nil {
				t.Fatal(err)
			}

			p := e.psmos(rspasn1.Psmo{GetRAT: true})

			step := e.poll()
			if step.Result == nil || step.Result.ErrorUnsigned == nil || step.Result.ErrorUnsigned.AssociationToken == nil {
				t.Fatalf("package signed with a wrong token: %+v", step.Result)
			}

			if st := e.state(p.ID); st != db.EimPackageQueued {
				t.Fatalf("package not re-queued: %s", st)
			}

			e.expectDone(p, "getRAT")

			if m, err = e.db.GetManagedEUICC(t.Context(), e.eid); err != nil || m.AssociationToken == nil || *m.AssociationToken == wrong {
				t.Fatalf("association token not corrected: %+v, %v", m.AssociationToken, err)
			}
		})
	}
}

func TestUnsignedError(t *testing.T) {
	t.Parallel()

	e := newEnv(t, ipasim.BindingJSON, false)
	e.firstContact()

	token := int64(7)
	if err := e.db.UpdateManagedEUICC(t.Context(), e.eid, db.ManagedEUICCUpdate{SetAssociationToken: true, AssociationToken: &token},
		time.Now()); err != nil {
		t.Fatal(err)
	}

	p := e.psmos(rspasn1.Psmo{GetRAT: true})

	step := e.poll()
	if step.Result == nil || step.Result.ErrorUnsigned == nil || step.Result.ErrorUnsigned.AssociationToken != nil {
		t.Fatalf("result %+v", step.Result)
	}

	if o := e.outcome(p.ID); o.Status != eim.StatusErrorUnsigned {
		t.Fatalf("outcome %+v", o)
	}

	e.expectDone(p, "getRAT")

	e.euicc.MaxPackageSize = 64
	p = e.psmos(rspasn1.Psmo{SetDefaultDpAddress: ptr(smdpAddr)})

	step = e.poll()
	if r := step.Result; r == nil || r.ErrorUnsigned == nil || r.ErrorUnsigned.ErrorCode == nil ||
		*r.ErrorUnsigned.ErrorCode != rspasn1.EuiccPackageErrorSizeOverflow {
		t.Fatalf("result %+v", step.Result)
	}

	if st := e.state(p.ID); st != db.EimPackageFailed {
		t.Fatalf("state %s", st)
	}

	if m, err := e.db.GetManagedEUICC(t.Context(), e.eid); err != nil || m.MaxPackageSize != 0 {
		t.Fatalf("an unsigned error changed the maximum package size: %+v, %v", m.MaxPackageSize, err)
	}
}

func TestInvalidEUICCSignature(t *testing.T) {
	t.Parallel()

	e := newEnv(t, ipasim.BindingASN1, false)
	e.firstContact()

	e.euicc.CorruptSignatures = true
	p := e.psmos(rspasn1.Psmo{GetRAT: true})

	step := e.poll()
	if step.Outcome != ipasim.OutcomeEuiccPackage || len(step.Acknowledged) != 1 {
		t.Fatalf("result with a bad signature: %+v", step)
	}

	if st := e.state(p.ID); st != db.EimPackageDelivered {
		t.Fatalf("state %s", st)
	}

	if results, err := e.db.ListEimResults(t.Context(), p.ID); err != nil || len(results) != 0 {
		t.Fatalf("results %+v, %v", results, err)
	}
}

func TestUnknownEID(t *testing.T) {
	t.Parallel()

	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			t.Parallel()

			e := newEnv(t, b.binding, false)
			e.euicc.Base.EID = unknownEID

			_, err := e.ipad.Poll(t.Context())

			var pkgErr *ipasim.EimPackageError
			if !errors.As(err, &pkgErr) || pkgErr.Code != rspasn1.EimPackageErrorEIDNotFound {
				t.Fatalf("Poll with an unknown EID: %v", err)
			}
		})
	}
}

func notificationSeqNumbers(t *testing.T, list [][]byte) []int64 {
	t.Helper()

	out := []int64{}

	for _, der := range list {
		n, err := rspasn1.DecodePendingNotification(der)
		if err != nil || n.OtherSignedNotification == nil {
			t.Fatalf("pending Notification: %+v, %v", n, err)
		}

		out = append(out, n.OtherSignedNotification.TBSOtherNotification.SeqNumber)
	}

	return out
}

func (e *env) storedNotifications() []int64 {
	e.t.Helper()

	stored, err := e.db.ListEimNotifications(e.t.Context(), e.eid, db.EimNotificationPending)
	if err != nil {
		e.t.Fatal(err)
	}

	out := []int64{}
	for _, n := range stored {
		out = append(out, n.SeqNumber)
	}

	return out
}

func (e *env) results(id int64) []db.EimResult {
	e.t.Helper()

	results, err := e.db.ListEimResults(e.t.Context(), id)
	if err != nil {
		e.t.Fatal(err)
	}

	return results
}

func (e *env) enableWithoutCertificates() (db.EimPackage, *ipasim.Step) {
	e.t.Helper()

	p := e.psmos(rspasn1.Psmo{Enable: &rspasn1.PsmoEnable{ICCID: iccidB}})

	step := e.poll()
	if step.Outcome != ipasim.OutcomeEuiccPackage || step.Result == nil || step.Result.Signed == nil || len(step.Notifications) == 0 {
		e.t.Fatalf("first GetEimPackage: %+v", step)
	}

	notifications := notificationSeqNumbers(e.t, step.Notifications)
	want := append([]int64{step.Result.Signed.Data.SeqNumber}, notifications...)

	if !slices.Equal(step.Acknowledged, want) {
		e.t.Fatalf("acknowledged %v, want %v", step.Acknowledged, want)
	}

	if got := e.storedNotifications(); !slices.Equal(got, notifications) {
		e.t.Fatalf("stored Notifications %v, want %v", got, notifications)
	}

	if left := e.euicc.PendingNotifications(nil, nil); len(left) != 0 {
		e.t.Fatalf("%d Notifications left on the eUICC", len(left))
	}

	if st := e.state(p.ID); st != db.EimPackageUnverified {
		e.t.Fatalf("state %s", st)
	}

	if r := e.results(p.ID); len(r) != 1 || !r[0].Pending || r[0].Verified {
		e.t.Fatalf("results %+v", r)
	}

	return p, step
}

func TestEnableBeforeCertificates(t *testing.T) {
	t.Parallel()

	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			t.Parallel()

			e := newEnv(t, b.binding, false)

			p, first := e.enableWithoutCertificates()

			eid, err := eim.ParseEID(e.eid)
			if err != nil {
				t.Fatal(err)
			}

			resp, err := e.core.ProvideEimPackageResult(t.Context(), &rspasn1.ProvideEimPackageResult{EID: &eid, Result: rspasn1.EimPackageResult{
				EPRAndNotifications: &rspasn1.EPRAndNotifications{EuiccPackageResult: *first.Result, Notifications: first.Notifications},
			}})
			if err != nil || resp.EimAcknowledgements == nil || !slices.Equal(resp.EimAcknowledgements.SeqNumbers, first.Acknowledged) {
				t.Fatalf("resent result: %+v, %v", resp, err)
			}

			if n := len(e.storedNotifications()); n != len(first.Notifications) {
				t.Fatalf("%d Notifications stored after a resend", n)
			}

			if r := e.results(p.ID); len(r) != 1 {
				t.Fatalf("results after a resend %+v", r)
			}

			step := e.poll()
			if step.Outcome != ipasim.OutcomeIpaEuiccData || step.Data == nil || step.Data.Data == nil || step.Data.Data.EUICCCertificate == nil {
				t.Fatalf("certificate request: %+v", step)
			}

			if st := e.state(p.ID); st != db.EimPackageDone {
				t.Fatalf("state %s", st)
			}

			results := e.results(p.ID)
			if len(results) != 1 || results[0].Pending || !results[0].Verified {
				t.Fatalf("results %+v", results)
			}

			o := e.outcome(p.ID)
			if o.Status != eim.StatusExecuted || len(o.Commands) != 1 || o.Commands[0].Command != "enable" || !o.Commands[0].OK {
				t.Fatalf("outcome %+v", o)
			}

			m, err := e.db.GetManagedEUICC(t.Context(), e.eid)
			if err != nil || m.LastSeqNumber != first.Result.Signed.Data.SeqNumber {
				t.Fatalf("last sequence number %d, %v", m.LastSeqNumber, err)
			}

			if step := e.poll(); step.Outcome != ipasim.OutcomeNoPackage {
				t.Fatalf("queue not empty: %+v", step)
			}
		})
	}
}

func TestEnableBeforeCertificatesInvalidSignature(t *testing.T) {
	t.Parallel()

	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			t.Parallel()

			e := newEnv(t, b.binding, false)
			e.euicc.CorruptSignatures = true

			p, _ := e.enableWithoutCertificates()

			if step := e.poll(); step.Outcome != ipasim.OutcomeIpaEuiccData {
				t.Fatalf("certificate request: %+v", step)
			}

			if st := e.state(p.ID); st != db.EimPackageFailed {
				t.Fatalf("state %s", st)
			}

			results := e.results(p.ID)
			if len(results) != 1 || results[0].Pending || results[0].Verified || results[0].SeqNumber != nil {
				t.Fatalf("results %+v", results)
			}

			if o := e.outcome(p.ID); o.Status != eim.StatusInvalidSignature || o.SeqNumber == nil {
				t.Fatalf("outcome %+v", o)
			}

			if step := e.poll(); step.Outcome != ipasim.OutcomeNoPackage {
				t.Fatalf("queue not empty: %+v", step)
			}
		})
	}
}

func (e *env) handleNotification(binding ipasim.Binding, req *rspasn1.ProvideEimPackageResult) {
	e.t.Helper()

	var (
		path, contentType string
		body              []byte
		err               error
	)

	switch binding {
	case ipasim.BindingJSON:
		var der []byte

		if der, err = req.Encode(); err != nil {
			e.t.Fatal(err)
		}

		path, contentType = esipa.PathJSON+esipa.FunctionHandleNotification, esipa.ContentTypeJSON
		body, err = json.Marshal(esipa.HandleNotificationJSON{ProvideEimPackageResult: der})
	default:
		path, contentType = esipa.PathASN1, esipa.ContentTypeASN1
		body, err = (&rspasn1.EsipaMessageFromIpaToEim{HandleNotification: &rspasn1.HandleNotificationEsipa{ProvideEimPackageResult: req}}).Encode()
	}

	if err != nil {
		e.t.Fatal(err)
	}

	r, err := http.NewRequestWithContext(e.t.Context(), http.MethodPost, e.srv.URL+path, bytes.NewReader(body))
	if err != nil {
		e.t.Fatal(err)
	}

	r.Header.Set("X-Admin-Protocol", esipa.AdminProtocol)
	r.Header.Set("Content-Type", contentType)

	resp, err := e.srv.Client().Do(r)
	if err != nil {
		e.t.Fatal(err)
	}

	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusNoContent {
		e.t.Fatalf("HandleNotification: HTTP %d", resp.StatusCode)
	}
}

func TestHandleNotificationBeforeCertificates(t *testing.T) {
	t.Parallel()

	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			t.Parallel()

			e := newEnv(t, b.binding, false)
			p := e.psmos(rspasn1.Psmo{Enable: &rspasn1.PsmoEnable{ICCID: iccidB}})

			eid, err := eim.ParseEID(e.eid)
			if err != nil {
				t.Fatal(err)
			}

			pkg, err := e.core.GetEimPackage(t.Context(), &rspasn1.GetEimPackageRequest{EID: eid})
			if err != nil || pkg.EuiccPackageRequest == nil {
				t.Fatalf("GetEimPackage: %+v, %v", pkg, err)
			}

			der, err := pkg.EuiccPackageRequest.Encode()
			if err != nil {
				t.Fatal(err)
			}

			out, err := e.euicc.LoadEuiccPackage(der)
			if err != nil {
				t.Fatal(err)
			}

			res, err := rspasn1.DecodeEuiccPackageResult(out)
			if err != nil {
				t.Fatal(err)
			}

			notifications := e.euicc.PendingNotifications(nil, nil)

			e.handleNotification(b.binding, &rspasn1.ProvideEimPackageResult{EID: &eid, Result: rspasn1.EimPackageResult{
				EPRAndNotifications: &rspasn1.EPRAndNotifications{EuiccPackageResult: *res, Notifications: notifications},
			}})

			if got, want := e.storedNotifications(), notificationSeqNumbers(t, notifications); !slices.Equal(got, want) {
				t.Fatalf("stored Notifications %v, want %v", got, want)
			}

			if st := e.state(p.ID); st != db.EimPackageUnverified {
				t.Fatalf("state %s", st)
			}

			if step := e.poll(); step.Outcome != ipasim.OutcomeIpaEuiccData {
				t.Fatalf("certificate request: %+v", step)
			}

			if st := e.state(p.ID); st != db.EimPackageDone {
				t.Fatalf("state %s", st)
			}
		})
	}
}

func TestHandOver(t *testing.T) {
	t.Parallel()

	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			t.Parallel()

			e := newEnv(t, b.binding, false)
			e.firstContact()

			other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}

			spki, err := x509.MarshalPKIXPublicKey(&other.PublicKey)
			if err != nil {
				t.Fatal(err)
			}

			handOver := e.ecos(rspasn1.Eco{AddEim: &rspasn1.EimConfigurationData{
				EimID: otherEimID, EimIDType: ptr(rspasn1.EimIDTypeFQDN), CounterValue: ptr(int64(0)), EimPublicKey: spki,
			}}, rspasn1.Eco{DeleteEim: ptr(eimID)})
			after := e.psmos(rspasn1.Psmo{GetRAT: true})

			e.expectDone(handOver, "addEim", "deleteEim")

			if _, ok := e.euicc.CounterValue(eimID); ok {
				t.Fatal("this eIM is still configured on the eUICC")
			}

			m, err := e.db.GetManagedEUICC(t.Context(), e.eid)
			if err != nil || m.Associated() {
				t.Fatalf("eUICC after the hand-over %+v, %v", m, err)
			}

			p, err := e.db.GetEimPackage(t.Context(), after.ID)
			if err != nil || p.State != db.EimPackageFailed || p.Reason != db.EimPackageDisassociated {
				t.Fatalf("package queued before the hand-over %+v, %v", p, err)
			}

			if _, err := e.core.QueuePSMOs(t.Context(), e.eid, []rspasn1.Psmo{{GetRAT: true}}, operator); !errors.Is(err, eim.ErrDisassociated) {
				t.Fatalf("queued a package after the hand-over: %v", err)
			}

			if _, err := e.core.QueueDownload(t.Context(), e.eid, eim.DownloadRequest{SMDPAddress: smdpAddr}, operator); !errors.Is(err,
				eim.ErrDisassociated) {
				t.Fatalf("queued a download after the hand-over: %v", err)
			}

			if err := e.core.RegisterEUICC(t.Context(), e.eid, 0); err != nil {
				t.Fatalf("re-registration: %v", err)
			}

			if m, err = e.db.GetManagedEUICC(t.Context(), e.eid); err != nil || !m.Associated() || m.CounterValue < *handOver.CounterValue {
				t.Fatalf("eUICC after the re-registration %+v, %v", m, err)
			}

			if err := e.core.RegisterEUICC(t.Context(), e.eid, 0); !errors.Is(err, db.ErrDuplicate) {
				t.Fatalf("registered an associated eUICC twice: %v", err)
			}
		})
	}
}
