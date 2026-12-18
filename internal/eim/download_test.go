package eim_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/db/dbtest"
	"github.com/ellanetworks/esim/internal/eim"
	"github.com/ellanetworks/esim/internal/es9plus"
	"github.com/ellanetworks/esim/internal/euiccsim"
	"github.com/ellanetworks/esim/internal/ipasim"
	"github.com/ellanetworks/esim/internal/labpki"
	"github.com/ellanetworks/esim/internal/pki"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
	"github.com/ellanetworks/esim/internal/signer"
	"github.com/ellanetworks/esim/internal/upp"
)

const (
	labSMDP = "smdp.lab.example"
	labKi   = "000102030405060708090a0b0c0d0e0f"
	labOPc  = "0102030405060708090a0b0c0d0e0f00"
)

type smdp struct {
	t   *testing.T
	db  *db.DB
	srv *httptest.Server
	n   int
}

func labType() upp.Type {
	return upp.Type{
		Name: "lab", ISIM: true, SUCIScheme: upp.SUCINull, SPN: "Ella", SMSCAddress: "15550100",
		PIN:                  upp.PINPolicy{PIN1Enabled: false, PINAttempts: 3, PUKAttempts: 10},
		AllowFieldTestEUICCs: true,
		Metadata:             upp.Metadata{ServiceProviderName: "Ella", ProfileName: "lab", Notifications: upp.DefaultNotifications(labSMDP)},
	}
}

func newSMDP(t *testing.T, cis *pki.Store, revokeTLS bool) *smdp {
	t.Helper()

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

	set, err := labpki.Mint(labpki.Request{
		FQDN: labSMDP, Organization: "Ella Test", SMDPOID: labpki.DefaultSMDPOID, NotBefore: now.Add(-time.Hour),
		NotAfter: now.AddDate(0, 0, 30), CI: ci, CIKey: ciKey,
	})
	if err != nil {
		t.Fatal(err)
	}

	if revokeTLS {
		urls := append(slices.Clone(ci.CRLDistributionPoints), "http://ci.test.example.com/CRL-B.crl")
		if set.CRL, err = pki.CreateCRL(pki.CRLTemplate{
			URLs: urls, Number: big.NewInt(now.Unix() + 1), ThisUpdate: now.Add(-time.Hour), NextUpdate: now.AddDate(0, 0, 30),
			Revoked: []x509.RevocationListEntry{{SerialNumber: set.DPTLS.Certificate.SerialNumber, RevocationTime: now.Add(-time.Minute)}},
		}, ci, ciKey); err != nil {
			t.Fatal(err)
		}
	}

	if err := set.Write(dir, false); err != nil {
		t.Fatal(err)
	}

	crls, err := pki.NewCRLChecker(cis, []string{filepath.Join(dir, "ci.crl")}, nil)
	if err != nil {
		t.Fatal(err)
	}

	cis.SetRevocationChecker(crls)

	creds, err := es9plus.LoadCredentials([]string{pkiData + "CERT_CI_SIG_NIST.pem"},
		es9plus.KeyPair{Certificate: filepath.Join(dir, "dpauth.pem"), Key: filepath.Join(dir, "dpauth.key")},
		es9plus.KeyPair{Certificate: filepath.Join(dir, "dppb.pem"), Key: filepath.Join(dir, "dppb.key")}, now)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = creds.Close() })

	tlsCert, err := tls.LoadX509KeyPair(filepath.Join(dir, "dptls.pem"), filepath.Join(dir, "dptls.key"))
	if err != nil {
		t.Fatal(err)
	}

	database, err := db.Open(t.Context(), filepath.Join(dir, "esim.db"))
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = database.Close() })

	dbtest.Unlock(t, database)

	if _, err := database.CreateProfileType(t.Context(), labType(), now); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewUnstartedServer(es9plus.New(es9plus.Config{
		Address: labSMDP, Credentials: creds, DB: database, Logger: slog.New(slog.DiscardHandler), Metrics: es9plus.NewMetrics(),
	}).Handler())
	srv.TLS = es9plus.TLSConfig(tlsCert)
	srv.StartTLS()
	t.Cleanup(srv.Close)

	return &smdp{t: t, db: database, srv: srv}
}

func (s *smdp) dial(ctx context.Context, network, _ string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, s.srv.Listener.Addr().String())
}

func (s *smdp) order(eid string) (string, string) {
	s.t.Helper()

	s.n++
	iccid := fmt.Sprintf("8900012345678901%03d", s.n)
	iccid += string(rune('0' + luhn(iccid)))
	mid := fmt.Sprintf("MID-%d", s.n)

	ki, _ := hex.DecodeString(labKi)
	opc, _ := hex.DecodeString(labOPc)
	sub := upp.Subscriber{
		ICCID: iccid, IMSI: fmt.Sprintf("00101012345%04d", s.n), MNCLength: 2, Ki: ki, OPc: opc, MSISDN: "15551234",
		PIN1: "0000", PUK1: "12345678",
	}

	res, err := upp.Build(labType(), sub)
	if err != nil {
		s.t.Fatal(err)
	}

	if _, err := s.db.CreateProfile(s.t.Context(), db.NewProfile{
		Profile: db.Profile{ProfileType: "lab", ICCID: iccid, IMSI: sub.IMSI, MNCLength: 2, MSISDN: sub.MSISDN, ISIM: true},
		Ki:      ki, OPc: opc, UPP: res.Package.Encode(),
		Codes: db.ProfileCodes{PIN1: sub.PIN1, PUK1: sub.PUK1, PIN2: res.PIN2, PUK2: res.PUK2, ADM1: res.ADM1},
	}, time.Now()); err != nil {
		s.t.Fatal(err)
	}

	if err := s.db.CreateOrder(s.t.Context(), db.NewOrder{ICCID: iccid, MatchingID: mid, EID: eid}, time.Now()); err != nil {
		s.t.Fatal(err)
	}

	return iccid, mid
}

func luhn(s string) int {
	sum := 0

	for i := len(s) - 1; i >= 0; i-- {
		d := int(s[i] - '0')
		if (len(s)-i)%2 == 1 {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}

		sum += d
	}

	return (10 - sum%10) % 10
}

func (s *smdp) state(iccid string) db.ProfileState {
	s.t.Helper()

	p, err := s.db.GetProfile(s.t.Context(), iccid)
	if err != nil {
		s.t.Fatal(err)
	}

	return p.State
}

func newDownloadEnv(t *testing.T, binding ipasim.Binding, features ...int) (*env, *smdp) {
	t.Helper()

	return newDownloadEnvWith(t, binding, false, features...)
}

func newDownloadEnvWith(t *testing.T, binding ipasim.Binding, revokeTLS bool, features ...int) (*env, *smdp) {
	t.Helper()

	e, s := newUncontactedDownloadEnv(t, binding, revokeTLS, features...)
	e.firstContact()

	return e, s
}

func newUncontactedDownloadEnv(t *testing.T, binding ipasim.Binding, revokeTLS bool, features ...int) (*env, *smdp) {
	t.Helper()

	e := newEnv(t, binding, false)
	s := newSMDP(t, e.cis, revokeTLS)

	e.es9 = eim.ES9Config{DialContext: s.dial}
	e.restart()

	e.euicc.Base.CIs = e.cis
	e.euicc.Base.Capability = euiccsim.Capabilities(1, 2, 4, 8)
	e.ipad.Capabilities = rspasn1.IpaCapabilities{IpaFeatures: rspasn1.NamedBits(features...)}

	pool := x509.NewCertPool()
	pool.AddCert(e.ci)
	e.ipad.SMDPHTTP = &http.Client{Transport: &http.Transport{DialContext: s.dial, TLSClientConfig: &tls.Config{
		RootCAs: pool, ServerName: labSMDP, MinVersion: tls.VersionTLS12,
	}}}

	return e, s
}

func (e *env) download(r eim.DownloadRequest) (db.EimPackage, *ipasim.Download) {
	e.t.Helper()

	p, err := e.core.QueueDownload(e.t.Context(), e.eid, r, operator)
	if err != nil {
		e.t.Fatal(err)
	}

	step := e.poll()
	if step.Outcome != ipasim.OutcomeDownload || step.Download == nil {
		e.t.Fatalf("download step %+v", step)
	}

	return p, step.Download
}

func (e *env) forward() {
	e.t.Helper()

	if err := e.core.ForwardNotifications(e.t.Context()); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) expectInstalled(p db.EimPackage, dl *ipasim.Download, s *smdp, iccid string, mode string) {
	e.t.Helper()

	if dl.Failure != nil || dl.Err != nil || dl.ICCID != iccid {
		e.t.Fatalf("download %+v: %v, %v", dl, dl.Failure, dl.Err)
	}

	if st := e.state(p.ID); st != db.EimPackageDone {
		e.t.Fatalf("package %s, outcome %+v", st, e.outcome(p.ID))
	}

	if o := e.outcome(p.ID); o.Status != eim.StatusInstalled || o.ICCID != iccid || o.Mode != mode {
		e.t.Fatalf("outcome %+v", o)
	}

	if got := e.inventory()[iccid]; got.State != db.EimProfileDisabled || got.Source != db.EimProfileFromDownload ||
		got.SourcePackageID != p.ID || len(got.ISDPAID) == 0 || (mode == eim.ModeIndirect && got.Name == nil) {
		e.t.Fatalf("installed profile %+v", got)
	}

	if mode == eim.ModeIndirect {
		if st := s.state(iccid); st == db.StateInstalled {
			e.t.Fatalf("installed before the Notification was forwarded")
		}

		e.forward()

		ns, err := e.db.ListEimNotifications(e.t.Context(), e.eid, db.EimNotificationForwarded)
		if err != nil || len(ns) != 1 || ns[0].Destination != labSMDP {
			e.t.Fatalf("forwarded %+v, %v", ns, err)
		}
	}

	if st := s.state(iccid); st != db.StateInstalled {
		e.t.Fatalf("SM-DP+ state %s", st)
	}
}

func TestIndirectDownload(t *testing.T) {
	t.Parallel()

	for _, b := range bindings {
		for name, features := range map[string][]int{
			"activation_code": {rspasn1.IpaFeatureIndirectRspServerCommunication},
			"eim_data": {
				rspasn1.IpaFeatureIndirectRspServerCommunication, rspasn1.IpaFeatureEimDownloadDataHandling,
				rspasn1.IpaFeatureEimCtxParams1Generation,
			},
			"compact": {
				rspasn1.IpaFeatureIndirectRspServerCommunication, rspasn1.IpaFeatureEimDownloadDataHandling,
				rspasn1.IpaFeatureEimCtxParams1Generation, rspasn1.IpaFeatureMinimizeEsipaBytes,
			},
			"compact_ipa_ctx": {rspasn1.IpaFeatureIndirectRspServerCommunication, rspasn1.IpaFeatureMinimizeEsipaBytes},
		} {
			t.Run(b.name+"/"+name, func(t *testing.T) {
				t.Parallel()

				e, s := newDownloadEnv(t, b.binding, features...)
				iccid, mid := s.order(e.eid)

				p, dl := e.download(eim.DownloadRequest{SMDPAddress: labSMDP, MatchingID: mid})
				e.expectInstalled(p, dl, s, iccid, eim.ModeIndirect)
			})
		}
	}
}

func TestDirectDownload(t *testing.T) {
	t.Parallel()

	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			t.Parallel()

			e, s := newDownloadEnv(t, b.binding, rspasn1.IpaFeatureDirectRspServerCommunication)
			iccid, mid := s.order(e.eid)

			p, dl := e.download(eim.DownloadRequest{ActivationCode: "LPA:1$" + labSMDP + "$" + mid})
			e.expectInstalled(p, dl, s, iccid, eim.ModeDirect)
		})
	}
}

func TestDownloadBeforeCertificates(t *testing.T) {
	t.Parallel()

	for _, b := range bindings {
		for _, mode := range []struct {
			name    string
			feature int
		}{
			{eim.ModeIndirect, rspasn1.IpaFeatureIndirectRspServerCommunication},
			{eim.ModeDirect, rspasn1.IpaFeatureDirectRspServerCommunication},
		} {
			t.Run(b.name+"/"+mode.name, func(t *testing.T) {
				t.Parallel()

				e, s := newUncontactedDownloadEnv(t, b.binding, false, mode.feature)
				iccid, mid := s.order(e.eid)

				p, dl := e.download(eim.DownloadRequest{SMDPAddress: labSMDP, MatchingID: mid})
				if dl.Failure != nil || dl.Err != nil || dl.ICCID != iccid {
					t.Fatalf("download %+v: %v, %v", dl, dl.Failure, dl.Err)
				}

				if st := e.state(p.ID); st != db.EimPackageUnverified {
					t.Fatalf("package %s, outcome %+v", st, e.outcome(p.ID))
				}

				if r := e.results(p.ID); len(r) != 1 || !r[0].Pending || r[0].Verified {
					t.Fatalf("results %+v", r)
				}

				e.forward()

				if st := s.state(iccid); st != db.StateInstalled {
					t.Fatalf("SM-DP+ state %s", st)
				}

				step := e.poll()
				if step.Outcome != ipasim.OutcomeIpaEuiccData || step.Data == nil || step.Data.Data == nil {
					t.Fatalf("certificate request: %+v", step)
				}

				if st := e.state(p.ID); st != db.EimPackageDone {
					t.Fatalf("package %s, outcome %+v", st, e.outcome(p.ID))
				}

				if r := e.results(p.ID); len(r) != 1 || r[0].Pending || !r[0].Verified {
					t.Fatalf("results %+v", r)
				}

				if o := e.outcome(p.ID); o.Status != eim.StatusInstalled || o.ICCID != iccid || o.Mode != mode.name {
					t.Fatalf("outcome %+v", o)
				}

				if mode.name == eim.ModeIndirect {
					sessions, err := e.db.ListEimRSPSessions(t.Context(), p.ID)
					if err != nil || len(sessions) != 1 || sessions[0].State != db.EimRSPSessionInstalled {
						t.Fatalf("sessions %+v, %v", sessions, err)
					}
				}

				if step := e.poll(); step.Outcome != ipasim.OutcomeNoPackage {
					t.Fatalf("queue not empty: %+v", step)
				}

				running, err := e.db.ListEimPackages(t.Context(), e.eid, db.EimPackageRunning, db.EimPackageUnverified)
				if err != nil || len(running) != 0 {
					t.Fatalf("unfinished packages %+v, %v", running, err)
				}
			})
		}
	}
}

func TestDownloadBeforeCertificatesSessionExpired(t *testing.T) {
	t.Parallel()

	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			t.Parallel()

			e, s := newUncontactedDownloadEnv(t, b.binding, false, rspasn1.IpaFeatureIndirectRspServerCommunication)
			iccid, mid := s.order(e.eid)

			p, _ := e.download(eim.DownloadRequest{SMDPAddress: labSMDP, MatchingID: mid})

			if n, err := e.db.DeleteExpiredEimRSPSessions(t.Context(), time.Now().Add(31*24*time.Hour)); err != nil || n != 1 {
				t.Fatalf("expired %d sessions, %v", n, err)
			}

			if st := e.state(p.ID); st != db.EimPackageUnverified {
				t.Fatalf("package %s after the session expired", st)
			}

			if step := e.poll(); step.Outcome != ipasim.OutcomeIpaEuiccData {
				t.Fatalf("certificate request: %+v", step)
			}

			if st := e.state(p.ID); st != db.EimPackageDone {
				t.Fatalf("package %s, outcome %+v", st, e.outcome(p.ID))
			}

			if o := e.outcome(p.ID); o.Status != eim.StatusInstalled || o.ICCID != iccid {
				t.Fatalf("outcome %+v", o)
			}
		})
	}
}

func TestDownloadCancelledByIPA(t *testing.T) {
	t.Parallel()

	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			t.Parallel()

			e, s := newDownloadEnv(t, b.binding, rspasn1.IpaFeatureIndirectRspServerCommunication,
				rspasn1.IpaFeatureMinimizeEsipaBytes)
			iccid, mid := s.order(e.eid)

			reason := rspasn1.CancelReasonPostponed
			e.ipad.CancelReason = &reason

			p, dl := e.download(eim.DownloadRequest{SMDPAddress: labSMDP, MatchingID: mid})
			if dl.Cancelled == nil || dl.Failure != nil || dl.Err != nil {
				t.Fatalf("download %+v: %v, %v", dl, dl.Failure, dl.Err)
			}

			if st := e.state(p.ID); st != db.EimPackageFailed {
				t.Fatalf("package %s", st)
			}

			if o := e.outcome(p.ID); o.Status != eim.StatusDownloadFailed || o.ErrorCode == nil || *o.ErrorCode != reason {
				t.Fatalf("outcome %+v", o)
			}

			if st := s.state(iccid); st != db.StateReleased {
				t.Fatalf("SM-DP+ state %s", st)
			}

			e.ipad.CancelReason = nil

			p, dl = e.download(eim.DownloadRequest{SMDPAddress: labSMDP, MatchingID: mid})
			e.expectInstalled(p, dl, s, iccid, eim.ModeIndirect)
		})
	}
}

func TestDownloadCancelledByOperator(t *testing.T) {
	t.Parallel()

	e, s := newDownloadEnv(t, ipasim.BindingASN1, rspasn1.IpaFeatureIndirectRspServerCommunication)
	_, mid := s.order(e.eid)

	queued, err := e.core.QueueDownload(t.Context(), e.eid, eim.DownloadRequest{SMDPAddress: labSMDP, MatchingID: mid}, operator)
	if err != nil {
		t.Fatal(err)
	}

	if err := e.core.Cancel(t.Context(), queued.ID); err != nil {
		t.Fatal(err)
	}

	if step := e.poll(); step.Outcome != ipasim.OutcomeNoPackage {
		t.Fatalf("cancelled download delivered: %+v", step)
	}

	p, err := e.core.QueueDownload(t.Context(), e.eid, eim.DownloadRequest{SMDPAddress: labSMDP, MatchingID: mid}, operator)
	if err != nil {
		t.Fatal(err)
	}

	eid, _ := e.euicc.EID()

	resp, err := e.core.GetEimPackage(t.Context(), &rspasn1.GetEimPackageRequest{EID: eid})
	if err != nil || resp.ProfileDownloadTriggerRequest == nil {
		t.Fatalf("GetEimPackage %+v, %v", resp, err)
	}

	init, _, err := e.core.InitiateAuthentication(t.Context(), &rspasn1.InitiateAuthenticationRequestEsipa{
		EimTransactionID: resp.ProfileDownloadTriggerRequest.EimTransactionID,
	})
	if err != nil || init.Ok == nil {
		t.Fatalf("InitiateAuthentication %+v, %v", init, err)
	}

	if st := e.state(p.ID); st != db.EimPackageRunning {
		t.Fatalf("package %s", st)
	}

	if err := e.core.Cancel(t.Context(), p.ID); err != nil {
		t.Fatal(err)
	}

	auth, _, err := e.core.AuthenticateClient(t.Context(), &rspasn1.AuthenticateClientRequestEsipa{
		TransactionID: init.Ok.TransactionID, AuthenticateServerResponse: []byte{0x30, 0x00},
	})
	if err != nil || auth.Error == nil || *auth.Error != 10 {
		t.Fatalf("AuthenticateClient after cancel %+v, %v", auth, err)
	}

	if st := e.state(p.ID); st != db.EimPackageCancelled {
		t.Fatalf("package %s", st)
	}
}

func TestDownloadUnknownTransaction(t *testing.T) {
	t.Parallel()

	e := newEnv(t, ipasim.BindingASN1, false)

	resp, _, err := e.core.InitiateAuthentication(t.Context(), &rspasn1.InitiateAuthenticationRequestEsipa{EimTransactionID: []byte{1, 2}})
	if err != nil || resp.Error != rspasn1.InitiateAuthenticationErrorInvalidEimTransactionID {
		t.Fatalf("InitiateAuthentication %+v, %v", resp, err)
	}

	if _, err := e.core.QueueDownload(t.Context(), e.eid, eim.DownloadRequest{}, operator); err == nil {
		t.Fatal("queued a download without an SM-DP+ address")
	}
}

func TestDownloadRevokedTLSCertificate(t *testing.T) {
	t.Parallel()

	e, s := newDownloadEnvWith(t, ipasim.BindingASN1, true, rspasn1.IpaFeatureIndirectRspServerCommunication)
	_, mid := s.order(e.eid)

	p, dl := e.download(eim.DownloadRequest{SMDPAddress: labSMDP, MatchingID: mid})
	if dl.Failure == nil || dl.Failure.Code != 127 {
		t.Fatalf("download through a revoked TLS certificate: %+v", dl)
	}

	if st := e.state(p.ID); st != db.EimPackageFailed {
		t.Fatalf("package %s", st)
	}

	if o := e.outcome(p.ID); o.Status != eim.StatusDownloadFailed || o.ErrorCode == nil || o.SMDPAddress != labSMDP || o.Detail == "" {
		t.Fatalf("outcome %+v", o)
	}

	if step := e.poll(); step.Outcome != ipasim.OutcomeNoPackage {
		t.Fatalf("the failed download is delivered again: %+v", step)
	}
}

func (e *env) lateCompactPIR(s *smdp) (db.EimPackage, string, []byte) {
	e.t.Helper()

	e.hold = true
	iccid, mid := s.order(e.eid)

	p, dl := e.download(eim.DownloadRequest{SMDPAddress: labSMDP, MatchingID: mid})
	if dl.Failure != nil || dl.Err != nil || len(e.held) != 1 {
		e.t.Fatalf("download %+v, held %d", dl, len(e.held))
	}

	if n, err := rspasn1.DecodeEsipaPendingNotification(e.held[0]); err != nil || n.CompactProfileInstallationResult == nil {
		e.t.Fatalf("held Notification %+v, %v", n, err)
	}

	return p, iccid, e.held[0]
}

func (e *env) notificationSeq(der []byte) int64 {
	e.t.Helper()

	n, err := rspasn1.DecodeEsipaPendingNotification(der)
	if err != nil || n.CompactProfileInstallationResult == nil {
		e.t.Fatalf("compact Notification %+v, %v", n, err)
	}

	return n.CompactProfileInstallationResult.SeqNumber
}

func TestCompactPIRAfterSessionExpiry(t *testing.T) {
	t.Parallel()

	e, s := newDownloadEnv(t, ipasim.BindingASN1, rspasn1.IpaFeatureIndirectRspServerCommunication, rspasn1.IpaFeatureMinimizeEsipaBytes)
	p, iccid, pir := e.lateCompactPIR(s)

	e.advance(26 * time.Hour)

	if _, err := e.db.DeleteExpiredEimRSPSessions(t.Context(), e.now()); err != nil {
		t.Fatal(err)
	}

	if st := e.state(p.ID); st != db.EimPackageFailed {
		t.Fatalf("package %s after the session expired", st)
	}

	sessions, err := e.db.ListEimRSPSessions(t.Context(), p.ID)
	if err != nil || len(sessions) != 1 {
		t.Fatalf("restore data %+v, %v", sessions, err)
	}

	if _, err := e.db.GetEimRSPSession(t.Context(), sessions[0].TransactionID, e.now()); !errors.Is(err, db.ErrNotFound) {
		t.Fatalf("the relay session outlived its lifetime: %v", err)
	}

	seq := e.notificationSeq(pir)

	if resp := e.provideNotifications(pir); !acked(resp, seq) {
		t.Fatalf("acks %+v", resp.EimAcknowledgements)
	}

	if resp := e.provideNotifications(pir); !acked(resp, seq) {
		t.Fatalf("acks of the resent Notification %+v", resp.EimAcknowledgements)
	}

	if st := e.state(p.ID); st != db.EimPackageDone {
		t.Fatalf("package %s, outcome %+v", st, e.outcome(p.ID))
	}

	if r := e.results(p.ID); len(r) != 1 {
		t.Fatalf("results %+v", r)
	}

	if got := e.inventory()[iccid]; got.State != db.EimProfileDisabled || got.Source != db.EimProfileFromDownload || got.Name == nil {
		t.Fatalf("installed profile %+v", got)
	}

	e.forward()

	if st := s.state(iccid); st != db.StateInstalled {
		t.Fatalf("SM-DP+ state %s", st)
	}
}

func TestCompactPIRAfterRetention(t *testing.T) {
	t.Parallel()

	e, s := newDownloadEnv(t, ipasim.BindingASN1, rspasn1.IpaFeatureIndirectRspServerCommunication, rspasn1.IpaFeatureMinimizeEsipaBytes)
	p, iccid, pir := e.lateCompactPIR(s)

	e.advance(31 * 24 * time.Hour)

	if n, err := e.db.DeleteExpiredEimRSPSessions(t.Context(), e.now()); err != nil || n != 1 {
		t.Fatalf("pruned %d sessions, %v", n, err)
	}

	if resp := e.provideNotifications(pir); !acked(resp, e.notificationSeq(pir)) {
		t.Fatalf("an unrecoverable Notification is not acknowledged: %+v", resp.EimAcknowledgements)
	}

	ns, err := e.db.ListEimNotifications(t.Context(), e.eid, db.EimNotificationFailed)
	if err != nil || len(ns) != 1 || ns[0].LastError == "" {
		t.Fatalf("stored %+v, %v", ns, err)
	}

	if st := e.state(p.ID); st != db.EimPackageFailed {
		t.Fatalf("package %s", st)
	}

	if _, ok := e.inventory()[iccid]; ok {
		t.Fatal("an unrestored result changed the inventory")
	}
}

func TestDownloadRefusedBySMDP(t *testing.T) {
	t.Parallel()

	e, _ := newDownloadEnv(t, ipasim.BindingASN1, rspasn1.IpaFeatureIndirectRspServerCommunication)

	p, dl := e.download(eim.DownloadRequest{SMDPAddress: labSMDP, MatchingID: "UNKNOWN-MATCHING-ID"})
	if dl.Failure == nil {
		t.Fatalf("download with an unknown matching ID %+v", dl)
	}

	if st := e.state(p.ID); st != db.EimPackageFailed {
		t.Fatalf("package %s", st)
	}

	if o := e.outcome(p.ID); o.Status != eim.StatusDownloadFailed || !strings.Contains(o.Detail, "AuthenticateClient failed at the SM-DP+") {
		t.Fatalf("outcome %+v", o)
	}

	sessions, err := e.db.ListEimRSPSessions(t.Context(), p.ID)
	if err != nil || len(sessions) != 1 || sessions[0].State != db.EimRSPSessionFailed {
		t.Fatalf("sessions %+v, %v", sessions, err)
	}

	if step := e.poll(); step.Outcome != ipasim.OutcomeNoPackage {
		t.Fatalf("the failed download is delivered again: %+v", step)
	}
}
