package es9plus_test

import (
	"bytes"
	"net/http"
	"strings"
	"testing"

	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/es9plus"
	"github.com/ellanetworks/esim/internal/euiccsim"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
)

const (
	secondICCID = "89000123456789012358"
	secondIMSI  = "001010123456780"
)

func TestV3SigningListIsIgnored(t *testing.T) {
	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			e := newEnv(t, options{})
			mid := matchingID(t, e.order("", ""))
			l := e.lpa(b.binding)
			l.EUICC.SigningV3 = [][]byte{e.ci.SubjectKeyId}
			ctx := t.Context()

			s := authenticated(t, l, mid)

			if s.SessionContext() != nil {
				t.Fatal("serverSigned1 carries a sessionContext")
			}

			bound, f, err := l.GetBoundProfilePackage(ctx, s, "")
			if f != nil || err != nil {
				t.Fatal(f, err)
			}

			if _, err := l.Install(s, bound); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestV3SigningListAloneIsRefused(t *testing.T) {
	e := newEnv(t, options{})
	l := e.lpa(euiccsim.BindingJSON)
	l.EUICC.SigningV3 = [][]byte{e.ci.SubjectKeyId}
	l.EUICC.CISKI = bytes.Repeat([]byte{1}, 20)

	_, f, err := l.InitiateAuthentication(t.Context(), smdpAddress)
	expectFailure(t, euiccsim.BindingJSON, f, err, "8.8.2", "3.1", 0)
}

func TestServerAddressEchoesTheRequest(t *testing.T) {
	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			e := newEnv(t, options{})
			mid := matchingID(t, e.order("", ""))

			_, f, err := e.lpa(b.binding).Download(t.Context(), "LPA:1$SMDP.Lab.Example$"+mid, "")
			if f != nil || err != nil {
				t.Fatal(f, err)
			}

			if e.state() != db.StateInstalled {
				t.Fatalf("state = %s", e.state())
			}
		})
	}
}

func TestFailedAuthenticateClientEndsTheSession(t *testing.T) {
	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			e := newEnv(t, options{})
			mid := matchingID(t, e.order("", ""))
			l := e.lpa(b.binding)
			ctx := t.Context()

			s, f, err := l.InitiateAuthentication(ctx, smdpAddress)
			if f != nil || err != nil {
				t.Fatal(f, err)
			}

			l.EUICC.CorruptStep = "euiccSignature1"

			f, err = l.AuthenticateClient(ctx, s, mid)
			expectFailure(t, b.binding, f, err, "8.1", "6.1", rspasn1.AuthenticateClientErrorEUICCSignatureInvalid)

			l.EUICC.CorruptStep = ""

			f, err = l.AuthenticateClient(ctx, s, mid)
			expectFailure(t, b.binding, f, err, "8.10.1", "3.9", rspasn1.AuthenticateClientErrorInvalidTransactionID)
		})
	}
}

func TestFailedGetBoundProfilePackageEndsTheSession(t *testing.T) {
	e := newEnv(t, options{})
	mid := matchingID(t, e.order("", ""))
	l := e.lpa(euiccsim.BindingJSON)
	ctx := t.Context()
	s := authenticated(t, l, mid)

	l.EUICC.CorruptStep = "euiccSignature2"

	_, f, err := l.GetBoundProfilePackage(ctx, s, "")
	expectFailure(t, euiccsim.BindingJSON, f, err, "8.1", "6.1", 0)

	l.EUICC.CorruptStep = ""

	_, f, err = l.GetBoundProfilePackage(ctx, s, "")
	expectFailure(t, euiccsim.BindingJSON, f, err, "8.10.1", "3.9", 0)
}

func TestPendingEIDOrderRefusesAnotherMatchingID(t *testing.T) {
	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			e := newEnv(t, options{})
			e.order(e.eid, "")
			e.createProfile(secondICCID, secondIMSI)
			other := e.orderFor(secondICCID, "OTHER-12345-FGHIJ-67890", "", "")

			_, f, err := e.lpa(b.binding).Download(t.Context(), other, "")
			expectFailure(t, b.binding, f, err, "8.2.6", "3.8", rspasn1.AuthenticateClientErrorMatchingIDRefused)
		})
	}
}

func TestProfileTypeEditsDoNotReachExistingProfiles(t *testing.T) {
	e := newEnv(t, options{})
	mid := matchingID(t, e.order("", ""))
	l := e.lpa(euiccsim.BindingJSON)
	ctx := t.Context()

	changed := testType()
	changed.SPN, changed.ISIM = "Renamed", false

	if err := e.db.UpdateProfileType(ctx, changed, e.clock.Now()); err != nil {
		t.Fatal(err)
	}

	l.EUICC.Capability = euiccsim.Capabilities(1, 4)

	s, f, err := l.InitiateAuthentication(ctx, smdpAddress)
	if f != nil || err != nil {
		t.Fatal(f, err)
	}

	f, err = l.AuthenticateClient(ctx, s, mid)
	expectFailure(t, euiccsim.BindingJSON, f, err, "8.2.5", "4.3", 0)

	e2 := newEnv(t, options{})
	mid = matchingID(t, e2.order("", ""))
	l = e2.lpa(euiccsim.BindingJSON)

	if err := e2.db.UpdateProfileType(ctx, changed, e2.clock.Now()); err != nil {
		t.Fatal(err)
	}

	s1 := authenticated(t, l, mid)

	if got := s1.ProfileMetadata.ServiceProviderName; got != testType().SPN {
		t.Fatalf("serviceProviderName = %q, want %q", got, testType().SPN)
	}

	if got := s1.ProfileMetadata.ProfileName; got != testType().Name {
		t.Fatalf("profileName = %q, want %q", got, testType().Name)
	}
}

func TestProfileMetadataIsSnapshotPerOrder(t *testing.T) {
	e := newEnv(t, options{})
	mid := matchingID(t, e.order("", ""))
	l := e.lpa(euiccsim.BindingJSON)
	ctx := t.Context()

	s1 := authenticated(t, l, mid)

	if _, f, err := l.GetBoundProfilePackage(ctx, s1, ""); f != nil || err != nil {
		t.Fatal(f, err)
	}

	o, err := e.db.GetOrder(ctx, testICCID)
	if err != nil {
		t.Fatal(err)
	}

	b, err := e.db.GetOrderBinding(ctx, o.ID)
	if err != nil {
		t.Fatal(err)
	}

	changed := testType()
	changed.Metadata.ServiceProviderName = "Renamed"

	if err := e.db.UpdateProfileType(ctx, changed, e.clock.Now()); err != nil {
		t.Fatal(err)
	}

	s2 := authenticated(t, l, mid)

	if got := s2.ProfileMetadata.ServiceProviderName; got != s1.ProfileMetadata.ServiceProviderName {
		t.Fatalf("serviceProviderName on retry = %q", got)
	}

	bound, f, err := l.GetBoundProfilePackage(ctx, s2, "")
	if f != nil || err != nil {
		t.Fatal(f, err)
	}

	res, err := l.Install(s2, bound)
	if err != nil {
		t.Fatal(err)
	}

	if f, err := l.HandleNotification(ctx, &rspasn1.PendingNotification{ProfileInstallationResult: res.PIR}); f != nil || err != nil {
		t.Fatal(f, err)
	}

	if e.state() != db.StateInstalled || len(b.ProfileMetadata) == 0 {
		t.Fatalf("state = %s, snapshot %d bytes", e.state(), len(b.ProfileMetadata))
	}
}

func TestCancelSessionBeforeAuthenticateClient(t *testing.T) {
	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			e := newEnv(t, options{})
			e.order("", "")
			l := e.lpa(b.binding)
			ctx := t.Context()

			s, f, err := l.InitiateAuthentication(ctx, smdpAddress)
			if f != nil || err != nil {
				t.Fatal(f, err)
			}

			f, err = l.CancelSession(ctx, s, rspasn1.CancelReasonEndUserRejection)
			expectFailure(t, b.binding, f, err, "8.1", "6.1", rspasn1.CancelSessionErrorEUICCSignatureInvalid)

			if e.state() != db.StateReleased {
				t.Fatalf("state = %s", e.state())
			}
		})
	}
}

func TestCancelSessionAfterDownload(t *testing.T) {
	e := newEnv(t, options{})
	mid := matchingID(t, e.order("", ""))
	l := e.lpa(euiccsim.BindingJSON)
	ctx := t.Context()
	s := authenticated(t, l, mid)

	if _, f, err := l.GetBoundProfilePackage(ctx, s, ""); f != nil || err != nil {
		t.Fatal(f, err)
	}

	if e.state() != db.StateDownloaded {
		t.Fatalf("state = %s, want downloaded", e.state())
	}

	if f, err := l.CancelSession(ctx, s, rspasn1.CancelReasonEndUserRejection); f != nil || err != nil {
		t.Fatal(f, err)
	}

	if e.state() != db.StateError {
		t.Fatalf("state = %s, want error", e.state())
	}
}

func TestPermanentInstallationError(t *testing.T) {
	e := newEnv(t, options{})
	code := e.order("", "")
	l := e.lpa(euiccsim.BindingJSON)
	l.EUICC.InstallErr = rspasn1.ErrorReasonPEProcessingError

	res, f, err := l.Download(t.Context(), code, "")
	if f != nil || err != nil {
		t.Fatal(f, err)
	}

	if res.PIR.Data.Error == nil {
		t.Fatal("expected an installation error")
	}

	if e.state() != db.StateError {
		t.Fatalf("state = %s, want error", e.state())
	}
}

func TestPIRIsVerifiedWithTheBoundCertificate(t *testing.T) {
	e := newEnv(t, options{})
	mid := matchingID(t, e.order("", ""))
	l := e.lpa(euiccsim.BindingJSON)
	ctx := t.Context()
	s := authenticated(t, l, mid)

	bound, f, err := l.GetBoundProfilePackage(ctx, s, "")
	if f != nil || err != nil {
		t.Fatal(f, err)
	}

	o, err := e.db.GetOrder(ctx, testICCID)
	if err != nil {
		t.Fatal(err)
	}

	txid := bytes.Repeat([]byte{7}, 16)
	now := e.clock.Now()

	if err := e.db.CreateRSPSession(ctx, db.RSPSession{
		TransactionID: txid, ServerChallenge: make([]byte, 16), EUICCCISKI: e.ci.SubjectKeyId, CreatedAt: now,
		ExpiresAt: now.Add(es9plus.DefaultSessionTTL),
	}, es9plus.DefaultMaxSessions, es9plus.DefaultMaxSessions); err != nil {
		t.Fatal(err)
	}

	if err := e.db.Authenticate(ctx, db.Authentication{
		TransactionID: txid, OrderID: o.ID, SmdpSignature2: []byte{1},
		EUICC:     db.EUICC{EID: e.eid, EUICCCertificate: e.eum, EUMCertificate: e.eum, EUICCInfo2: []byte{1}, DeviceInfo: []byte{1}},
		ExpiresAt: now.Add(es9plus.DefaultSessionTTL),
	}, now); err != nil {
		t.Fatal(err)
	}

	res, err := l.Install(s, bound)
	if err != nil {
		t.Fatal(err)
	}

	if f, err := l.HandleNotification(ctx, &rspasn1.PendingNotification{ProfileInstallationResult: res.PIR}); f != nil || err != nil {
		t.Fatal(f, err)
	}

	if e.state() != db.StateInstalled {
		t.Fatalf("state = %s, want installed", e.state())
	}
}

func TestRateLimit(t *testing.T) {
	e := newEnv(t, options{rateBurst: 2})
	l := e.lpa(euiccsim.BindingJSON)

	var codes []int

	for range 3 {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost,
			e.srv.URL+"/gsma/rsp2/es9plus/initiateAuthentication", strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}

		req.Header.Set("X-Admin-Protocol", "gsma/rsp/v2.5.0")

		resp, err := l.Client.Do(req)
		if err != nil {
			t.Fatal(err)
		}

		_ = resp.Body.Close()
		codes = append(codes, resp.StatusCode)
	}

	if codes[0] != http.StatusOK || codes[1] != http.StatusOK || codes[2] != http.StatusTooManyRequests {
		t.Fatalf("status codes = %v, want 200, 200, 429", codes)
	}

	e.clock.Advance(es9plus.DefaultSessionTTL)

	if _, f, err := l.InitiateAuthentication(t.Context(), smdpAddress); f != nil || err != nil {
		t.Fatalf("after the bucket refilled: %v %v", f, err)
	}
}

func TestLiveSessionCap(t *testing.T) {
	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			e := newEnv(t, options{maxSessions: 1})
			l := e.lpa(b.binding)
			ctx := t.Context()

			if _, f, err := l.InitiateAuthentication(ctx, smdpAddress); f != nil || err != nil {
				t.Fatal(f, err)
			}

			_, f, err := l.InitiateAuthentication(ctx, smdpAddress)
			if err != nil || f == nil || f.HTTP != http.StatusServiceUnavailable {
				t.Fatalf("second session = %v %v, want HTTP 503", f, err)
			}

			e.clock.Advance(es9plus.DefaultSessionTTL + 1)

			if _, f, err := l.InitiateAuthentication(ctx, smdpAddress); f != nil || err != nil {
				t.Fatalf("after expiry: %v %v", f, err)
			}
		})
	}
}

func TestAbandonedDownloadFreesItsSessionAfterTheBoundPackage(t *testing.T) {
	e := newEnv(t, options{maxSessions: 1})
	mid := matchingID(t, e.order("", ""))
	l := e.lpa(euiccsim.BindingJSON)
	ctx := t.Context()

	s, f, err := l.InitiateAuthentication(ctx, smdpAddress)
	if f != nil || err != nil {
		t.Fatal(f, err)
	}

	if f, err := l.AuthenticateClient(ctx, s, mid); f != nil || err != nil {
		t.Fatal(f, err)
	}

	if _, f, err := l.GetBoundProfilePackage(ctx, s, ""); f != nil || err != nil {
		t.Fatal(f, err)
	}

	if _, f, err := l.InitiateAuthentication(ctx, smdpAddress); err != nil || f == nil || f.HTTP != http.StatusServiceUnavailable {
		t.Fatalf("second session = %v %v, want HTTP 503", f, err)
	}

	e.clock.Advance(es9plus.DefaultBoundSessionTTL + 1)

	if _, f, err := l.InitiateAuthentication(ctx, smdpAddress); f != nil || err != nil {
		t.Fatalf("after the bound session expired: %v %v", f, err)
	}
}

func TestHTTPServerTimeouts(t *testing.T) {
	srv := es9plus.New(es9plus.Config{}).HTTPServer(nil)

	if srv.ReadHeaderTimeout <= 0 || srv.ReadTimeout <= 0 || srv.WriteTimeout <= 0 || srv.IdleTimeout <= 0 {
		t.Fatalf("timeouts = %v %v %v %v", srv.ReadHeaderTimeout, srv.ReadTimeout, srv.WriteTimeout, srv.IdleTimeout)
	}
}

func TestStatusMessagesAreNotHTMLEscaped(t *testing.T) {
	e := newEnv(t, options{})
	l := e.lpa(euiccsim.BindingJSON)

	body := `{"transactionId":"<&>","authenticateServerResponse":"AA=="}`

	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost,
		e.srv.URL+"/gsma/rsp2/es9plus/authenticateClient", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}

	req.Header.Set("X-Admin-Protocol", "gsma/rsp/v2.5.0")

	resp, err := l.Client.Do(req)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = resp.Body.Close() }()

	var buf bytes.Buffer
	if _, err := buf.ReadFrom(resp.Body); err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(buf.String(), `<&>`) {
		t.Fatalf("the response escapes HTML characters: %s", buf.String())
	}
}
